// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReceiptRefFormatParseAndRejections(t *testing.T) {
	receipt := bytes.Repeat([]byte{0x42}, 512)
	ref := FormatReceiptRef(receipt)
	if len(ref) > ReceiptRefMaxLen || !strings.HasPrefix(ref, hex.EncodeToString(func() []byte { id := ClearingReceiptID(receipt); return id[:] }())+"; sha-256=:") {
		t.Fatalf("unexpected receipt-ref: %q", ref)
	}
	id, digest, err := ParseReceiptRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	if id != ClearingReceiptID(receipt) || digest != sha256.Sum256(receipt) {
		t.Fatalf("receipt-ref parse mismatch")
	}
	bad := []string{
		"",
		"short; sha-256=:" + ContentDigestHeader(digest)[10:],
		strings.ToUpper(ref),
		strings.Replace(ref, "; ", ";", 1),
		strings.Replace(ref, "sha-256", "sha-512", 1),
		strings.Replace(ref, "; sha-256=:", "; sha-256=:short:", 1),
		ref + " extra",
		strings.Repeat("a", 300),
	}
	for _, b := range bad {
		if _, _, err := ParseReceiptRef(b); err == nil {
			t.Fatalf("malformed receipt-ref accepted: %q", b)
		}
	}
}

func receiptRefTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "origin.example"},
		DNSNames: []string{"origin.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func TestClearingMiddlewareResolvesReceiptRefPinnedOrigin(t *testing.T) {
	env := newClearingEnv(t, false, false)
	body := []byte(`{"query":"pointer"}`)
	if _, err := env.send(t, 0xa1, body, nil); err != nil {
		t.Fatal(err)
	}
	receiptRaw, perr := ParseClearingReceiptHeader(env.header(ClearingHeaderReceipt))
	if perr != nil {
		t.Fatal(perr)
	}
	ref := FormatReceiptRef(receiptRaw)
	cert, pool := receiptRefTestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	mux := http.NewServeMux()
	mux.HandleFunc(ReceiptRefPathPrefix, func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, ReceiptRefPathPrefix)
		if r.Method == http.MethodGet && id == hex.EncodeToString(func() []byte { x := ClearingReceiptID(receiptRaw); return x[:] }()) {
			w.Header().Set("Content-Type", "application/cbor")
			_, _ = w.Write(receiptRaw)
			return
		}
		http.NotFound(w, r)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	oldLookup, oldDial := receiptRefLookup, receiptRefDial
	t.Cleanup(func() { receiptRefLookup, receiptRefDial = oldLookup, oldDial })
	receiptRefLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "origin.example" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, &net.DNSError{Err: "unexpected host", Name: host}
	}
	receiptRefDial = func(ctx context.Context, network, _ string, timeout time.Duration) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, ln.Addr().String())
	}
	_, ks := env.trustBundle(t)
	origin := "https://origin.example:" + fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	mw, merr := NewClearingMiddleware(ClearingMiddlewareConfig{
		Trust: ks, ReplayWindow: -1, AllowedReceiptOrigins: []string{origin}, ReceiptOriginRootCAs: pool,
	})
	if merr != nil {
		t.Fatal(merr)
	}
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if !bytes.Equal(got, body) {
			t.Errorf("body not replayed")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	makeReq := func(refVal, digestVal string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test", "abc")
		req.Header.Set("Rail-Receipt-Ref", refVal)
		req.Header.Set("Content-Digest", digestVal)
		return req
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(ref, env.header(ClearingHeaderContentDigest)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("pointer request rejected: %d %s", rec.Code, rec.Body.String())
	}
	// Unconfigured origin fails closed 403.
	mwNoOrigin, _ := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: -1})
	rec = httptest.NewRecorder()
	mwNoOrigin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(rec, makeReq(ref, env.header(ClearingHeaderContentDigest)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrReceiptOriginDenied) {
		t.Fatalf("unconfigured origin: %d %s", rec.Code, rec.Body.String())
	}
	// Digest mismatch in ref fails closed.
	badID := ClearingReceiptID(receiptRaw)
	badRef := hex.EncodeToString(badID[:]) + "; " + ContentDigestHeader(sha256.Sum256([]byte("other-receipt")))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(badRef, env.header(ClearingHeaderContentDigest)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrReceiptDigestMismatch) {
		t.Fatalf("digest mismatch: %d %s", rec.Code, rec.Body.String())
	}
	// Private IP resolution is denied (SSRF).
	receiptRefLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(ref, env.header(ClearingHeaderContentDigest)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrReceiptOriginDenied) {
		t.Fatalf("private IP origin: %d %s", rec.Code, rec.Body.String())
	}
	// Both headers present is a conflicting request.
	receiptRefLookup = oldLookup
	reqBoth := makeReq(ref, env.header(ClearingHeaderContentDigest))
	reqBoth.Header.Set(ClearingHeaderReceipt, env.header(ClearingHeaderReceipt))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBoth)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrReceiptRefInvalid) {
		t.Fatalf("conflicting headers: %d %s", rec.Code, rec.Body.String())
	}
}

func TestTrustBundleKeyRotationGraceAndRevocation(t *testing.T) {
	env := newClearingEnv(t, false, false)
	body := []byte(`{"query":"rotation"}`)
	if _, err := env.send(t, 0xa2, body, nil); err != nil {
		t.Fatal(err)
	}
	receiptRaw, perr := ParseClearingReceiptHeader(env.header(ClearingHeaderReceipt))
	if perr != nil {
		t.Fatal(perr)
	}
	issued := env.lastStatement.IssuedAtMs
	oldPubHex := hex.EncodeToString(env.logPub)
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ksBase := env.trustBundle(t)
	epochs := env.log.Epochs()
	build := func(prev []TrustBundlePreviousKey, revoked []string) []byte {
		in := TrustBundleInput{
			Issuer: "rail-rotate", LogPublicKey: newPub, PolicyHash: ksBase.PolicyHash,
			CredentialHeader: "authorization", WitnessEpochs: epochs,
			Attestation: TrustBundleAttestation{Levels: []string{"software"}, Measurements: []string{hex.EncodeToString(env.att.Measurement[:])}},
			Escrow:      TrustBundleEscrow{Approvers: []string{hex.EncodeToString(env.escrowPub)}},
			UpdatedTick: 1000, NextUpdateTick: 61000, PreviousKeys: prev, RevokedKeyIDs: revoked,
		}
		_, raw, berr := BuildTrustBundle(in, newPriv, nil)
		if berr != nil {
			t.Fatalf("build bundle: %v", berr)
		}
		return raw
	}
	// Historical receipt signed by the previous key verifies inside the grace window.
	raw := build([]TrustBundlePreviousKey{{LogPublicKey: oldPubHex, ValidUntilMs: issued}}, nil)
	b, verr := VerifyTrustBundle(raw, newPub, nil, DefaultSuitePolicy())
	if verr != nil {
		t.Fatalf("rotated bundle verify: %v", verr)
	}
	ks, kerr := b.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	if st, _, rerr := VerifyClearingReceiptWithKeySet(receiptRaw, ks, DefaultSuitePolicy(), false); rerr != nil || st == nil {
		t.Fatalf("previous-key receipt rejected in grace window: %v", rerr)
	}
	// Outside the grace window fails with KEY_GRACE_EXPIRED.
	rawExpired := build([]TrustBundlePreviousKey{{LogPublicKey: oldPubHex, ValidUntilMs: issued - 1}}, nil)
	bExp, verr := VerifyTrustBundle(rawExpired, newPub, nil, DefaultSuitePolicy())
	if verr != nil {
		t.Fatal(verr)
	}
	ksExp, _ := bExp.Keys()
	if _, _, rerr := VerifyClearingReceiptWithKeySet(receiptRaw, ksExp, DefaultSuitePolicy(), false); rerr == nil || rerr.Code != ErrKeyGraceExpired {
		t.Fatalf("expired grace accepted: %v", rerr)
	}
	// Revoking the previous key rejects historical receipts immediately.
	oldID := TrustKeyID(env.logPub)
	rawRev := build([]TrustBundlePreviousKey{{LogPublicKey: oldPubHex, ValidUntilMs: issued}}, []string{oldID})
	bRev, verr := VerifyTrustBundle(rawRev, newPub, nil, DefaultSuitePolicy())
	if verr != nil {
		t.Fatal(verr)
	}
	ksRev, _ := bRev.Keys()
	if _, _, rerr := VerifyClearingReceiptWithKeySet(receiptRaw, ksRev, DefaultSuitePolicy(), false); rerr == nil || rerr.Code != ErrKeyRevoked {
		t.Fatalf("revoked previous key accepted: %v", rerr)
	}
	// Revoking the current key rejects the bundle itself.
	newID := TrustKeyID(newPub)
	rawSelfRev := build(nil, []string{newID})
	if _, verr := VerifyTrustBundle(rawSelfRev, newPub, nil, DefaultSuitePolicy()); verr == nil || verr.Code != ErrKeyRevoked {
		t.Fatalf("self-revoked bundle accepted: %v", verr)
	}
	// Tampering with previous_keys after signing fails signature verification.
	tampered := bytes.Replace(raw, []byte(oldPubHex), []byte(strings.Repeat("0", 64)), 1)
	if _, verr := VerifyTrustBundle(tampered, newPub, nil, DefaultSuitePolicy()); verr == nil {
		t.Fatal("tampered previous_keys accepted")
	}
}

func TestCheckpointEquivocationDetection(t *testing.T) {
	seed := func(b byte) ed25519.PrivateKey {
		var s [32]byte
		for i := range s {
			s[i] = b
		}
		return ed25519.NewKeyFromSeed(s[:])
	}
	logPriv := seed(0x11)
	w1, w2 := seed(0x22), seed(0x33)
	logPub := logPriv.Public().(ed25519.PublicKey)
	wPubs := []ed25519.PublicKey{w1.Public().(ed25519.PublicKey), w2.Public().(ed25519.PublicKey)}
	bodyA, berr := EncodeCheckpointBody(&CheckpointBody{TreeSize: 4, RootHash: [32]byte{1}, LogTimestamp: 100, Epoch: 1})
	if berr != nil {
		t.Fatal(berr)
	}
	bodyB, _ := EncodeCheckpointBody(&CheckpointBody{TreeSize: 4, RootHash: [32]byte{2}, LogTimestamp: 100, Epoch: 1})
	bodyC, _ := EncodeCheckpointBody(&CheckpointBody{TreeSize: 8, RootHash: [32]byte{3}, LogTimestamp: 200, Epoch: 1})
	bundleA, _ := BuildCheckpointBundle(bodyA, EmitAlg, logPriv, []ed25519.PrivateKey{w1, w2})
	bundleB, _ := BuildCheckpointBundle(bodyB, EmitAlg, logPriv, []ed25519.PrivateKey{w1, w2})
	bundleC, _ := BuildCheckpointBundle(bodyC, EmitAlg, logPriv, []ed25519.PrivateKey{w1, w2})
	if err := VerifyCheckpointSet([][]byte{bodyA, bodyC}, [][]byte{bundleA, bundleC}, logPub, wPubs, DefaultSuitePolicy()); err != nil {
		t.Fatalf("consistent set rejected: %v", err)
	}
	if err := VerifyCheckpointSet([][]byte{bodyA, bodyB}, [][]byte{bundleA, bundleB}, logPub, wPubs, DefaultSuitePolicy()); err == nil || err.Code != ErrWitnessEquivocation {
		t.Fatalf("equivocation not detected: %v", err)
	}
	if err := DetectCheckpointEquivocation([][]byte{bodyA, bodyA}); err != nil {
		t.Fatalf("identical checkpoints flagged: %v", err)
	}
	// An invalid bundle in the set still fails before equivocation reporting.
	badBundle := append([]byte(nil), bundleB...)
	badBundle[len(badBundle)-1] ^= 0xff
	if err := VerifyCheckpointSet([][]byte{bodyA, bodyB}, [][]byte{bundleA, badBundle}, logPub, wPubs, DefaultSuitePolicy()); err == nil {
		t.Fatal("invalid bundle accepted")
	}
}

func TestPhase2GoldenVectorsShared(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "specs", "vectors", "phase2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		IssuedAtMs           uint64 `json:"issued_at_ms"`
		PreviousLogPublicKey string `json:"previous_log_public_key"`
		CurrentLogPublicKey  string `json:"current_log_public_key"`
		RevokedKeyID         string `json:"revoked_key_id"`
		TrustBundleRotation  string `json:"trust_bundle_rotation"`
		TrustBundleExpired   string `json:"trust_bundle_expired"`
		TrustBundleRevoked   string `json:"trust_bundle_revoked"`
		Equivocation         struct {
			LogPublicKey      string   `json:"log_public_key"`
			WitnessPublicKeys []string `json:"witness_public_keys"`
			BodyA             string   `json:"body_a"`
			BundleA           string   `json:"bundle_a"`
			BodyB             string   `json:"body_b"`
			BundleB           string   `json:"bundle_b"`
			BodyC             string   `json:"body_c"`
			BundleC           string   `json:"bundle_c"`
		} `json:"equivocation"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	newPubRaw, _ := hex.DecodeString(v.CurrentLogPublicKey)
	newPub := ed25519.PublicKey(newPubRaw)
	rot, rerr := VerifyTrustBundle([]byte(v.TrustBundleRotation), newPub, nil, DefaultSuitePolicy())
	if rerr != nil {
		t.Fatalf("rotation vector: %v", rerr)
	}
	if len(rot.PreviousKeys) != 1 || rot.PreviousKeys[0].LogPublicKey != v.PreviousLogPublicKey {
		t.Fatalf("rotation previous keys mismatch")
	}
	ks, kerr := rot.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	receipt, perr := hex.DecodeString("d28443a10132a05901a1981a02182a0201706170692e6578616d706c652e746573741901bb6c2f76312f6563686f3f783d315820256d52c7d0046e632a0a67f571dee925bd122cea73a638a585f9c2a030e099ee5820af6b5bb10e96459a67fa4fea15ecfacdedbcc143efbe7e1427d18614debbbbae0e5820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa582055555555555555555555555555555555555555555555555555555555555555555077777777777777777777777777777777508888888888888888888888888888888801010100582066666666666666666666666666666666666666666666666666666666666666665820bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb6d617574686f72697a6174696f6e582000000000000000000000000000000000000000000000000000000000000000005820cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc58201b374f63946dc091b1dd4ce901df22731b9bc232ad712d56030ff958c688fa6b1b0000019b76daa8001b0000019b76df3be05840f80b2d89f384fdfd55a1b7454250f42ff54bcaa03e4266b25dd2c4e07763b23b36d67abbabee33d9d83b76f23e3a3193281ca522a2d15524206383a24f9e7005")
	if perr != nil {
		t.Fatal(perr)
	}
	if _, _, verr := VerifyClearingReceiptWithKeySet(receipt, ks, DefaultSuitePolicy(), false); verr != nil {
		t.Fatalf("vector receipt rejected under rotation: %v", verr)
	}
	exp, eerr := VerifyTrustBundle([]byte(v.TrustBundleExpired), newPub, nil, DefaultSuitePolicy())
	if eerr != nil {
		t.Fatal(eerr)
	}
	ksExp, _ := exp.Keys()
	if _, _, verr := VerifyClearingReceiptWithKeySet(receipt, ksExp, DefaultSuitePolicy(), false); verr == nil || verr.Code != ErrKeyGraceExpired {
		t.Fatalf("expired grace vector: %v", verr)
	}
	rev, vErr := VerifyTrustBundle([]byte(v.TrustBundleRevoked), newPub, nil, DefaultSuitePolicy())
	if vErr != nil {
		t.Fatal(vErr)
	}
	ksRev, _ := rev.Keys()
	if !ksRev.RevokedKeyIDs[v.RevokedKeyID] {
		t.Fatal("revoked key id missing")
	}
	if _, _, verr := VerifyClearingReceiptWithKeySet(receipt, ksRev, DefaultSuitePolicy(), false); verr == nil || verr.Code != ErrKeyRevoked {
		t.Fatalf("revoked vector: %v", verr)
	}
	// Equivocation vectors.
	eq := v.Equivocation
	logPubRaw, _ := hex.DecodeString(eq.LogPublicKey)
	wPubs := make([]ed25519.PublicKey, 0, len(eq.WitnessPublicKeys))
	for _, h := range eq.WitnessPublicKeys {
		rawPub, _ := hex.DecodeString(h)
		wPubs = append(wPubs, ed25519.PublicKey(rawPub))
	}
	dec := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	bodyA, bundleA := dec(eq.BodyA), dec(eq.BundleA)
	bodyB, bundleB := dec(eq.BodyB), dec(eq.BundleB)
	bodyC, bundleC := dec(eq.BodyC), dec(eq.BundleC)
	if err := VerifyCheckpointSet([][]byte{bodyA, bodyC}, [][]byte{bundleA, bundleC}, ed25519.PublicKey(logPubRaw), wPubs, DefaultSuitePolicy()); err != nil {
		t.Fatalf("consistent vector set rejected: %v", err)
	}
	if err := VerifyCheckpointSet([][]byte{bodyA, bodyB}, [][]byte{bundleA, bundleB}, ed25519.PublicKey(logPubRaw), wPubs, DefaultSuitePolicy()); err == nil || err.Code != ErrWitnessEquivocation {
		t.Fatalf("equivocation vector: %v", err)
	}
}
