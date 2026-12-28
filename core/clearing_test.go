// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type clearingEnv struct {
	pipe          *pipeEnv
	log           *ReceiptLog
	wal           *WAL
	logPriv       ed25519.PrivateKey
	logPub        ed25519.PublicKey
	mldsaSigner   *mldsa65.PrivateKey
	mldsaPub      []byte
	att           *AttestationResult
	attEvidence   []byte
	cfg           AgentEgressConfig
	policyBytes   []byte
	snap          *Snapshot
	escrowPriv    ed25519.PrivateKey
	escrowPub     ed25519.PublicKey
	escrowPubID   [16]byte
	lastHeaders   []UpstreamHeader
	lastBody      []byte
	lastReceipt   []byte
	lastStatement *ClearingStatement
	lastAtt       *AttestationResult
}

func newClearingEnv(t *testing.T, requireEscrow, withMLDSA bool) *clearingEnv {
	t.Helper()
	env := newPipeEnv(t)
	e := &clearingEnv{pipe: env, logPriv: env.logPriv, logPub: env.logPub}
	if withMLDSA {
		var seed [32]byte
		for i := range seed {
			seed[i] = byte(0x90 + i)
		}
		e.mldsaSigner = MLDSA65KeyFromSeed(seed)
		e.mldsaPub = MLDSA65PublicFromSeed(seed)
	}
	witnesses := make([]ed25519.PrivateKey, len(env.wPrivs))
	copy(witnesses, env.wPrivs)
	log, lerr := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: env.logPriv, LogPub: env.logPub,
		WitnessSigners: witnesses, WitnessPubs: env.wPubs, WitnessQuorum: 2,
		AllowLocalWitnesses: true, MLDSASigner: e.mldsaSigner, Suite: DefaultSuitePolicy(),
		CheckpointEntries: 64,
	})
	if lerr != nil {
		t.Fatal(lerr)
	}
	e.log = log
	wal, _, werr := OpenWAL(env.walPath, WALOptions{})
	if werr != nil {
		t.Fatal(werr)
	}
	t.Cleanup(func() { _ = wal.Close() })
	e.wal = wal
	sender := NewMemoryStreamingSender(func(up UpstreamRequest, data []byte) (UpstreamResponse, *Error) {
		e.lastHeaders = append([]UpstreamHeader(nil), up.Headers...)
		e.lastBody = append([]byte(nil), data...)
		return UpstreamResponse{Status: 201, Headers: []EgressHeader{{Name: "content-type", Value: "application/json"}}, Body: []byte("applied")}, nil
	})
	pipe, _, perr := OpenEgressPipeline(EgressPipelineConfig{
		Log: log, WAL: wal, Injector: env.cust, Sender: sender, StreamSender: sender,
		Tick: FuncTick(func() uint64 { return env.tick }),
	})
	if perr != nil {
		t.Fatal(perr)
	}
	t.Cleanup(pipe.Close)
	flags := uint16(0)
	if requireEscrow {
		flags = PolicyRuleFlagRequireEscrow
	}
	policyBytes, berr := BuildPolicy2(1, 1, 1, 5000, 900000, 0x0007, []PolicyRule2{{
		PolicyRule:     PolicyRule{ResourceID: 42, AllowedOps: 0x0007, Flags: flags, MaxAmountMinor: 1000, SpendLimitMinor: 5000, RateLimit: 100},
		AllowedMethods: 0x3e, MaxBodyBytes: MaxStreamBodyBytes, PathPrefix: "/v1/",
	}})
	if berr != nil {
		t.Fatal(berr)
	}
	p2, perr2 := ParsePolicy2(policyBytes)
	if perr2 != nil {
		t.Fatal(perr2)
	}
	compiled := &CompiledPolicy{V2: p2, Hash: p2.Hash, RuleCount: p2.RuleCount, PolicyEpoch: p2.PolicyEpoch, AuthorityEpoch: p2.AuthorityEpoch, MinPolicyEpoch: p2.MinPolicyEpoch, LeaseTTL: p2.LeaseTTL, MaxEscrowTicks: p2.MaxEscrowTicks, DefaultAllowedOps: p2.DefaultAllowedOps}
	snap := NewSnapshot(compiled, env.tick)
	e.policyBytes = policyBytes
	e.snap = snap
	ev, _ := env.att.evidence(t, env.tick, env.tick, env.tick+MaxAttestationFreshness)
	res, verr := env.att.verifier.Verify(ev, env.tick)
	if verr != nil {
		t.Fatal(verr)
	}
	e.att = res
	e.attEvidence = ev
	e.escrowPriv = testPriv(0x66)
	e.escrowPub = e.escrowPriv.Public().(ed25519.PublicKey)
	e.escrowPubID = custID(0x66)
	cfg := AgentEgressConfig{
		Pipeline: pipe, Custodian: env.cust, Attestation: res,
		WorkloadID: env.att.workload, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		Tick: FuncTick(func() uint64 { return env.tick }), Policy: snap,
		CredentialHeader: "authorization", EscrowApprover: e.escrowPub,
		OnClearing: func(seq uint64, receipt []byte, stmt *ClearingStatement, att *AttestationResult) {
			e.lastReceipt = append([]byte(nil), receipt...)
			e.lastStatement = stmt
			e.lastAtt = att
		},
	}
	e.cfg = cfg
	return e
}

func (e *clearingEnv) send(t *testing.T, idemByte byte, body []byte, approval []byte) (EgressResult, *Error) {
	t.Helper()
	headers := []EgressHeader{{Name: "content-type", Value: "application/json"}, {Name: "x-test", Value: "abc"}}
	return e.cfg.executeEgressWithApproval(e.pipe.secretID, 42, EgressMethodPOST, "api.example.test", 443, "/v1/echo",
		headers, body, custID(idemByte), IdempotencyClassIdempotentSafe, approval)
}

func (e *clearingEnv) header(name string) string {
	for _, h := range e.lastHeaders {
		if strings.EqualFold(h.Name, name) {
			return string(h.Value)
		}
	}
	return ""
}

func (e *clearingEnv) trustBundle(t *testing.T) ([]byte, *TrustBundleKeySet) {
	t.Helper()
	levels := []string{"software"}
	measurements := []string{hex.EncodeToString(e.att.Measurement[:])}
	escrowRequired := PolicyRequiresEscrow(e.snap, 42)
	var approvers []string
	if e.cfg.EscrowApprover != nil {
		approvers = append(approvers, hex.EncodeToString(e.cfg.EscrowApprover))
	}
	in := TrustBundleInput{
		Issuer: "rail-test", LogPublicKey: e.logPub, MLDSA65PublicKey: e.mldsaPub,
		PolicyHash: e.snap.PolicyHash, CredentialHeader: "authorization",
		WitnessEpochs: e.log.Epochs(),
		Attestation:   TrustBundleAttestation{Levels: levels, Measurements: measurements},
		Escrow:        TrustBundleEscrow{Required: escrowRequired, Approvers: approvers},
		UpdatedTick:   1000, NextUpdateTick: 61000,
	}
	_, raw, err := BuildTrustBundle(in, e.logPriv, e.mldsaSigner)
	if err != nil {
		t.Fatal(err)
	}
	b, verr := VerifyTrustBundle(raw, e.logPub, e.mldsaPub, DefaultSuitePolicy())
	if verr != nil {
		t.Fatal(verr)
	}
	ks, kerr := b.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	return raw, ks
}

func TestClearingStatementCanonicalAndRejections(t *testing.T) {
	stmt := &ClearingStatement{
		Version: ClearingStatementVersion, ResourceID: 42, Method: EgressMethodPOST, Scheme: 1,
		Host: "api.example.test", Port: 443, Path: "/v1/echo?x=1",
		BodyLen: 5, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		CredentialHeader: "authorization",
		IssuedAtMs:       1767225600000, ExpMs: 1767225600000 + ClearingReceiptTTLMs,
	}
	for i := 0; i < 32; i++ {
		stmt.HeadersDigest[i] = byte(i + 1)
		stmt.ContentDigest[i] = byte(i + 2)
		stmt.ActionDigest[i] = byte(i + 3)
		stmt.PolicyHash[i] = byte(i + 4)
		stmt.AttestationMeasurement[i] = byte(i + 5)
		stmt.AttestationResultDigest[i] = byte(i + 6)
		stmt.RequestDigest[i] = byte(i + 7)
		stmt.RequestBindingDigest[i] = byte(i + 8)
	}
	for i := 0; i < 16; i++ {
		stmt.WorkloadID[i] = byte(i + 9)
		stmt.IdempotencyKey[i] = byte(i + 10)
	}
	raw, err := EncodeClearingStatementAlloc(stmt)
	if err != nil {
		t.Fatal(err)
	}
	dec, derr := DecodeClearingStatement(raw)
	if derr != nil {
		t.Fatal(derr)
	}
	if *dec != *stmt {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", dec, stmt)
	}
	// Every mutation either fails structurally or decodes to a different
	// statement (the receipt signature rejects all semantic mutations).
	for i := 0; i < len(raw); i++ {
		bad := append([]byte(nil), raw...)
		bad[i] ^= 0x01
		dec2, e := DecodeClearingStatement(bad)
		if e == nil && *dec2 == *stmt {
			t.Fatalf("tamper at %d preserved statement", i)
		}
	}
	if _, e := DecodeClearingStatement(raw[:len(raw)-1]); e == nil {
		t.Fatal("truncated accepted")
	}
	if _, e := DecodeClearingStatement(append(append([]byte(nil), raw...), 0)); e == nil {
		t.Fatal("trailing accepted")
	}
	if _, e := DecodeClearingStatement(nil); e == nil {
		t.Fatal("nil accepted")
	}
	// Invalid fields fail closed.
	badStmt := *stmt
	badStmt.Host = "127.0.0.1"
	if _, e := EncodeClearingStatementAlloc(&badStmt); e == nil {
		t.Fatal("IP host accepted")
	}
	badStmt = *stmt
	badStmt.Path = "/v1/../etc"
	if _, e := EncodeClearingStatementAlloc(&badStmt); e == nil {
		t.Fatal("traversal path accepted")
	}
	badStmt = *stmt
	badStmt.AttestationLevel = 2
	if _, e := EncodeClearingStatementAlloc(&badStmt); e == nil {
		t.Fatal("bad attestation level accepted")
	}
}

func TestClearingReceiptEd25519AndHybrid(t *testing.T) {
	env := newClearingEnv(t, false, true)
	body := []byte(`{"query":"hello"}`)
	if _, err := env.send(t, 0x21, body, nil); err != nil {
		t.Fatal(err)
	}
	receiptRaw, perr := ParseClearingReceiptHeader(env.header(ClearingHeaderReceipt))
	if perr != nil {
		t.Fatal(perr)
	}
	if env.header(ClearingHeaderContentDigest) != ContentDigestHeader(sha256.Sum256(body)) {
		t.Fatalf("content digest header mismatch")
	}
	// Hybrid receipt verifies with both keys.
	stmt, _, verr := VerifyClearingReceipt(receiptRaw, env.logPub, env.mldsaPubKey(t), DefaultSuitePolicy())
	if verr != nil {
		t.Fatal(verr)
	}
	if stmt.ResourceID != 42 || stmt.Method != EgressMethodPOST || stmt.Host != "api.example.test" || stmt.Port != 443 || stmt.Path != "/v1/echo" {
		t.Fatalf("statement fields: %+v", stmt)
	}
	if stmt.AttestationLevel != uint8(AttestationLevelSoftwareDev) || stmt.ContentDigest != sha256.Sum256(body) {
		t.Fatalf("statement attestation/content: %+v", stmt)
	}
	if stmt.PolicyHash != env.snap.PolicyHash {
		t.Fatalf("statement policy hash mismatch")
	}
	if env.lastStatement == nil || env.lastStatement.RequestBindingDigest != stmt.RequestBindingDigest {
		t.Fatal("callback statement mismatch")
	}
	// Single Ed25519 signature alone is rejected when hybrid required.
	if _, _, e := VerifyClearingReceipt(receiptRaw, env.logPub, nil, DefaultSuitePolicy()); e == nil || e.Code != ErrAlgorithmUnsupported {
		t.Fatalf("hybrid without mldsa key: %v", e)
	}
	// Tampering with the ML-DSA signature fails.
	bad := append([]byte(nil), receiptRaw...)
	bad[len(bad)-1] ^= 0x01
	if _, _, e := VerifyClearingReceipt(bad, env.logPub, env.mldsaPubKey(t), DefaultSuitePolicy()); e == nil || e.Code != ErrReceiptSignature {
		t.Fatalf("tampered hybrid: %v", e)
	}
	// Wrong Ed25519 key fails.
	wrongPrivs, _ := testKeys(99, 1)
	wrongPub := wrongPrivs[0].Public().(ed25519.PublicKey)
	if _, _, e := VerifyClearingReceipt(receiptRaw, wrongPub, env.mldsaPubKey(t), DefaultSuitePolicy()); e == nil {
		t.Fatal("wrong key accepted")
	}

	// Ed25519-only environment emits a single COSE_Sign1 that passes policy.
	edEnv := newClearingEnv(t, false, false)
	if _, err := edEnv.send(t, 0x22, body, nil); err != nil {
		t.Fatal(err)
	}
	edRaw, perr2 := ParseClearingReceiptHeader(edEnv.header(ClearingHeaderReceipt))
	if perr2 != nil {
		t.Fatal(perr2)
	}
	if _, _, e := VerifyClearingReceipt(edRaw, edEnv.logPub, nil, DefaultSuitePolicy()); e != nil {
		t.Fatalf("ed25519 clearing verify: %v", e)
	}
	pol := DefaultSuitePolicy()
	pol.RequireHybrid = true
	if _, _, e := VerifyClearingReceipt(edRaw, edEnv.logPub, nil, pol); e == nil || e.Code != ErrHybridRequired {
		t.Fatalf("require hybrid: %v", e)
	}
	// Tampered Ed25519 receipt fails.
	badEd := append([]byte(nil), edRaw...)
	badEd[len(badEd)-1] ^= 0x01
	if _, _, e := VerifyClearingReceipt(badEd, edEnv.logPub, nil, DefaultSuitePolicy()); e == nil || e.Code != ErrReceiptSignature {
		t.Fatalf("tampered ed: %v", e)
	}
}

func (e *clearingEnv) mldsaPubKey(t *testing.T) *mldsa65.PublicKey {
	t.Helper()
	if e.mldsaPub == nil {
		return nil
	}
	pk, err := MLDSA65PublicKeyFromBytes(e.mldsaPub)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestClearingRequestBindingAndHeaders(t *testing.T) {
	body := []byte("hello clearing")
	headers := []EgressHeader{
		{Name: "X-Test", Value: "abc"},
		{Name: "content-type", Value: "application/json"},
		{Name: "Rail-Clearing-Receipt", Value: "ignored"},
		{Name: "Content-Digest", Value: "sha-256=:ignored:"},
		{Name: "Authorization", Value: "Bearer secret"},
	}
	d1, err := RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo?x=1", headers, body, "authorization")
	if err != nil {
		t.Fatal(err)
	}
	// Order and excluded headers do not change the digest.
	reordered := []EgressHeader{
		{Name: "content-type", Value: "application/json"},
		{Name: "x-test", Value: "abc"},
		{Name: "rail-other", Value: "whatever"},
	}
	d2, err := RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo?x=1", reordered, body, "authorization")
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatal("header order/exclusions changed binding digest")
	}
	// Any change to method, host, port, path, header value, or body changes it.
	checks := []struct {
		name string
		fn   func() ([32]byte, *Error)
	}{
		{"method", func() ([32]byte, *Error) {
			return RequestBindingDigest(EgressMethodPUT, 1, "api.example.test", 443, "/v1/echo?x=1", headers, body, "authorization")
		}},
		{"host", func() ([32]byte, *Error) {
			return RequestBindingDigest(EgressMethodPOST, 1, "evil.example.test", 443, "/v1/echo?x=1", headers, body, "authorization")
		}},
		{"port", func() ([32]byte, *Error) {
			return RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 8443, "/v1/echo?x=1", headers, body, "authorization")
		}},
		{"path", func() ([32]byte, *Error) {
			return RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/other", headers, body, "authorization")
		}},
		{"header", func() ([32]byte, *Error) {
			h := []EgressHeader{{Name: "content-type", Value: "text/plain"}, {Name: "x-test", Value: "abc"}}
			return RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo?x=1", h, body, "authorization")
		}},
		{"body", func() ([32]byte, *Error) {
			return RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo?x=1", headers, []byte("hello clearinG"), "authorization")
		}},
	}
	for _, c := range checks {
		d, e := c.fn()
		if e != nil {
			t.Fatalf("%s: %v", c.name, e)
		}
		if d == d1 {
			t.Fatalf("%s did not change binding digest", c.name)
		}
	}
	// Content-Digest format and strict parse.
	cd := sha256.Sum256(body)
	hdr := ContentDigestHeader(cd)
	got, perr := ParseContentDigestHeader(hdr)
	if perr != nil || got != cd {
		t.Fatalf("content digest parse: %v", perr)
	}
	for _, bad := range []string{"", "sha-256=:", "sha-512=:" + strings.Repeat("A", 44) + ":", "sha-256=:short:", "sha-256=:" + strings.Repeat("A", 45) + ":"} {
		if _, e := ParseContentDigestHeader(bad); e == nil {
			t.Fatalf("bad content-digest accepted: %q", bad)
		}
	}
	// Reserved Rail headers are rejected from untrusted callers.
	if e := validateRequestHeaders([]EgressHeader{{Name: "Rail-Clearing-Receipt", Value: "x"}}); e == nil {
		t.Fatal("reserved rail header accepted")
	}
	if e := validateRequestHeaders([]EgressHeader{{Name: "Content-Digest", Value: "x"}}); e == nil {
		t.Fatal("content-digest accepted from caller")
	}
	if !IsReservedRailHeader("RAIL-ANY") || !IsReservedRailHeader("x-rail-approval") || IsReservedRailHeader("x-custom") {
		t.Fatal("reserved header classification")
	}
}

func TestClearingMiddlewareVerifiesAndRejects(t *testing.T) {
	env := newClearingEnv(t, false, true)
	body := []byte(`{"query":"hello"}`)
	if _, err := env.send(t, 0x31, body, nil); err != nil {
		t.Fatal(err)
	}
	trustRaw, ks := env.trustBundle(t)
	_ = trustRaw
	mw, merr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: time.Minute})
	if merr != nil {
		t.Fatal(merr)
	}
	var seen *ClearingStatement
	var restored []byte
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = ClearingStatementFromContext(r.Context())
		restored, _ = ioReadAll(r)
		w.WriteHeader(http.StatusNoContent)
	})
	handler := mw(next)
	buildReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test", "abc")
		req.Header.Set("Rail-Clearing-Receipt", env.header(ClearingHeaderReceipt))
		req.Header.Set("Content-Digest", env.header(ClearingHeaderContentDigest))
		return req
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, buildReq())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("verified request status %d: %s", rec.Code, rec.Body.String())
	}
	if seen == nil || seen.ResourceID != 42 || !bytes.Equal(restored, body) {
		t.Fatalf("middleware context/body: %+v %q", seen, restored)
	}
	// Exact replay is rejected.
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, buildReq())
	if rec2.Code != http.StatusConflict || !strings.Contains(rec2.Body.String(), ErrReplayDetected) {
		t.Fatalf("replay: %d %s", rec2.Code, rec2.Body.String())
	}
	// Fresh middleware instance for tamper cases (avoids replay shadowing).
	fresh := func() http.Handler {
		m, e := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: time.Minute})
		if e != nil {
			t.Fatal(e)
		}
		return m(next)
	}
	// Tampered body fails content digest.
	tampered := buildReq()
	tampered.Body = ioNopCloser(bytes.NewReader([]byte(`{"query":"HELLO"}`)))
	rec3 := httptest.NewRecorder()
	fresh().ServeHTTP(rec3, tampered)
	if rec3.Code < 400 || rec3.Code >= 500 {
		t.Fatalf("tampered body: %d", rec3.Code)
	}
	// Tampered header fails headers digest.
	tamperedHdr := buildReq()
	tamperedHdr.Header.Set("X-Test", "evil")
	rec4 := httptest.NewRecorder()
	fresh().ServeHTTP(rec4, tamperedHdr)
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("tampered header: %d %s", rec4.Code, rec4.Body.String())
	}
	// Missing receipt fails closed.
	missing := buildReq()
	missing.Header.Del("Rail-Clearing-Receipt")
	rec5 := httptest.NewRecorder()
	fresh().ServeHTTP(rec5, missing)
	if rec5.Code != http.StatusUnauthorized {
		t.Fatalf("missing receipt: %d", rec5.Code)
	}
	// Wrong trust key fails.
	wrongPriv := testPriv(0x77)
	wrongPub := wrongPriv.Public().(ed25519.PublicKey)
	wrongBundle, _, wberr := BuildTrustBundle(TrustBundleInput{
		Issuer: "rail-wrong", LogPublicKey: wrongPub, PolicyHash: env.snap.PolicyHash,
		CredentialHeader: "authorization", WitnessEpochs: env.log.Epochs(),
		Attestation: TrustBundleAttestation{Levels: []string{"software"}, Measurements: []string{hex.EncodeToString(env.att.Measurement[:])}},
		UpdatedTick: 1000, NextUpdateTick: 61000,
	}, wrongPriv, nil)
	if wberr != nil {
		t.Fatal(wberr)
	}
	wrongKS, _ := wrongBundle.Keys()
	wrongMW, _ := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: wrongKS, ReplayWindow: time.Minute})
	rec6 := httptest.NewRecorder()
	wrongMW(next).ServeHTTP(rec6, buildReq())
	if rec6.Code != http.StatusForbidden {
		t.Fatalf("wrong trust key: %d", rec6.Code)
	}
	// Trust bundle JSON path self-verifies; tampered bundle is rejected.
	mwBundle, berr := NewClearingMiddleware(ClearingMiddlewareConfig{TrustBundleRaw: trustRaw, ReplayWindow: time.Minute})
	if berr != nil {
		t.Fatal(berr)
	}
	rec7 := httptest.NewRecorder()
	mwBundle(next).ServeHTTP(rec7, buildReq())
	if rec7.Code != http.StatusNoContent {
		t.Fatalf("trust bundle middleware: %d %s", rec7.Code, rec7.Body.String())
	}
	badBundle := append([]byte(nil), trustRaw...)
	badBundle = bytes.Replace(badBundle, []byte(`"issuer": "rail-test"`), []byte(`"issuer": "rail-evil"`), 1)
	if _, e := NewClearingMiddleware(ClearingMiddlewareConfig{TrustBundleRaw: badBundle}); e == nil {
		t.Fatal("tampered trust bundle accepted")
	}
}

func ioReadAll(r *http.Request) ([]byte, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(r.Body)
	return buf.Bytes(), err
}

func ioNopCloser(r *bytes.Reader) *readCloser {
	return &readCloser{r: r}
}

type readCloser struct{ r *bytes.Reader }

func (rc *readCloser) Read(p []byte) (int, error) { return rc.r.Read(p) }
func (rc *readCloser) Close() error               { return nil }

func TestClearingEscrowApprovalAndProofBundle(t *testing.T) {
	env := newClearingEnv(t, true, true)
	body := []byte(`{"query":"escrow"}`)
	// Without approval the request fails closed.
	if _, err := env.send(t, 0x41, body, nil); err == nil || err.Code != ErrEscrowRequired {
		t.Fatalf("escrow required: %v", err)
	}
	// Build a valid human approval bound to the request.
	payload, digest := envelopePayloadForBody(body)
	_ = payload
	approval := &Approval{
		RequestDigest: digest, IdempotencyKey: custID(0x41), FencingToken: 1,
		PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: env.pipe.tick + 10000, ApproverID: env.escrowPubID,
	}
	if err := SignApproval(approval, env.escrowPriv); err != nil {
		t.Fatal(err)
	}
	apprRaw := EncodeApproval(approval)
	if _, err := env.send(t, 0x41, body, apprRaw[:]); err != nil {
		t.Fatalf("approved egress: %v", err)
	}
	if env.lastStatement == nil || env.lastStatement.EscrowApprovalDigest != ApprovalDigest(apprRaw[:]) {
		t.Fatal("escrow digest not bound in statement")
	}
	trustRaw, ks := env.trustBundle(t)
	if !ks.EscrowRequired || len(ks.EscrowApprovers) != 1 {
		t.Fatalf("trust escrow metadata: %+v", ks)
	}
	// Middleware with RequireEscrow accepts the approved request.
	mw, merr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, RequireEscrow: true, ReplayWindow: time.Minute})
	if merr != nil {
		t.Fatal(merr)
	}
	req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test", "abc")
	req.Header.Set("Rail-Clearing-Receipt", env.header(ClearingHeaderReceipt))
	req.Header.Set("Content-Digest", env.header(ClearingHeaderContentDigest))
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("escrow middleware: %d %s", rec.Code, rec.Body.String())
	}

	// Build and verify a self-contained proof bundle.
	seq := uint64(1)
	entry, eerr := env.log.Entry(seq)
	if eerr != nil {
		t.Fatal(eerr)
	}
	if _, cerr := env.log.Checkpoint(env.pipe.tick + 1); cerr != nil {
		t.Fatal(cerr)
	}
	cpBody, cpBundle, lerr := env.log.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	proof, perr := env.log.InclusionProof(seq)
	if perr != nil {
		t.Fatal(perr)
	}
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	inclusion, ierr := BuildHybridInclusionReceipt(entry, proof.TreeSize, proof.LeafIndex, path, env.logPriv, env.mldsaSigner)
	if ierr != nil {
		t.Fatal(ierr)
	}
	receiptRaw, _ := ParseClearingReceiptHeader(env.header(ClearingHeaderReceipt))
	input := ProofBundleInput{
		TrustBundleRaw: trustRaw, PolicyBytes: env.policyBytes, Entry: entry,
		InclusionReceipt: inclusion, ClearingReceipt: receiptRaw,
		CheckpointBody: cpBody, CheckpointBundle: cpBundle,
		Attestation: env.att, AttestationEvidence: env.attEvidence,
		AttestationPublicKey: env.pipe.att.attPub, AttestationProvider: "software-ed25519",
		EscrowApproval: apprRaw[:],
	}
	bundleRaw, berr := BuildProofBundle(input)
	if berr != nil {
		t.Fatal(berr)
	}
	res, verr := VerifyProofBundle(bundleRaw, ProofBundleVerifyOptions{PinnedLogPub: env.logPub, PinnedMLDSAPub: env.mldsaPub})
	if verr != nil {
		t.Fatalf("verify proof bundle: %v", verr)
	}
	if !res.Verified || res.Sequence != 1 || res.WitnessQuorum != 2 || res.AttestationLevel != 0 || !res.EscrowApproved || !res.EscrowRequired {
		t.Fatalf("proof result: %+v", res)
	}
	// Tampered policy bytes fail.
	badPolicy := append([]byte(nil), env.policyBytes...)
	badPolicy[len(badPolicy)-1] ^= 0x01
	badInput := input
	badInput.PolicyBytes = badPolicy
	badRaw, _ := BuildProofBundle(badInput)
	if _, e := VerifyProofBundle(badRaw, ProofBundleVerifyOptions{}); e == nil {
		t.Fatal("tampered policy accepted")
	}
	// Missing escrow approval fails.
	noApproval := input
	noApproval.EscrowApproval = nil
	noApprovalRaw, _ := BuildProofBundle(noApproval)
	if _, e := VerifyProofBundle(noApprovalRaw, ProofBundleVerifyOptions{}); e == nil {
		t.Fatal("missing escrow approval accepted")
	}
	// Tampered checkpoint bundle fails.
	badCP := append([]byte(nil), cpBundle...)
	badCP[len(badCP)-1] ^= 0x01
	badCPInput := input
	badCPInput.CheckpointBundle = badCP
	badCPRaw, _ := BuildProofBundle(badCPInput)
	if _, e := VerifyProofBundle(badCPRaw, ProofBundleVerifyOptions{}); e == nil {
		t.Fatal("tampered checkpoint accepted")
	}
	// Pinned trust key mismatch fails.
	otherPrivs, _ := testKeys(98, 1)
	otherPub := otherPrivs[0].Public().(ed25519.PublicKey)
	if _, e := VerifyProofBundle(bundleRaw, ProofBundleVerifyOptions{PinnedLogPub: otherPub}); e == nil {
		t.Fatal("pinned key mismatch accepted")
	}
	// Proof JSON is deterministic.
	again, _ := BuildProofBundle(input)
	if !bytes.Equal(bundleRaw, again) {
		t.Fatal("proof bundle not deterministic")
	}
	// Verify proof bundle decodes as valid JSON with expected top-level keys.
	var doc map[string]any
	if err := json.Unmarshal(bundleRaw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"version", "trust_bundle", "policy", "entry", "inclusion_receipt", "clearing_receipt", "checkpoint_body", "checkpoint_bundle", "attestation", "escrow_approval"} {
		if _, ok := doc[k]; !ok {
			t.Fatalf("proof bundle missing %s", k)
		}
	}
}

func TestClearingHardwareTrustRequirements(t *testing.T) {
	env := newClearingEnv(t, false, false)
	body := []byte(`{"query":"x"}`)
	if _, err := env.send(t, 0x51, body, nil); err != nil {
		t.Fatal(err)
	}
	_, ks := env.trustBundle(t)
	mw, _ := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, RequireHardware: true, ReplayWindow: time.Minute})
	req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test", "abc")
	req.Header.Set("Rail-Clearing-Receipt", env.header(ClearingHeaderReceipt))
	req.Header.Set("Content-Digest", env.header(ClearingHeaderContentDigest))
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrAttestationRequired) {
		t.Fatalf("hardware requirement: %d %s", rec.Code, rec.Body.String())
	}
}

func TestClearingHeaderSpoofingStrippedByProxy(t *testing.T) {
	h := http.Header{}
	h.Set("Rail-Clearing-Receipt", "forged")
	h.Set("Content-Digest", "forged")
	h.Set("X-Rail-Approval", "forged")
	h.Set("X-Custom", "ok")
	got := proxyRequestHeaders(h)
	for _, e := range got {
		if strings.HasPrefix(strings.ToLower(e.Name), "rail-") || strings.EqualFold(e.Name, "content-digest") || strings.EqualFold(e.Name, "x-rail-approval") {
			t.Fatalf("proxy forwarded reserved header: %s", e.Name)
		}
	}
	if len(got) != 1 || got[0].Name != "x-custom" {
		t.Fatalf("proxy headers: %+v", got)
	}
}

func TestClearingReceiptLifetimeExpiryAfterReplayEviction(t *testing.T) {
	env := newClearingEnv(t, false, false)
	const issued int64 = 1767225600000
	env.cfg.NowMs = func() int64 { return issued }
	body := []byte(`{"query":"lifetime"}`)
	if _, err := env.send(t, 0x71, body, nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	_, ks := env.trustBundle(t)
	nowMs := issued + 10
	mw, merr := NewClearingMiddleware(ClearingMiddlewareConfig{
		Trust: ks, ReplayWindow: 100 * time.Millisecond,
		Now: func() time.Time { return time.UnixMilli(nowMs) },
	})
	if merr != nil {
		t.Fatal(merr)
	}
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	buildReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test", "abc")
		req.Header.Set("Rail-Clearing-Receipt", env.header(ClearingHeaderReceipt))
		req.Header.Set("Content-Digest", env.header(ClearingHeaderContentDigest))
		return req
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, buildReq())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("fresh receipt rejected: %d %s", rec.Code, rec.Body.String())
	}
	// After replay_window_ms the replay entry expires; the same receipt must
	// fail closed as RECEIPT_EXPIRED instead of being accepted again.
	nowMs = issued + 200
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, buildReq())
	if rec2.Code != http.StatusForbidden || !strings.Contains(rec2.Body.String(), ErrReceiptExpired) {
		t.Fatalf("expired receipt accepted after replay eviction: %d %s", rec2.Code, rec2.Body.String())
	}
	// A receipt timestamp beyond clock skew is rejected as expired.
	futureNow := issued - (ClearingMaxClockSkewMs + 1)
	mwFuture, ferr := NewClearingMiddleware(ClearingMiddlewareConfig{
		Trust: ks, ReplayWindow: time.Minute,
		Now: func() time.Time { return time.UnixMilli(futureNow) },
	})
	if ferr != nil {
		t.Fatal(ferr)
	}
	rec3 := httptest.NewRecorder()
	mwFuture(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec3, buildReq())
	if rec3.Code != http.StatusForbidden || !strings.Contains(rec3.Body.String(), ErrReceiptExpired) {
		t.Fatalf("future receipt accepted: %d %s", rec3.Code, rec3.Body.String())
	}
}
