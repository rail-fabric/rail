// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func clearingVectorKeys(t testing.TB) (ed25519.PublicKey, []byte, []byte) {
	t.Helper()
	pub, err := hex.DecodeString(vectorEdPub)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := hex.DecodeString(vectorMLDSAPub)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := hex.DecodeString(vectorStatementHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.PublicKey(pub), ml, stmt
}

func clearingVectorTrust(t testing.TB) *TrustBundleKeySet {
	t.Helper()
	b, err := VerifyTrustBundle([]byte(vectorTrustBundle), nil, nil, DefaultSuitePolicy())
	if err != nil {
		t.Fatal(err)
	}
	ks, kerr := b.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	return ks
}

func FuzzClearingStatement(f *testing.F) {
	_, _, stmt := clearingVectorKeys(f)
	f.Add(stmt)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > ClearingStatementMaxBytes+16 {
			return
		}
		dec, err := DecodeClearingStatement(data)
		if err != nil || dec == nil {
			return
		}
		raw, rerr := EncodeClearingStatementAlloc(dec)
		if rerr != nil || !bytes.Equal(raw, data) {
			t.Fatalf("decoded statement did not roundtrip canonically")
		}
	})
}

func FuzzClearingReceipt(f *testing.F) {
	edPub, _, _ := clearingVectorKeys(f)
	receipt, _ := hex.DecodeString(vectorEdReceiptHex)
	f.Add(receipt)
	f.Add([]byte("RAILCLR1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > ClearingReceiptMaxBytes+16 {
			return
		}
		_, _, _ = VerifyClearingReceipt(data, edPub, nil, DefaultSuitePolicy())
	})
}

func FuzzClearingTrustBundle(f *testing.F) {
	f.Add([]byte(vectorTrustBundle))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > TrustBundleMaxBytes+16 {
			return
		}
		_, _ = ParseTrustBundle(data)
		_, _ = VerifyTrustBundle(data, nil, nil, DefaultSuitePolicy())
	})
}

func FuzzClearingRequestBinding(f *testing.F) {
	f.Add([]byte("content-type"), []byte("application/json"), []byte("body"))
	f.Fuzz(func(t *testing.T, name, value, body []byte) {
		if len(name) > 64 || len(value) > 1024 || len(body) > 4096 {
			return
		}
		headers := []EgressHeader{{Name: string(name), Value: string(value)}}
		_, _ = RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo", headers, body, "authorization")
		_, _ = CanonicalHeadersDigest(headers, "authorization")
	})
}

func FuzzClearingMiddleware(f *testing.F) {
	edPub, _, _ := clearingVectorKeys(f)
	_ = edPub
	f.Add("POST", "/v1/echo?x=1", "api.example.test", []byte("hello clearing"))
	f.Fuzz(func(t *testing.T, method, path, host string, body []byte) {
		if len(method) > 16 || len(path) > 512 || len(host) > 128 || len(body) > 4096 {
			return
		}
		trust := clearingVectorTrust(t)
		mw, err := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: trust, ReplayWindow: -1})
		if err != nil {
			t.Fatal(err)
		}
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		req := httptest.NewRequest("POST", "http://api.example.test/v1/echo?x=1", bytes.NewReader(body))
		req.Method = method
		req.URL.Path = path
		req.Host = host
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code < 100 || rec.Code > 599 {
			t.Fatalf("invalid status %d", rec.Code)
		}
	})
}

// TestGate0015ClearingMutationHarness runs 50,000 deterministic mutations for
// every new GATE-0015 parser, request-digest canonicalizer, verifier
// middleware path, and proof bundle parser.
func TestGate0015ClearingMutationHarness(t *testing.T) {
	const iterations = 50000
	rng := rand.New(rand.NewSource(0x150015))
	mutate := func(seed []byte, i int) []byte {
		out := append([]byte(nil), seed...)
		if len(out) == 0 {
			return out
		}
		switch i % 5 {
		case 0:
			out[rng.Intn(len(out))] ^= byte(1 << uint(rng.Intn(8)))
		case 1:
			out = out[:rng.Intn(len(out))]
		case 2:
			out[rng.Intn(len(out))] = byte(rng.Intn(256))
		case 3:
			if len(out) > 2 {
				a, b := rng.Intn(len(out)), rng.Intn(len(out))
				out[a], out[b] = out[b], out[a]
			}
		default:
			if len(out) > 1 {
				pos := rng.Intn(len(out))
				out = append(out[:pos], append([]byte{byte(rng.Intn(256))}, out[pos:]...)...)
			}
		}
		return out
	}

	edPub, mlPubRaw, stmtRaw := clearingVectorKeys(t)
	mlPub, merr := MLDSA65PublicKeyFromBytes(mlPubRaw)
	if merr != nil {
		t.Fatal(merr)
	}
	edReceipt, _ := hex.DecodeString(vectorEdReceiptHex)
	hybridReceipt, _ := hex.DecodeString(vectorHybridHex)
	trustRaw := []byte(vectorTrustBundle)
	ks := clearingVectorTrust(t)

	// 1. Statement parser: 50,000 mutations.
	for i := 0; i < iterations; i++ {
		if dec, err := DecodeClearingStatement(mutate(stmtRaw, i)); err == nil {
			if raw, rerr := EncodeClearingStatementAlloc(dec); rerr != nil || !bytes.Equal(raw, mutate(stmtRaw, i)) {
				// Non-canonical mutations must be rejected; a canonical decode
				// must always re-encode identically.
				bad := mutate(stmtRaw, i)
				if dec2, e2 := DecodeClearingStatement(bad); e2 == nil {
					raw2, _ := EncodeClearingStatementAlloc(dec2)
					if !bytes.Equal(raw2, bad) {
						t.Fatalf("statement parser accepted non-canonical encoding at %d", i)
					}
				}
			}
		}
	}
	// 2. Ed25519 clearing receipt verifier: 50,000 mutations.
	for i := 0; i < iterations; i++ {
		_, _, _ = VerifyClearingReceipt(mutate(edReceipt, i), edPub, nil, DefaultSuitePolicy())
	}
	// 3. Hybrid clearing receipt parser/verifier: 2,000 full mutations plus
	// 48,000 header mutations restricted to the classical/payload prefix so
	// the ML-DSA signature verification cost stays bounded.
	for i := 0; i < 2000; i++ {
		_, _, _ = VerifyClearingReceipt(mutate(hybridReceipt, i), edPub, mlPub, DefaultSuitePolicy())
	}
	prefix := append([]byte(nil), hybridReceipt[:600]...)
	for i := 0; i < iterations-2000; i++ {
		mut := mutate(prefix, i)
		full := append(mut, hybridReceipt[len(prefix):]...)
		_, _, _ = VerifyClearingReceipt(full, edPub, mlPub, DefaultSuitePolicy())
	}
	// 4. Trust bundle parser: 50,000 mutations.
	for i := 0; i < iterations; i++ {
		_, _ = ParseTrustBundle(mutate(trustRaw, i))
	}
	// 5. Request binding canonicalizer: 50,000 mutations.
	baseHeaders := []EgressHeader{{Name: "content-type", Value: "application/json"}, {Name: "x-test", Value: "abc"}}
	body := []byte("hello clearing")
	for i := 0; i < iterations; i++ {
		h := append([]EgressHeader(nil), baseHeaders...)
		if i%3 == 0 {
			h[0].Value = string(mutate([]byte(h[0].Value), i))
		} else if i%3 == 1 {
			h = append(h, EgressHeader{Name: "x-mut", Value: string(mutate([]byte("value"), i))})
		} else {
			body = mutate([]byte("hello clearing"), i)
		}
		_, _ = RequestBindingDigest(EgressMethodPOST, 1, "api.example.test", 443, "/v1/echo?x=1", h, body, "authorization")
	}
	// 6. Middleware: 50,000 mutated HTTP requests (valid Ed25519 receipt in the
	// vector, mutated method/path/host/body/headers).
	edHeader := hex.EncodeToString(edReceipt)
	_ = edHeader
	edReceiptHeader := vectorEdReceiptHeaderConst()
	mw, werr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: -1})
	if werr != nil {
		t.Fatal(werr)
	}
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "CONNECT"}
	paths := []string{"/v1/echo?x=1", "/v1/echo", "/other", "/v1/echo?x=2", ""}
	hosts := []string{"api.example.test", "api.example.test:443", "evil.example.test", ""}
	for i := 0; i < iterations; i++ {
		reqBody := body
		if i%2 == 0 {
			reqBody = mutate([]byte("hello clearing"), i)
		}
		req := httptest.NewRequest("POST", "http://api.example.test/v1/echo?x=1", bytes.NewReader(reqBody))
		req.Method = methods[rng.Intn(len(methods))]
		req.URL.Path = paths[rng.Intn(len(paths))]
		if strings.Contains(req.URL.Path, "?") {
			parts := strings.SplitN(req.URL.Path, "?", 2)
			req.URL.Path, req.URL.RawQuery = parts[0], parts[1]
		}
		req.Host = hosts[rng.Intn(len(hosts))]
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test", "abc")
		if i%5 != 0 {
			req.Header.Set("Rail-Clearing-Receipt", edReceiptHeader)
			req.Header.Set("Content-Digest", vectorContentDigest)
		}
		if i%7 == 0 {
			req.Header.Set("X-Test", string(mutate([]byte("abc"), i)))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code < 100 || rec.Code > 599 {
			t.Fatalf("middleware invalid status %d at %d", rec.Code, i)
		}
	}
	// 7. Proof bundle parser: 50,000 mutations over an Ed25519-only bundle.
	pb := buildEdProofBundleForHarness(t)
	for i := 0; i < iterations; i++ {
		_, _ = VerifyProofBundle(mutate(pb, i), ProofBundleVerifyOptions{})
	}
}

const edReceiptHeaderFromVector = "0oRDoQEyoFkBj5gYARgqAgFwYXBpLmV4YW1wbGUudGVzdBkBu2wvdjEvZWNobz94PTFYICVtUsfQBG5jKgpn9XHe6SW9Eizqc6Y4pYX5wqAw4JnuWCCva1uxDpZFmmf6T-oV7PrN7bzBQ---fhQn0YYU3ru7rg5YIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqWCBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVB3d3d3d3d3d3d3d3d3d3d3UIiIiIiIiIiIiIiIiIiIiIgHAQEAWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZlggu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7ttYXV0aG9yaXphdGlvblggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABYIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMWCAbN09jlG3AkbHdTOkB3yJzG5vCMq1xLVYDD_lYxoj6a1hAKvrpELhHqQ-jW1YNmKyDXVBffvz6biJf-wnKeBI-CUuZ6ly9Sf5UpE6D8C8_JENMzZnP4KCxh-yUXB12WrrsCw"

func vectorEdReceiptHeaderConst() string { return edReceiptHeaderFromVector }

func buildEdProofBundleForHarness(t *testing.T) []byte {
	t.Helper()
	env := newClearingEnv(t, false, false)
	body := []byte("hello clearing")
	if _, err := env.send(t, 0x71, body, nil); err != nil {
		t.Fatal(err)
	}
	trustRaw, _ := env.trustBundle(t)
	entry, eerr := env.log.Entry(1)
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
	proof, perr := env.log.InclusionProof(1)
	if perr != nil {
		t.Fatal(perr)
	}
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	inclusion, ierr := BuildInclusionReceipt(entry, proof.TreeSize, proof.LeafIndex, path, EmitAlg, env.logPriv)
	if ierr != nil {
		t.Fatal(ierr)
	}
	receiptRaw, _ := ParseClearingReceiptHeader(env.header(ClearingHeaderReceipt))
	raw, berr := BuildProofBundle(ProofBundleInput{
		TrustBundleRaw: trustRaw, PolicyBytes: env.policyBytes, Entry: entry,
		InclusionReceipt: inclusion, ClearingReceipt: receiptRaw,
		CheckpointBody: cpBody, CheckpointBundle: cpBundle,
		Attestation: env.att, AttestationEvidence: env.attEvidence,
		AttestationPublicKey: env.pipe.att.attPub, AttestationProvider: "software-ed25519",
	})
	if berr != nil {
		t.Fatal(berr)
	}
	if _, verr := VerifyProofBundle(raw, ProofBundleVerifyOptions{}); verr != nil {
		t.Fatalf("harness proof bundle: %v", verr)
	}
	return raw
}
