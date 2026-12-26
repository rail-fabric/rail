// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func audit0019PrivateStatement(t *testing.T) ([]byte, *ClearingStatement, string) {
	t.Helper()
	body := []byte(`{"ping":"local"}`)
	headers := []EgressHeader{
		{Name: "content-type", Value: "application/json"},
		{Name: "x-test", Value: "abc"},
	}
	hd, herr := CanonicalHeadersDigest(headers, "authorization")
	if herr != nil {
		t.Fatal(herr)
	}
	cd := sha256.Sum256(body)
	binding, berr := CanonicalRequestBindingDigestWithMode(EgressMethodPOST, 1, "127.0.0.1", 8080, "/v1/echo", hd, cd, uint64(len(body)), true)
	if berr != nil {
		t.Fatal(berr)
	}
	stmt := &ClearingStatement{
		Version: ClearingStatementVersion, ResourceID: 42, Method: EgressMethodPOST, Scheme: 1,
		Host: "127.0.0.1", Port: 8080, Path: "/v1/echo",
		HeadersDigest: hd, ContentDigest: cd, BodyLen: uint64(len(body)),
		FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		AttestationLevel: 0, CredentialHeader: "authorization",
		RequestBindingDigest: binding,
		IssuedAtMs:           1767225600000, ExpMs: 1767225600000 + ClearingReceiptTTLMs,
	}
	for i := 0; i < 32; i++ {
		stmt.ActionDigest[i] = byte(i + 1)
		stmt.PolicyHash[i] = byte(i + 2)
		stmt.AttestationMeasurement[i] = byte(i + 3)
		stmt.AttestationResultDigest[i] = byte(i + 4)
		stmt.RequestDigest[i] = byte(i + 5)
	}
	for i := 0; i < 16; i++ {
		stmt.WorkloadID[i] = byte(i + 6)
		stmt.IdempotencyKey[i] = byte(i + 7)
	}
	raw, err := EncodeClearingStatementAllocWithMode(stmt, true)
	if err != nil {
		t.Fatal(err)
	}
	return raw, stmt, string(body)
}

func TestAudit0019ClearingAllowPrivateMode(t *testing.T) {
	raw, stmt, body := audit0019PrivateStatement(t)
	if _, err := DecodeClearingStatement(raw); err == nil {
		t.Fatal("strict decode accepted loopback host statement")
	}
	if _, err := EncodeClearingStatementAlloc(stmt); err == nil {
		t.Fatal("strict encode accepted loopback host statement")
	}
	decoded, derr := DecodeClearingStatementWithMode(raw, true)
	if derr != nil || decoded.Host != "127.0.0.1" || decoded.Port != 8080 {
		t.Fatalf("allow-private decode: %+v %v", decoded, derr)
	}
	privs, _ := testKeys(0x41, 1)
	receipt, rerr := BuildClearingReceiptWithMode(raw, privs[0], nil, true)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if _, _, verr := VerifyClearingReceipt(receipt, privs[0].Public().(ed25519.PublicKey), nil, DefaultSuitePolicy()); verr == nil {
		t.Fatal("strict verify accepted loopback host receipt")
	}
	verified, _, ok := VerifyClearingReceiptWithMode(receipt, privs[0].Public().(ed25519.PublicKey), nil, DefaultSuitePolicy(), true)
	if ok != nil || verified == nil || verified.Host != "127.0.0.1" {
		t.Fatalf("allow-private verify: %+v %v", verified, ok)
	}

	// Middleware with AllowPrivateHosts verifies the local request; the strict
	// default middleware rejects the same receipt.
	ks := &TrustBundleKeySet{
		LogPub:     privs[0].Public().(ed25519.PublicKey),
		PolicyHash: stmt.PolicyHash,
		Credential: "authorization",
	}
	bodyDigest := sha256.Sum256([]byte(body))
	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/v1/echo", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test", "abc")
		req.Header.Set("Rail-Clearing-Receipt", FormatClearingReceiptHeader(receipt))
		req.Header.Set("Content-Digest", ContentDigestHeader(bodyDigest))
		return req
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	nowFn := func() time.Time { return time.UnixMilli(1767225601000) }
	strict, serr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: time.Minute, Now: nowFn})
	if serr != nil {
		t.Fatal(serr)
	}
	rec := httptest.NewRecorder()
	strict(next).ServeHTTP(rec, newReq())
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
		t.Fatalf("strict middleware accepted loopback receipt: %d %s", rec.Code, rec.Body.String())
	}

	local, lerr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: time.Minute, AllowPrivateHosts: true, Now: nowFn})
	if lerr != nil {
		t.Fatal(lerr)
	}
	rec = httptest.NewRecorder()
	local(next).ServeHTTP(rec, newReq())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allow-private middleware rejected local receipt: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAudit0019PrivateHostOptInIsScoped(t *testing.T) {
	if validateEgressHost("127.0.0.1") == nil || validateEgressHost("localhost") == nil {
		t.Fatal("strict host validation accepted loopback")
	}
	if validateEgressHostWithMode("127.0.0.1", true) != nil || validateEgressHostWithMode("localhost", true) != nil || validateEgressHostWithMode("10.0.0.5", true) != nil {
		t.Fatal("allow-private mode rejected loopback or private literal")
	}
	for _, denied := range []string{"169.254.169.254", "0.0.0.0", "fe80::1", "metadata.google.internal"} {
		if validateEgressHostWithMode(denied, true) == nil {
			t.Fatalf("allow-private mode accepted %s", denied)
		}
	}
	// Custodian registration is fail-closed by default and accepts loopback
	// only when explicitly configured for development.
	strictCust, cerr := NewCustodian(CustodianConfig{})
	if cerr != nil {
		t.Fatal(cerr)
	}
	var sid [16]byte
	sid[0] = 9
	if err := strictCust.RegisterSecret(sid, []byte("s3cret-material-0123456789abcdef0123"), "X-API-Key", "Bearer ", []string{"127.0.0.1"}, BootTick()); err == nil {
		t.Fatal("strict custodian registered loopback host")
	}
	localCust, cerr := NewCustodian(CustodianConfig{AllowPrivateHosts: true})
	if cerr != nil {
		t.Fatal(cerr)
	}
	if err := localCust.RegisterSecret(sid, []byte("s3cret-material-0123456789abcdef0123"), "X-API-Key", "Bearer ", []string{"127.0.0.1"}, BootTick()); err != nil {
		t.Fatalf("allow-private custodian rejected loopback host: %v", err)
	}

	// Proxy handler applies the same scoped opt-in.
	env := newClearingEnv(t, false, false)
	if _, perr := NewProxyHandler(ProxyConfig{Agent: env.cfg, AllowedHosts: []string{"127.0.0.1"}, SecretID: env.pipe.secretID, ResourceID: 42}); perr == nil {
		t.Fatal("strict proxy accepted loopback allowed host")
	}
	if _, perr := NewProxyHandler(ProxyConfig{Agent: env.cfg, AllowedHosts: []string{"127.0.0.1"}, SecretID: env.pipe.secretID, ResourceID: 42, AllowPrivateHosts: true}); perr != nil {
		t.Fatalf("allow-private proxy rejected loopback allowed host: %v", perr)
	}

}
