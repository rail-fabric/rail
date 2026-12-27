// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

type phase3Vectors struct {
	Version int `json:"version"`
	Webhook struct {
		SecretHex           string `json:"secret_hex"`
		Ed25519SeedHex      string `json:"ed25519_seed_hex"`
		Ed25519PubHex       string `json:"ed25519_pub_hex"`
		Timestamp           string `json:"timestamp"`
		Body                string `json:"body"`
		HMACHex             string `json:"hmac_hex"`
		Ed25519SigHex       string `json:"ed25519_sig_hex"`
		HeaderV1            string `json:"header_v1"`
		HeaderV1Ed25519     string `json:"header_v1_ed25519"`
		TamperedBody        string `json:"tampered_body"`
		TamperedTimestamp   string `json:"tampered_timestamp"`
		UnknownSchemeHeader string `json:"unknown_scheme_header"`
	} `json:"webhook"`
	Velocity []struct {
		ResourceID uint64 `json:"resource_id"`
		WindowMs   uint64 `json:"window_ms"`
		MaxCalls   uint64 `json:"max_calls_per_window"`
		MaxSpend   uint64 `json:"max_spend_micros_per_window"`
		Calls      []struct {
			AtMs   uint64 `json:"at_ms"`
			Amount uint64 `json:"amount_micros"`
		} `json:"calls"`
		ExpectTrippedAtIndex int `json:"expect_tripped_at_index"`
	} `json:"velocity"`
	Escrow struct {
		RequestDigestHex string `json:"request_digest_hex"`
		IdempotencyHex   string `json:"idempotency_key_hex"`
		EscrowID         string `json:"escrow_id"`
		AutoReleaseMs    uint64 `json:"auto_release_after_ms"`
	} `json:"escrow"`
}

func loadPhase3Vectors(t *testing.T) phase3Vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "specs", "vectors", "phase3.json"))
	if err != nil {
		t.Fatalf("read phase3 vectors: %v", err)
	}
	var v phase3Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse phase3 vectors: %v", err)
	}
	if v.Version != 1 {
		t.Fatalf("phase3 vector version %d", v.Version)
	}
	return v
}

func TestPhase3WebhookVectors(t *testing.T) {
	v := loadPhase3Vectors(t)
	w := v.Webhook
	secret, _ := hex.DecodeString(w.SecretHex)
	pub, _ := hex.DecodeString(w.Ed25519PubHex)
	if got := SignWebhookHMAC(secret, w.Timestamp, []byte(w.Body)); got != w.HMACHex {
		t.Fatalf("hmac mismatch: %s", got)
	}
	if err := VerifyWebhookSignature(secret, ed25519.PublicKey(pub), w.Timestamp, []byte(w.Body), w.HeaderV1Ed25519); err != nil {
		t.Fatalf("valid v1+ed25519 rejected: %v", err)
	}
	if err := VerifyWebhookSignature(secret, nil, w.Timestamp, []byte(w.Body), w.HeaderV1); err != nil {
		t.Fatalf("valid v1 rejected: %v", err)
	}
	if err := VerifyWebhookSignature(secret, ed25519.PublicKey(pub), w.Timestamp, []byte(w.TamperedBody), w.HeaderV1Ed25519); err == nil {
		t.Fatal("tampered body accepted")
	}
	if err := VerifyWebhookSignature(secret, ed25519.PublicKey(pub), w.TamperedTimestamp, []byte(w.Body), w.HeaderV1Ed25519); err == nil {
		t.Fatal("tampered timestamp accepted")
	}
	if err := VerifyWebhookSignature(secret, nil, w.Timestamp, []byte(w.Body), w.UnknownSchemeHeader); err == nil {
		t.Fatal("unknown scheme accepted")
	}
	if err := VerifyWebhookSignature(secret, ed25519.PublicKey(pub), w.Timestamp, []byte(w.Body), w.HeaderV1); err == nil {
		t.Fatal("missing ed25519 accepted with ed25519 key")
	}
	// Deterministic header construction matches the shared vector.
	seed, _ := hex.DecodeString(w.Ed25519SeedHex)
	signer := ed25519.NewKeyFromSeed(seed)
	if got := BuildWebhookSignatureHeader(secret, signer, w.Timestamp, []byte(w.Body)); got != w.HeaderV1Ed25519 {
		t.Fatalf("built header mismatch: %s", got)
	}
}

func TestPhase3VelocityVectorsAndZeroAllocs(t *testing.T) {
	v := loadPhase3Vectors(t)
	for _, vec := range v.Velocity {
		rule := PolicyRule2{PolicyRule: PolicyRule{
			ResourceID: vec.ResourceID, AllowedOps: 0x7,
			MaxCallsPerWindow: vec.MaxCalls, MaxSpendMicrosPerWindow: vec.MaxSpend, WindowMs: vec.WindowMs,
		}}
		c := NewVelocityCircuit([]PolicyRule2{rule})
		var scope [16]byte
		scope[0] = 0xAA
		for i, call := range vec.Calls {
			tripped := c.Evaluate(scope, vec.ResourceID, call.AtMs, call.Amount)
			want := i == vec.ExpectTrippedAtIndex || i > vec.ExpectTrippedAtIndex
			if tripped != want {
				t.Fatalf("resource %d call %d tripped=%v want %v", vec.ResourceID, i, tripped, want)
			}
		}
	}
	rule := PolicyRule2{PolicyRule: PolicyRule{
		ResourceID: 7, AllowedOps: 0x7, MaxCallsPerWindow: 1000000, WindowMs: 1000,
	}}
	c := NewVelocityCircuit([]PolicyRule2{rule})
	var scope [16]byte
	allocs := testing.AllocsPerRun(5000, func() {
		if c.Evaluate(scope, 7, 100, 1) {
			t.Fatal("unexpected trip")
		}
	})
	if allocs != 0 {
		t.Fatalf("velocity Evaluate allocated %.1f times", allocs)
	}
}

func BenchmarkVelocityEvaluate(b *testing.B) {
	rule := PolicyRule2{PolicyRule: PolicyRule{
		ResourceID: 7, AllowedOps: 0x7, MaxCallsPerWindow: 1000000, WindowMs: 1000,
	}}
	c := NewVelocityCircuit([]PolicyRule2{rule})
	var scope [16]byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if c.Evaluate(scope, 7, uint64(i%1000), 1) {
			b.Fatal("tripped")
		}
	}
}

func TestPhase3VelocityAuthorityTripAndReset(t *testing.T) {
	env := newAuthEnv(t, 64, 64)
	rules := []PolicyRule2{{
		PolicyRule: PolicyRule{
			ResourceID: 7, AllowedOps: 0x7, MaxAmountMinor: 1000, SpendLimitMinor: 100000,
			RateLimit: 1000, MaxCallsPerWindow: 2, WindowMs: 1000,
		},
	}}
	raw, berr := BuildPolicy2(2, 2, 2, 5000, 900000, 0x7, rules)
	if berr != nil {
		t.Fatal(berr)
	}
	if err := env.auth.ApplyPolicy(raw, 0); err != nil {
		t.Fatal(err)
	}
	env.tick = 100
	var scope [16]byte
	scope[0] = 0xAA
	for i := byte(1); i <= 3; i++ {
		envByte := testEnvelope(t, OpcodeAuthorizeMutation, 0, 2, 0, uint64(i), 10, 7, i, []byte("x"))
		resp, err := env.auth.Submit(envByte)
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
		if i < 3 && resp.Decision() != DecisionAllow {
			t.Fatalf("submit %d denied: %s", i, ReasonName(resp.Reason()))
		}
		if i == 3 {
			if resp.Decision() != DecisionDeny || resp.Reason() != ReasonVelocityTripped {
				t.Fatalf("third submit not velocity denied: decision=%d reason=%s", resp.Decision(), ReasonName(resp.Reason()))
			}
			if resp.ReceiptSeq() == 0 {
				t.Fatal("velocity denial did not emit a signed receipt sequence")
			}
		}
	}
	status := env.auth.CircuitStatus()
	if len(status) == 0 {
		t.Fatal("circuit status empty after trip")
	}
	if ok, err := env.auth.ResetCircuit(hex.EncodeToString(scope[:])); err != nil || !ok {
		t.Fatalf("reset circuit: ok=%v err=%v", ok, err)
	}
	if len(env.auth.CircuitStatus()) != 0 {
		t.Fatal("circuit still tripped after reset")
	}
	env.tick = 200
	resp, err := env.auth.Submit(testEnvelope(t, OpcodeAuthorizeMutation, 0, 2, 0, 4, 10, 7, 4, []byte("x")))
	if err != nil || resp.Decision() != DecisionAllow {
		t.Fatalf("post-reset submit denied: %v %s", err, ReasonName(resp.Reason()))
	}
}

func TestPhase3EscrowTicketGoldenAndVeto(t *testing.T) {
	v := loadPhase3Vectors(t)
	var rd [32]byte
	var idem [16]byte
	rdRaw, _ := hex.DecodeString(v.Escrow.RequestDigestHex)
	idemRaw, _ := hex.DecodeString(v.Escrow.IdempotencyHex)
	copy(rd[:], rdRaw)
	copy(idem[:], idemRaw)
	if got := EscrowTicketID(rd, idem); got != v.Escrow.EscrowID {
		t.Fatalf("escrow id %s want %s", got, v.Escrow.EscrowID)
	}
	path := filepath.Join(t.TempDir(), "tickets.json")
	ticket := EscrowTicket{
		EscrowID: v.Escrow.EscrowID, RequestDigest: v.Escrow.RequestDigestHex,
		IdempotencyKey: v.Escrow.IdempotencyHex, WorkloadID: hex.EncodeToString(make([]byte, 16)),
		Scope: hex.EncodeToString(make([]byte, 16)), ResourceID: 11, AmountMinor: 100,
		AutoReleaseAfterMs: v.Escrow.AutoReleaseMs, ReleaseAtUnixMs: 1000,
		Method: EgressMethodPOST, Host: "api.example.com", Port: 443, Path: "/v1/pay",
		HeadersDigest: hex.EncodeToString(make([]byte, 32)), ContentDigest: hex.EncodeToString(make([]byte, 32)),
		ActionDigest: hex.EncodeToString(make([]byte, 32)), PolicyHash: hex.EncodeToString(make([]byte, 32)),
		AttestationMeasurement: hex.EncodeToString(make([]byte, 32)), AttestationResultDigest: hex.EncodeToString(make([]byte, 32)),
		RequestBindingDigest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", CredentialHeader: "authorization",
		IssuedAtMs: 500, ExpMs: 1000000,
	}
	saved, err := CreateEscrowTicket(path, ticket)
	if err != nil || saved.Status != EscrowStatusPending {
		t.Fatalf("create ticket: %v %+v", err, saved)
	}
	// Idempotent create returns same ticket.
	again, err := CreateEscrowTicket(path, ticket)
	if err != nil || again.EscrowID != ticket.EscrowID {
		t.Fatalf("idempotent create: %v", err)
	}
	if due, err := DueEscrowTickets(path, 999); err != nil || len(due) != 0 {
		t.Fatalf("premature due: %v %v", due, err)
	}
	if due, err := DueEscrowTickets(path, 1000); err != nil || len(due) != 1 {
		t.Fatalf("due at release: %v %v", due, err)
	}
	vetoed, err := VetoEscrowTicket(path, ticket.EscrowID, "human veto", 1001)
	if err != nil || vetoed.Status != EscrowStatusVetoed || vetoed.Decision != "DENY" {
		t.Fatalf("veto: %v %+v", err, vetoed)
	}
	if due, err := DueEscrowTickets(path, 2000); err != nil || len(due) != 0 {
		t.Fatalf("vetoed ticket still due: %v %v", due, err)
	}
	if _, err := ApproveEscrowTicket(path, ticket.EscrowID, 2001); err == nil {
		t.Fatal("vetoed ticket approved")
	}
	// Freeze by scope on velocity trip.
	path2 := filepath.Join(t.TempDir(), "tickets2.json")
	ticket2 := ticket
	ticket2.EscrowID = hex.EncodeToString(make([]byte, 16))
	if _, err := CreateEscrowTicket(path2, ticket2); err != nil {
		t.Fatal(err)
	}
	n, err := FreezeEscrowTicketsByScope(path2, ticket2.Scope, ErrVelocityTripped, 1500)
	if err != nil || n != 1 {
		t.Fatalf("freeze: n=%d err=%v", n, err)
	}
	got, err := GetEscrowTicket(path2, ticket2.EscrowID)
	if err != nil || got.Status != EscrowStatusFrozen || got.Reason != ErrVelocityTripped {
		t.Fatalf("frozen ticket: %v %+v", err, got)
	}
	if due, _ := DueEscrowTickets(path2, 5000); len(due) != 0 {
		t.Fatalf("frozen ticket due: %v", due)
	}
}

func TestPhase3EscrowAutoReleaseReceiptExtension(t *testing.T) {
	env := newAuthEnv(t, 64, 64)
	rules := []PolicyRule2{{
		PolicyRule: PolicyRule{
			ResourceID: 11, AllowedOps: 0x7, Flags: PolicyRuleFlagRequireEscrow,
			MaxAmountMinor: 1000, SpendLimitMinor: 100000, RateLimit: 100,
			AutoReleaseAfterMs: 500,
		},
	}}
	raw, berr := BuildPolicy2(2, 2, 2, 5000, 900000, 0x7, rules)
	if berr != nil {
		t.Fatal(berr)
	}
	if err := env.auth.ApplyPolicy(raw, 0); err != nil {
		t.Fatal(err)
	}
	env.tick = 100
	var idem [16]byte
	idem[0] = 0x55
	var wl [16]byte
	wl[0] = 0xAA
	envBytes, berr := BuildEnvelope(OpcodeAuthorizeMutation, 0, 2, 0, 1, 100, wl, 11, idem, []byte("pay"))
	if berr != nil {
		t.Fatal(berr)
	}
	resp, err := env.auth.Submit(envBytes)
	if err != nil || resp.Decision() != DecisionEscrow {
		t.Fatalf("escrow submit: %v decision=%d", err, resp.Decision())
	}
	ticket := EscrowTicket{
		EscrowID: EscrowTicketID(sha256.Sum256([]byte("pay")), idem), RequestDigest: hex.EncodeToString(sha256SumBytes(sha256.Sum256([]byte("pay")))),
		IdempotencyKey: hex.EncodeToString(idem[:]), WorkloadID: hex.EncodeToString(wl[:]),
		Scope: hex.EncodeToString(wl[:]), ResourceID: 11, AmountMinor: 100,
		FencingToken: resp.FencingToken(), PolicyEpoch: 2, AuthorityEpoch: 2,
		AutoReleaseAfterMs: 500, ReleaseAtUnixMs: 600,
		Method: EgressMethodPOST, Host: "api.example.com", Port: 443, Path: "/v1/pay",
		HeadersDigest: hex.EncodeToString(make([]byte, 32)), ContentDigest: hex.EncodeToString(make([]byte, 32)),
		BodyLen: 3, ActionDigest: hex.EncodeToString(actionDigestBytes(ActionDigest(envBytes))),
		PolicyHash:             hex.EncodeToString(env.auth.Snapshot().PolicyHash[:]),
		AttestationMeasurement: hex.EncodeToString(make([]byte, 32)), AttestationResultDigest: hex.EncodeToString(make([]byte, 32)),
		RequestBindingDigest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", CredentialHeader: "authorization",
		IssuedAtMs: 600, ExpMs: 300600,
	}
	relResp, rerr := env.auth.AutoReleaseEscrow(idem, 200)
	if rerr != nil || relResp.Decision() != DecisionAllow {
		t.Fatalf("auto release: %v decision=%d", rerr, relResp.Decision())
	}
	if relResp.ReceiptSeq() == 0 {
		t.Fatal("auto release missing receipt sequence")
	}
	// Replay is idempotent.
	again, rerr := env.auth.AutoReleaseEscrow(idem, 200)
	if rerr != nil || again.ReceiptSeq() != relResp.ReceiptSeq() {
		t.Fatalf("auto release replay: %v seq=%d want %d", rerr, again.ReceiptSeq(), relResp.ReceiptSeq())
	}
	stmt, serr := EscrowTicketStatement(&ticket, 600, 300600, "AUTO_RELEASED")
	if serr != nil {
		t.Fatal(serr)
	}
	if stmt.ExtDecision != "ALLOW" || stmt.ExtEscrowResolution != "AUTO_RELEASED" {
		t.Fatalf("extension metadata: %+v", stmt)
	}
	stmtRaw, eerr := EncodeClearingStatementAlloc(stmt)
	if eerr != nil {
		t.Fatal(eerr)
	}
	receipt, berr2 := BuildClearingReceipt(stmtRaw, env.logPriv, nil)
	if berr2 != nil {
		t.Fatal(berr2)
	}
	ver, _, verr := VerifyClearingReceipt(receipt, env.logPriv.Public().(ed25519.PublicKey), nil, DefaultSuitePolicy())
	if verr != nil {
		t.Fatalf("verify auto-release receipt: %v", verr)
	}
	if ver.ExtDecision != "ALLOW" || ver.ExtEscrowResolution != "AUTO_RELEASED" {
		t.Fatalf("verified extension: %+v", ver)
	}
	// Mutating the signed receipt bytes must fail verification.
	tampered := append([]byte(nil), receipt...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, terr := VerifyClearingReceipt(tampered, env.logPriv.Public().(ed25519.PublicKey), nil, DefaultSuitePolicy()); terr == nil {
		t.Fatal("tampered receipt accepted")
	}
	// A 26-item legacy statement remains byte-compatible and verifiable.
	legacy := *stmt
	legacy.ExtDecision, legacy.ExtEscrowResolution = "", ""
	legacyRaw, lerr := EncodeClearingStatementAlloc(&legacy)
	if lerr != nil {
		t.Fatal(lerr)
	}
	legacyReceipt, lberr := BuildClearingReceipt(legacyRaw, env.logPriv, nil)
	if lberr != nil {
		t.Fatal(lberr)
	}
	lv, _, lverr := VerifyClearingReceipt(legacyReceipt, env.logPriv.Public().(ed25519.PublicKey), nil, DefaultSuitePolicy())
	if lverr != nil || lv.ExtEscrowResolution != "" {
		t.Fatalf("legacy statement verify: %v %+v", lverr, lv)
	}
}

func sha256SumBytes(d [32]byte) []byte { return append([]byte(nil), d[:]...) }

func actionDigestBytes(d [32]byte) []byte { return append([]byte(nil), d[:]...) }

func TestPhase3DelegationAttenuationAndConcurrency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "delegations.json")
	root, err := DelegateLease(path, "root", 1000, 10000, []string{"/v1/*", "/admin"}, []string{"GET", "POST"}, 1000, MaxDelegationDepth)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	if root.DelegationDepth != 0 || root.RemainingBudgetMicros != 1000 {
		t.Fatalf("root fields: %+v", root)
	}
	// Attenuation failures.
	if _, err := DelegateLease(path, root.LeaseID, 1001, 1000, nil, nil, 1100, MaxDelegationDepth); err == nil {
		t.Fatal("over-budget child accepted")
	}
	if _, err := DelegateLease(path, root.LeaseID, 100, 20000, nil, nil, 1100, MaxDelegationDepth); err == nil {
		t.Fatal("over-expiry child accepted")
	}
	if _, err := DelegateLease(path, root.LeaseID, 100, 1000, []string{"/v2/x"}, nil, 1100, MaxDelegationDepth); err == nil {
		t.Fatal("over-scope child accepted")
	}
	if _, err := DelegateLease(path, root.LeaseID, 100, 1000, nil, []string{"DELETE"}, 1100, MaxDelegationDepth); err == nil {
		t.Fatal("over-method child accepted")
	}
	// Concurrency: 20 goroutines each request 100 of a 1000 root budget.
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, derr := DelegateLease(path, root.LeaseID, 100, 1000, []string{"/v1/a"}, []string{"POST"}, 1200, MaxDelegationDepth); derr == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 10 {
		t.Fatalf("concurrent delegations succeeded=%d want 10", okCount.Load())
	}
	rootAfter, err := GetDelegationLease(path, root.LeaseID)
	if err != nil {
		t.Fatal(err)
	}
	if rootAfter.RemainingBudgetMicros != 0 || rootAfter.ReservedMicros != 1000 {
		t.Fatalf("parent budget invariant broken: %+v", rootAfter)
	}
	// Depth limit and cascading revocation.
	path2 := filepath.Join(t.TempDir(), "delegations2.json")
	cur, err := DelegateLease(path2, "root", 10000, 100000, nil, nil, 1000, MaxDelegationDepth)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*DelegationLease{cur}
	for depth := 1; depth <= MaxDelegationDepth; depth++ {
		next, derr := DelegateLease(path2, cur.LeaseID, 100, 1000, nil, nil, 2000, MaxDelegationDepth)
		if derr != nil {
			t.Fatalf("depth %d delegate: %v", depth, derr)
		}
		if int(next.DelegationDepth) != depth {
			t.Fatalf("depth %d got %d", depth, next.DelegationDepth)
		}
		chain = append(chain, next)
		cur = next
	}
	if _, derr := DelegateLease(path2, cur.LeaseID, 10, 1000, nil, nil, 3000, MaxDelegationDepth); derr == nil {
		t.Fatal("depth 5 accepted")
	}
	// Revoke middle lease cascades to all descendants.
	if n, rerr := RevokeDelegationLease(path2, chain[1].LeaseID, "compromised", 4000); rerr != nil || n != MaxDelegationDepth {
		t.Fatalf("revoke cascade n=%d err=%v", n, rerr)
	}
	for i := 1; i < len(chain); i++ {
		l, gerr := GetDelegationLease(path2, chain[i].LeaseID)
		if gerr != nil || l.Status != DelegationStatusRevoked {
			t.Fatalf("descendant %d not revoked: %v %+v", i, gerr, l)
		}
	}
	if l, _ := GetDelegationLease(path2, chain[0].LeaseID); l.Status != DelegationStatusActive {
		t.Fatal("root revoked by child revocation")
	}
	// Budget consumption enforces scope/method/budget.
	path3 := filepath.Join(t.TempDir(), "delegations3.json")
	leaf, err := DelegateLease(path3, "root", 500, 5000, []string{"/v1/*"}, []string{"POST"}, 1000, MaxDelegationDepth)
	if err != nil {
		t.Fatal(err)
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "POST", 300, 1100); cerr != nil {
		t.Fatalf("consume: %v", cerr)
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "GET", 100, 1100); cerr == nil {
		t.Fatal("method outside lease accepted")
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v2/pay", "POST", 100, 1100); cerr == nil {
		t.Fatal("scope outside lease accepted")
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "POST", 201, 1100); cerr == nil {
		t.Fatal("over-budget consume accepted")
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "POST", 200, 1200); cerr != nil {
		t.Fatalf("exact remaining consume: %v", cerr)
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "POST", 1, 1300); cerr == nil {
		t.Fatal("exhausted lease accepted")
	}
	if _, cerr := ConsumeDelegationBudget(path3, leaf.LeaseID, "/v1/pay", "POST", 0, 100000); cerr == nil {
		t.Fatal("expired lease accepted")
	}
}
