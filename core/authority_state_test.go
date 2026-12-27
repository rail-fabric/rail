// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func authorityStateTestPolicy(t *testing.T, leaseTTL, spendLimit, escrowThreshold int64) []byte {
	t.Helper()
	raw, err := BuildPolicy2(1, 1, 1, uint64(leaseTTL), 900000, 0x0007, []PolicyRule2{{
		PolicyRule: PolicyRule{
			ResourceID: 7, AllowedOps: 0x0007, MaxAmountMinor: 1000,
			SpendLimitMinor: spendLimit, RateLimit: 100, EscrowThresholdMinor: escrowThreshold,
		},
		AllowedMethods: 0x3e, MaxBodyBytes: 1 << 20, PathPrefix: "/v1/",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func authorityStateTestAuth(t *testing.T, statePath string, policyBytes []byte, now *uint64, approverID [16]byte, approverPub []byte) *MutationAuthority {
	t.Helper()
	log, err := NewReceiptLog(ReceiptLogConfig{Sink: &MemorySink{}, LogSigner: testPriv(0x11), Suite: DefaultSuitePolicy(), CheckpointEntries: 1 << 30, MaxBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := NewMutationAuthority(AuthorityConfig{
		Tick: FuncTick(func() uint64 { return *now }), Log: log,
		Approvers:      map[[16]byte]ed25519.PublicKey{approverID: ed25519.PublicKey(approverPub)},
		MaxIdempotency: 128, MaxEscrows: 128, StatePath: statePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ApplyPolicy(policyBytes, *now); err != nil {
		t.Fatal(err)
	}
	return auth
}

func authorityStateEnv(opcode uint8, fencing, seq uint64, amount int64, workload, resource, idem [16]byte, payload []byte) []byte {
	env, err := BuildEnvelope(opcode, 0, 1, fencing, seq, amount, workload, 7, idem, payload)
	if err != nil {
		panic(err)
	}
	return env
}

func TestAuthorityDurableStateRestartAndCorruption(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "serve-auth.state")
	policy := authorityStateTestPolicy(t, 5000, 150, 500)
	var now uint64 = 1000
	var wl, idem1, idem2, idem3 [16]byte
	wl[0] = 1
	idem1[0] = 0x11
	idem2[0] = 0x22
	idem3[0] = 0x33
	payload := []byte("state-test")
	approverID := custID(0x55)
	approverPriv := testPriv(0x55)
	approverPub := approverPriv.Public().(ed25519.PublicKey)

	auth1 := authorityStateTestAuth(t, statePath, policy, &now, approverID, approverPub)
	resp, err := auth1.Submit(authorityStateEnv(OpcodeAuthorizeMutation, 0, 1, 100, wl, [16]byte{}, idem1, payload))
	if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 1 {
		t.Fatalf("first submit: %+v %v", resp, err)
	}
	if _, statErr := os.Stat(statePath); statErr != nil {
		t.Fatalf("state file not persisted before return: %v", statErr)
	}

	// Restart: spend, rate, fencing high-water, and idempotency survive.
	auth2 := authorityStateTestAuth(t, statePath, policy, &now, approverID, approverPub)
	snap := auth2.Snapshot()
	rule, spent, rateUsed, ok := snap.lookupRule(7)
	if !ok || spent != 100 || rateUsed != 1 || rule.ResourceID != 7 {
		t.Fatalf("restored usage: spent=%d rate=%d ok=%v", spent, rateUsed, ok)
	}
	resp, err = auth2.Submit(authorityStateEnv(OpcodeAuthorizeMutation, 0, 2, 60, wl, [16]byte{}, idem2, payload))
	if err != nil || resp.Decision() != DecisionDeny || resp.Reason() != ReasonSpendLimit {
		t.Fatalf("spend limit after restart: %+v %v", resp, err)
	}
	// Replaying the persisted idempotency key returns the original allow.
	resp, err = auth2.Submit(authorityStateEnv(OpcodeAuthorizeMutation, 0, 1, 100, wl, [16]byte{}, idem1, payload))
	if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 1 {
		t.Fatalf("idempotent replay after restart: %+v %v", resp, err)
	}
	// Fencing high-water mark continues at 2 rather than resetting.
	resp, err = auth2.Submit(authorityStateEnv(OpcodeAuthorizeMutation, 0, 3, 10, wl, [16]byte{}, idem3, payload))
	if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 2 {
		t.Fatalf("fencing high-water after restart: %+v %v", resp, err)
	}

	// Truncated, bit-flipped, and trailing-data state all fail closed.
	raw, rerr := os.ReadFile(statePath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	for name, bad := range map[string][]byte{
		"truncated": raw[:len(raw)/2],
		"bitflip":   append(append([]byte(nil), raw[:len(raw)-1]...), raw[len(raw)-1]^0x01),
		"trailing":  append(append([]byte(nil), raw...), 0x00),
		"garbage":   []byte("not-authority-state"),
	} {
		badPath := filepath.Join(dir, "bad-"+name+".state")
		if werr := os.WriteFile(badPath, bad, 0o600); werr != nil {
			t.Fatal(werr)
		}
		log, lerr := NewReceiptLog(ReceiptLogConfig{Sink: &MemorySink{}, LogSigner: testPriv(0x11), Suite: DefaultSuitePolicy(), CheckpointEntries: 1 << 30, MaxBytes: 64 << 20})
		if lerr != nil {
			t.Fatal(lerr)
		}
		_, aerr := NewMutationAuthority(AuthorityConfig{Tick: FuncTick(func() uint64 { return now }), Log: log, StatePath: badPath})
		if aerr == nil || aerr.Code != ErrAuthorityStateCorrupt {
			t.Fatalf("%s state accepted or wrong error: %v", name, aerr)
		}
	}
}

func TestAuthorityDurableEscrowRestart(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "serve-auth.state")
	policy := authorityStateTestPolicy(t, 5000, 5000, 500)
	var now uint64 = 2000
	var wl, idem [16]byte
	wl[0] = 2
	idem[0] = 0x44
	payload := []byte("escrow-state")
	approverID := custID(0x66)
	approverPriv := testPriv(0x66)
	approverPub := approverPriv.Public().(ed25519.PublicKey)

	auth1 := authorityStateTestAuth(t, statePath, policy, &now, approverID, approverPub)
	resp, err := auth1.Submit(authorityStateEnv(OpcodeAuthorizeMutation, 0, 1, 600, wl, [16]byte{}, idem, payload))
	if err != nil || resp.Decision() != DecisionEscrow || resp.FencingToken() != 1 {
		t.Fatalf("escrow hold: %+v %v", resp, err)
	}
	// Restart and release the persisted escrow with a valid approval.
	auth2 := authorityStateTestAuth(t, statePath, policy, &now, approverID, approverPub)
	digest := sha256.Sum256(payload)
	approval := &Approval{
		RequestDigest: digest, IdempotencyKey: idem, FencingToken: 1,
		PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: now + 900000, ApproverID: approverID,
	}
	if serr := SignApproval(approval, approverPriv); serr != nil {
		t.Fatal(serr)
	}
	raw := EncodeApproval(approval)
	if aerr := auth2.Approve(raw[:]); aerr != nil {
		t.Fatalf("approve persisted escrow: %v", aerr)
	}
	rel := authorityStateEnv(OpcodeEscrowRelease, 1, 2, 600, wl, [16]byte{}, idem, payload)
	resp, err = auth2.Submit(rel)
	if err != nil || resp.Decision() != DecisionAllow {
		t.Fatalf("release persisted escrow: %+v %v", resp, err)
	}
	_, spent, rateUsed, _ := auth2.Snapshot().lookupRule(7)
	if spent != 600 || rateUsed != 1 {
		t.Fatalf("escrow release usage: spent=%d rate=%d", spent, rateUsed)
	}
}
