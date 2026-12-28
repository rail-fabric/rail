// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"testing"
)

// TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs verifies that an
// explicit reset clears the tripped flag, advances the reset epoch, and zeroes
// prior sliding-window buckets with 0 ms elapsed: status is immediately clean,
// a single new call succeeds, and a fresh burst still trips deterministically.
func TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs(t *testing.T) {
	const windowMs = uint64(60000)
	rule := PolicyRule2{PolicyRule: PolicyRule{
		ResourceID: 7, AllowedOps: 0x7, MaxCallsPerWindow: 2, WindowMs: windowMs,
	}}
	var scope [16]byte
	scope[0] = 0xAA
	const nowMs = uint64(1000)

	c := NewVelocityCircuit([]PolicyRule2{rule})
	if c.Evaluate(scope, 7, nowMs, 0) || c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("pre-trip calls tripped too early")
	}
	if !c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("third call did not trip velocity circuit")
	}
	if len(c.Status()) == 0 {
		t.Fatal("status empty after trip")
	}
	if !c.ResetScope(scope) {
		t.Fatal("ResetScope reported nothing to reset")
	}
	if got := c.Status(); len(got) != 0 {
		t.Fatalf("status not immediately empty after reset: %+v", got)
	}
	// 0 ms elapsed, same window_ms bucket: a single new call must succeed.
	if c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("single post-reset call tripped; pre-reset buckets leaked")
	}
	// A new burst after reset still trips deterministically (call 2 of 2 ok,
	// call 3 exceeds max_calls_per_window=2).
	if c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("second post-reset call tripped too early")
	}
	if !c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("new post-reset burst did not trip")
	}
	// ResetAll has the same immediate-clearing semantics.
	c.ResetAll()
	if got := c.Status(); len(got) != 0 {
		t.Fatalf("status not empty after ResetAll: %+v", got)
	}
	if c.Evaluate(scope, 7, nowMs, 0) {
		t.Fatal("single call after ResetAll tripped")
	}

	// Authority + persisted state round trip: trip, reset with 0 ms elapsed,
	// immediate status/state check, single call allow, then new burst trip.
	env := newAuthEnv(t, 64, 64)
	statePath := filepath.Join(t.TempDir(), "serve-auth.state")
	approvers := map[[16]byte]ed25519.PublicKey{
		env.approverID: env.approverPriv.Public().(ed25519.PublicKey),
	}
	auth, aerr := NewMutationAuthority(AuthorityConfig{
		Tick: FuncTick(func() uint64 { return env.tick }),
		Log:  env.log, Approvers: approvers,
		MaxIdempotency: 64, MaxEscrows: 64, StatePath: statePath,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	authRules := []PolicyRule2{{
		PolicyRule: PolicyRule{
			ResourceID: 7, AllowedOps: 0x7, MaxAmountMinor: 1000, SpendLimitMinor: 100000,
			RateLimit: 1000, MaxCallsPerWindow: 2, WindowMs: 1000,
		},
	}}
	raw, berr := BuildPolicy2(1, 1, 1, 5000, 900000, 0x7, authRules)
	if berr != nil {
		t.Fatal(berr)
	}
	if err := auth.ApplyPolicy(raw, 0); err != nil {
		t.Fatal(err)
	}
	env.tick = 100
	for i := byte(1); i <= 3; i++ {
		resp, err := auth.Submit(testEnvelope(t, OpcodeAuthorizeMutation, 0, 1, 0, uint64(i), 10, 7, i, []byte("x")))
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
		if i < 3 && resp.Decision() != DecisionAllow {
			t.Fatalf("submit %d denied: %s", i, ReasonName(resp.Reason()))
		}
		if i == 3 && (resp.Decision() != DecisionDeny || resp.Reason() != ReasonVelocityTripped) {
			t.Fatalf("third submit not velocity denied: %s", ReasonName(resp.Reason()))
		}
	}
	scopeHex := hex.EncodeToString(scope[:])
	status := auth.CircuitStatus()
	if len(status) == 0 {
		t.Fatal("authority circuit status empty after trip")
	}
	for _, e := range status {
		if e.Scope != scopeHex {
			t.Fatalf("tripped entry missing scope attribution: %+v", e)
		}
	}
	persisted, perr := ReadAuthorityCircuitStatus(statePath)
	if perr != nil || len(persisted) == 0 {
		t.Fatalf("persisted circuit status: %v %+v", perr, persisted)
	}
	for _, e := range persisted {
		if e.Scope != scopeHex {
			t.Fatalf("persisted entry missing scope attribution: %+v", e)
		}
	}
	// Reset with zero sleep; immediately status and persisted state are clean.
	if ok, rerr := auth.ResetCircuit(scopeHex); rerr != nil || !ok {
		t.Fatalf("ResetCircuit: ok=%v err=%v", ok, rerr)
	}
	if got := auth.CircuitStatus(); len(got) != 0 {
		t.Fatalf("authority status not immediately clean: %+v", got)
	}
	if got, gerr := ReadAuthorityCircuitStatus(statePath); gerr != nil || len(got) != 0 {
		t.Fatalf("persisted status not immediately clean: %v %+v", gerr, got)
	}
	// Same tick, same window_ms: one new call succeeds.
	resp, err := auth.Submit(testEnvelope(t, OpcodeAuthorizeMutation, 0, 1, 0, 4, 10, 7, 4, []byte("x")))
	if err != nil || resp.Decision() != DecisionAllow {
		t.Fatalf("post-reset single call denied: %v %s", err, ReasonName(resp.Reason()))
	}
	// Fresh burst trips deterministically within the same window.
	resp, err = auth.Submit(testEnvelope(t, OpcodeAuthorizeMutation, 0, 1, 0, 5, 10, 7, 5, []byte("x")))
	if err != nil || resp.Decision() != DecisionAllow {
		t.Fatalf("post-reset second call denied: %v %s", err, ReasonName(resp.Reason()))
	}
	resp, err = auth.Submit(testEnvelope(t, OpcodeAuthorizeMutation, 0, 1, 0, 6, 10, 7, 6, []byte("x")))
	if err != nil || resp.Decision() != DecisionDeny || resp.Reason() != ReasonVelocityTripped {
		t.Fatalf("post-reset burst did not trip: %v %s", err, ReasonName(resp.Reason()))
	}
	// Offline reset path removes both scope and slot entries for the lease.
	if _, oerr := ResetAuthorityStateCircuit(statePath, scopeHex); oerr != nil {
		t.Fatal(oerr)
	}
	if got, gerr := ReadAuthorityCircuitStatus(statePath); gerr != nil || len(got) != 0 {
		t.Fatalf("offline reset left entries: %v %+v", gerr, got)
	}
}
