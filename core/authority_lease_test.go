// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func TestAuthorityLeaseRenewalAndLapseRecoveryDurations(t *testing.T) {
	for _, ttl := range []uint64{5000, 60000, 300000, 3600000} {
		policyBytes, berr := BuildPolicy2(1, 1, 1, ttl, 900000, 0x0007, []PolicyRule2{{
			PolicyRule: PolicyRule{ResourceID: 7, AllowedOps: 0x0007, MaxAmountMinor: 1000, SpendLimitMinor: 1000, RateLimit: 100, EscrowThresholdMinor: 500},
		}})
		if berr != nil {
			t.Fatal(berr)
		}
		log, lerr := NewReceiptLog(ReceiptLogConfig{Sink: &MemorySink{}, LogSigner: testPriv(0x21), Suite: DefaultSuitePolicy(), CheckpointEntries: 1 << 30, MaxBytes: 64 << 20})
		if lerr != nil {
			t.Fatal(lerr)
		}
		var now uint64 = 1000
		auth, aerr := NewMutationAuthority(AuthorityConfig{Tick: FuncTick(func() uint64 { return now }), Log: log})
		if aerr != nil {
			t.Fatal(aerr)
		}
		if err := auth.ApplyPolicy(policyBytes, now); err != nil {
			t.Fatal(err)
		}
		var wl, idem1, idem2 [16]byte
		wl[0] = 7
		idem1[0] = 1
		idem2[0] = 2
		payload := []byte("lease")
		env1, _ := BuildEnvelope(OpcodeAuthorizeMutation, 0, 1, 0, 1, 10, wl, 7, idem1, payload)
		resp, err := auth.Submit(env1)
		if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 1 {
			t.Fatalf("ttl=%d first submit: %+v %v", ttl, resp, err)
		}
		// Renew before expiry (at expiry-1) respects RenewMinInterval.
		now = 1000 + ttl - 1
		if rerr := auth.RenewLease(now); rerr != nil {
			t.Fatalf("ttl=%d renew before expiry: %v", ttl, rerr)
		}
		if herr := auth.CheckLease(now); herr != nil {
			t.Fatalf("ttl=%d health after renew: %v", ttl, herr)
		}
		// Simulate host suspend/stall: clock jumps past expiry.
		now = 1000 + ttl - 1 + ttl + 5000
		if herr := auth.CheckLease(now); herr == nil || herr.Code != ErrLeaseExpired {
			t.Fatalf("ttl=%d lapsed health: %v", ttl, herr)
		}
		if rerr := auth.RecoverLease(now); rerr != nil {
			t.Fatalf("ttl=%d recover lease: %v", ttl, rerr)
		}
		if herr := auth.CheckLease(now); herr != nil {
			t.Fatalf("ttl=%d health after recover: %v", ttl, herr)
		}
		// Spend, rate, and fencing high-water are preserved across lapse.
		env2, _ := BuildEnvelope(OpcodeAuthorizeMutation, 0, 1, 0, 2, 15, wl, 7, idem2, payload)
		resp, err = auth.Submit(env2)
		if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 2 {
			t.Fatalf("ttl=%d post-recover submit: %+v %v", ttl, resp, err)
		}
		_, spent, rateUsed, _ := auth.Snapshot().lookupRule(7)
		if spent != 25 || rateUsed != 2 {
			t.Fatalf("ttl=%d state not preserved: spent=%d rate=%d", ttl, spent, rateUsed)
		}
		// Idempotent replay of the first envelope still returns its original token.
		resp, err = auth.Submit(env1)
		if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 1 {
			t.Fatalf("ttl=%d replay after recover: %+v %v", ttl, resp, err)
		}
	}
}
