// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"testing"
)

// Abstract bounded state model for escrow/fencing/receipt transitions.
// Events are enumerated exhaustively up to depth 6.
type modelState struct {
	esc      uint8 // 0 none, 1 pending, 2 approved, 3 committed, 4 expired, 5 aborted
	token    uint8
	receipts uint8
	effects  uint8
	epoch    uint8
}

func modelTransitions(s modelState) []modelState {
	out := make([]modelState, 0, 7)
	// allowCommit: consumes a token, appends receipt, starts effect.
	if s.token < 2 && s.receipts < 2 && s.effects < 2 {
		n := s
		n.token++
		n.receipts++
		n.effects++
		out = append(out, n)
	}
	// escrowCreate: consumes a token, no receipt/effect.
	if s.token < 2 && (s.esc == 0 || s.esc == 3 || s.esc == 4 || s.esc == 5) {
		n := s
		n.token++
		n.esc = 1
		out = append(out, n)
	}
	// approve: pending -> approved.
	if s.esc == 1 {
		n := s
		n.esc = 2
		out = append(out, n)
	}
	// releaseCommit: only from approved with a token and receipt capacity.
	if s.esc == 2 && s.token >= 1 && s.receipts < 2 && s.effects < 2 {
		n := s
		n.esc = 3
		n.receipts++
		n.effects++
		out = append(out, n)
	}
	// expire: pending or approved -> expired.
	if s.esc == 1 || s.esc == 2 {
		n := s
		n.esc = 4
		out = append(out, n)
	}
	// policyChange: epoch increments by one.
	if s.epoch < 2 {
		n := s
		n.epoch++
		out = append(out, n)
	}
	// recover: pending/approved -> aborted, never effect.
	if s.esc == 1 || s.esc == 2 {
		n := s
		n.esc = 5
		out = append(out, n)
	}
	return out
}

func modelInvariants(s modelState) (string, bool) {
	if s.effects > s.receipts {
		return "effect without receipt", false
	}
	if s.esc == 3 && (s.effects == 0 || s.receipts == 0) {
		return "escrow committed without receipt/effect", false
	}
	if s.token > 2 || s.receipts > 2 || s.effects > 2 || s.epoch > 2 || s.esc > 5 {
		return "state out of bounds", false
	}
	return "", true
}

func TestModelCheckAbstractEscrowAndEpoch(t *testing.T) {
	const maxDepth = 6
	start := modelState{}
	visited := map[modelState]int{start: 0}
	frontier := []modelState{start}
	transitions := 0
	for depth := 1; depth <= maxDepth; depth++ {
		next := make([]modelState, 0)
		for _, s := range frontier {
			for _, n := range modelTransitions(s) {
				transitions++
				if why, ok := modelInvariants(n); !ok {
					t.Fatalf("forbidden transition %+v -> %+v: %s", s, n, why)
				}
				// Forbidden direct transitions: effects never increase without receipts.
				if n.effects > s.effects && n.receipts <= s.receipts {
					t.Fatalf("effect increased without receipt: %+v -> %+v", s, n)
				}
				if n.receipts < s.receipts || n.token < s.token || n.epoch < s.epoch {
					t.Fatalf("monotonic field decreased: %+v -> %+v", s, n)
				}
				if n.epoch > s.epoch && n.epoch != s.epoch+1 {
					t.Fatalf("epoch increment > 1: %+v -> %+v", s, n)
				}
				// Escrow can only commit from approved state.
				if n.esc == 3 && s.esc != 3 && s.esc != 2 {
					t.Fatalf("escrow committed without approval: %+v -> %+v", s, n)
				}
				if _, seen := visited[n]; !seen {
					visited[n] = depth
					next = append(next, n)
				}
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	t.Logf("model check bounds: max_depth=%d events=7 visited_states=%d transitions=%d", maxDepth, len(visited), transitions)
	if len(visited) < 20 || transitions < 100 {
		t.Fatalf("model exploration too small: states=%d transitions=%d", len(visited), transitions)
	}
}

func TestModelSnapshotEpochMonotonic(t *testing.T) {
	privs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	rl, err := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: privs[0], WitnessSigners: wPrivs, WitnessPubs: wPubs,
	})
	if err != nil {
		t.Fatal(err)
	}
	tick := uint64(0)
	auth, aerr := NewMutationAuthority(AuthorityConfig{
		Tick: FuncTick(func() uint64 { return tick }),
		Log:  rl,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	var snapshots []*Snapshot
	rules := []PolicyRule{{ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1000, RateLimit: 1000, EscrowThresholdMinor: 500}}
	for epoch := uint64(1); epoch <= 50; epoch++ {
		raw, berr := BuildPolicy(epoch, epoch, epoch, 5000, 900000, 7, rules)
		if berr != nil {
			t.Fatal(berr)
		}
		tick = epoch * 10
		if aerr := auth.ApplyPolicy(raw, tick); aerr != nil {
			t.Fatalf("apply epoch %d: %v", epoch, aerr)
		}
		s := auth.Snapshot()
		if s.AuthorityEpoch != epoch || s.PolicyEpoch != epoch || s.MinPolicyEpoch != epoch {
			t.Fatalf("snapshot epoch mismatch at %d: %+v", epoch, s)
		}
		snapshots = append(snapshots, s)
	}
	// Old snapshots remain immutable and internally consistent.
	for i, s := range snapshots {
		if s.AuthorityEpoch != uint64(i+1) || s.PolicyEpoch != uint64(i+1) || s.PolicyEpoch < s.MinPolicyEpoch {
			t.Fatalf("old snapshot %d mutated: %+v", i, s)
		}
	}
	// Reject non-monotonic authority epoch.
	rawBad, _ := BuildPolicy(52, 52, 52, 5000, 900000, 7, rules)
	if aerr := auth.ApplyPolicy(rawBad, 1000); aerr == nil || aerr.Code != ErrAuthorityEpoch {
		t.Fatalf("skipped epoch accepted: %v", aerr)
	}
}

// TestModelAuthoritySimulation drives the real authority through a bounded
// deterministic sequence and checks state invariants after every step.
func TestModelAuthoritySimulation(t *testing.T) {
	privs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	sink := &MemorySink{}
	rl, err := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: privs[0], WitnessSigners: wPrivs, WitnessPubs: wPubs,
		CheckpointEntries: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	tick := uint64(0)
	approverPriv := testPriv(123)
	approverID := [16]byte{0x42}
	approvers := map[[16]byte]ed25519.PublicKey{approverID: approverPriv.Public().(ed25519.PublicKey)}
	auth, aerr := NewMutationAuthority(AuthorityConfig{
		Tick:      FuncTick(func() uint64 { return tick }),
		Log:       rl,
		Approvers: approvers,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	rules := []PolicyRule{
		{ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 100000, SpendLimitMinor: 1000000, RateLimit: 1000, EscrowThresholdMinor: 500},
		{ResourceID: 8, AllowedOps: 7, MaxAmountMinor: 100000, SpendLimitMinor: 1000000, RateLimit: 1000, EscrowThresholdMinor: 0},
	}
	policyRaw, berr := BuildPolicy(1, 1, 1, 5000, 900000, 7, rules)
	if berr != nil {
		t.Fatal(berr)
	}
	if err := auth.ApplyPolicy(policyRaw, 0); err != nil {
		t.Fatal(err)
	}
	var w [16]byte
	w[0] = 0xAA
	var expectedSpend7, expectedSpend8 int64
	var maxSeq uint64
	var lastLeaf [32]byte
	lastLogSize := uint64(0)
	highest7, highest8 := uint64(0), uint64(0)
	type pendingEscrow struct {
		key      [16]byte
		token    uint64
		expires  uint64
		approved bool
	}
	var pending *pendingEscrow
	nextKey := uint64(1)
	makeKey := func(n uint64) [16]byte {
		var k [16]byte
		for i := 0; i < 8; i++ {
			k[i] = byte(n >> (8 * i))
		}
		k[15] = 0x55
		return k
	}
	// Deterministic LCG.
	state := uint64(0x12345678)
	nextRand := func() uint64 {
		state = state*6364136223846793005 + 1442695040888963407
		return state >> 33
	}
	checkInvariants := func(step int) {
		snap := auth.Snapshot()
		if snap.Rules[0].SpentMinor != expectedSpend7 || snap.Rules[1].SpentMinor != expectedSpend8 {
			t.Fatalf("step %d: spend mismatch got (%d,%d) want (%d,%d)", step, snap.Rules[0].SpentMinor, snap.Rules[1].SpentMinor, expectedSpend7, expectedSpend8)
		}
		wi := snap.findWorkload(w)
		if wi < 0 || snap.Workloads[wi].LastSequence != maxSeq {
			t.Fatalf("step %d: workload sequence mismatch: %+v want %d", step, snap.Workloads, maxSeq)
		}
		// Validate all new log entries chain correctly.
		for seq := lastLogSize + 1; seq <= rl.Size(); seq++ {
			raw, _ := rl.Entry(seq)
			e, derr := DecodeReceiptEntry(raw)
			if derr != nil {
				t.Fatalf("step %d: entry %d decode: %v", step, seq, derr)
			}
			if e.Sequence != seq || e.PrevEntryHash != lastLeaf || e.OutcomeCode != OutcomeCommitted {
				t.Fatalf("step %d: entry %d chain mismatch", step, seq)
			}
			lastLeaf = LeafHash(raw)
		}
		lastLogSize = rl.Size()
	}
	const steps = 150
	for step := 0; step < steps; step++ {
		tick += 100
		if tick%2000 == 0 {
			if err := auth.RenewLease(tick); err != nil {
				t.Fatalf("step %d: renew lease at %d: %v", step, tick, err)
			}
		}
		r := nextRand() % 100
		switch {
		case r < 45:
			maxSeq++
			key := makeKey(nextKey)
			nextKey++
			env, _ := BuildEnvelope(1, 0, 1, 0, maxSeq, 10, w, 8, key, nil)
			resp, serr := auth.Submit(env)
			if serr != nil || resp.Decision() != DecisionAllow {
				t.Fatalf("step %d allow: %+v %v", step, resp, serr)
			}
			if resp.FencingToken() < highest8 {
				t.Fatalf("step %d token regressed", step)
			}
			highest8 = resp.FencingToken()
			expectedSpend8 += 10
		case r < 65 && pending == nil:
			maxSeq++
			key := makeKey(nextKey)
			nextKey++
			env, _ := BuildEnvelope(1, 0, 1, 0, maxSeq, 600, w, 7, key, []byte("e"))
			resp, serr := auth.Submit(env)
			if serr != nil || resp.Decision() != DecisionEscrow {
				t.Fatalf("step %d escrow: %+v %v", step, resp, serr)
			}
			if resp.FencingToken() < highest7 {
				t.Fatalf("step %d token regressed", step)
			}
			highest7 = resp.FencingToken()
			pending = &pendingEscrow{key: key, token: resp.FencingToken(), expires: tick + 900000}
		case pending != nil && !pending.approved:
			// Build approval from the escrow request digest (payload digest).
			escEnv, _ := BuildEnvelope(1, 0, 1, 0, maxSeq, 600, w, 7, pending.key, []byte("e"))
			ev, _ := ParseEnvelope(escEnv)
			appr := &Approval{
				RequestDigest: ev.RequestDigest, IdempotencyKey: pending.key, FencingToken: pending.token,
				PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: pending.expires, ApproverID: approverID,
			}
			if serr := SignApproval(appr, approverPriv); serr != nil {
				t.Fatal(serr)
			}
			raw := EncodeApproval(appr)
			if aerr := auth.Approve(raw[:]); aerr != nil {
				t.Fatalf("step %d approve: %v", step, aerr)
			}
			pending.approved = true
		case pending != nil && pending.approved:
			maxSeq++
			env, _ := BuildEnvelope(3, 0, 1, pending.token, maxSeq, 600, w, 7, pending.key, []byte("e"))
			resp, serr := auth.Submit(env)
			if serr != nil || resp.Decision() != DecisionAllow {
				t.Fatalf("step %d release: %+v %v", step, resp, serr)
			}
			expectedSpend7 += 600
			pending = nil
		default:
			// No-op step.
		}
		checkInvariants(step)
	}
	if pending != nil && pending.approved {
		maxSeq++
		env, _ := BuildEnvelope(3, 0, 1, pending.token, maxSeq, 600, w, 7, pending.key, []byte("e"))
		if resp, serr := auth.Submit(env); serr != nil || resp.Decision() != DecisionAllow {
			t.Fatalf("final release: %+v %v", resp, serr)
		}
		expectedSpend7 += 600
		checkInvariants(steps)
	}
	t.Logf("authority simulation: steps=%d receipts=%d spend7=%d spend8=%d highestTokens=(%d,%d)", steps, rl.Size(), expectedSpend7, expectedSpend8, highest7, highest8)
	if rl.Size() == 0 {
		t.Fatal("simulation produced no receipts")
	}
}
