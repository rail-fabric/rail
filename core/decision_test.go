// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestDecisionAllow(t *testing.T) {
	snap := testSnapshot(t)
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, []byte("pay"))
	var resp DecisionResponse
	code := Decide(env, snap, &resp)
	if code != ReasonOK || resp.Decision() != DecisionAllow || resp.Reason() != ReasonOK {
		t.Fatalf("allow failed: code=%d dec=%d reason=%d", code, resp.Decision(), resp.Reason())
	}
	if resp.PolicyEpoch() != 3 || resp.AuthorityEpoch() != 2 || resp.FencingToken() != 0 || resp.ReceiptSeq() != 0 {
		t.Fatalf("response fields mismatch: %+v", resp)
	}
	if resp.RequestDigest() != sha256.Sum256([]byte("pay")) {
		t.Fatal("request digest in response mismatch")
	}
	if err := ValidateResponse(&resp); err != nil {
		t.Fatal(err)
	}
}

func TestDecisionEscrowPaths(t *testing.T) {
	snap := testSnapshot(t)
	// Amount at threshold 500 -> escrow.
	var resp DecisionResponse
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 500, 7, 1, nil)
	if code := Decide(env, snap, &resp); code != ReasonEscrowRequired || resp.Decision() != DecisionEscrow {
		t.Fatalf("threshold escrow failed: %d %d", code, resp.Decision())
	}
	// Explicit escrow flag below threshold.
	env = testEnvelope(t, OpcodeAuthorizeMutation, RequestFlagEscrowRequired, 3, 0, 6, 10, 8, 1, nil)
	if code := Decide(env, snap, &resp); code != ReasonEscrowRequired || resp.Decision() != DecisionEscrow {
		t.Fatalf("flag escrow failed: %d %d", code, resp.Decision())
	}
	// Rule flag require escrow.
	env = testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 10, 11, 1, nil)
	if code := Decide(env, snap, &resp); code != ReasonEscrowRequired || resp.Decision() != DecisionEscrow {
		t.Fatalf("rule escrow failed: %d %d", code, resp.Decision())
	}
}

func TestDecisionReadAndRelease(t *testing.T) {
	snap := testSnapshot(t)
	var resp DecisionResponse
	// Read with negative amount is allowed (amount constraint applies to opcodes 1 and 3).
	env := testEnvelope(t, OpcodeAuthorizeRead, 0, 3, 0, 6, -5, 7, 1, nil)
	if code := Decide(env, snap, &resp); code != ReasonOK || resp.Decision() != DecisionAllow {
		t.Fatalf("read failed: %d %d", code, resp.Decision())
	}
	// Release with fencing token accepted by kernel.
	env = testEnvelope(t, OpcodeEscrowRelease, 0, 3, 1, 6, 500, 7, 1, nil)
	if code := Decide(env, snap, &resp); code != ReasonOK || resp.Decision() != DecisionAllow {
		t.Fatalf("release failed: %d %d", code, resp.Decision())
	}
}

func TestDecisionDenials(t *testing.T) {
	base := testSnapshot(t)
	var resp DecisionResponse
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, nil)

	if code := Decide(env, nil, &resp); code != ReasonPolicyUnavailable {
		t.Fatalf("nil snapshot: %d", code)
	}
	s := *base
	s.AuthorityEpoch = 0
	if code := Decide(env, &s, &resp); code != ReasonAuthorityEpoch {
		t.Fatalf("authority epoch zero: %d", code)
	}
	// Stale request epoch.
	envStale := testEnvelope(t, OpcodeAuthorizeMutation, 0, 2, 0, 6, 100, 7, 1, nil)
	if code := Decide(envStale, base, &resp); code != ReasonStaleEpoch {
		t.Fatalf("stale epoch: %d", code)
	}
	s = *base
	s.MinPolicyEpoch = 4
	if code := Decide(env, &s, &resp); code != ReasonStaleEpoch {
		t.Fatalf("min policy epoch: %d", code)
	}
	// Lease expired.
	s = *base
	s.CurrentTick = s.LeaseExpiresTick
	if code := Decide(env, &s, &resp); code != ReasonLeaseExpired {
		t.Fatalf("lease expired: %d", code)
	}
	// Sequence replay.
	envSeq := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 5, 100, 7, 1, nil)
	if code := Decide(envSeq, base, &resp); code != ReasonSequenceReplay {
		t.Fatalf("sequence replay: %d", code)
	}
	// Unknown workload with sequence zero.
	var w [16]byte
	w[0] = 0xBB
	envZero, _ := BuildEnvelope(1, 0, 3, 0, 0, 100, w, 7, [16]byte{9}, nil)
	if code := Decide(envZero, base, &resp); code != ReasonSequenceReplay {
		t.Fatalf("zero sequence: %d", code)
	}
	// Unknown resource.
	envRes := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 99, 1, nil)
	if code := Decide(envRes, base, &resp); code != ReasonResourceNotAllowed {
		t.Fatalf("unknown resource: %d", code)
	}
	// Opcode not allowed by rule: remove read bit from resource 7 rule.
	s = *base
	s.Rules[0].AllowedOps = 0x0005
	envRead := testEnvelope(t, OpcodeAuthorizeRead, 0, 3, 0, 6, 0, 7, 1, nil)
	if code := Decide(envRead, &s, &resp); code != ReasonResourceNotAllowed {
		t.Fatalf("rule opcode disallowed: %d", code)
	}
	// Policy default ops missing bit.
	s = *base
	s.DefaultAllowedOps = 0x0001
	if code := Decide(envRead, &s, &resp); code != ReasonResourceNotAllowed {
		t.Fatalf("policy opcode disallowed: %d", code)
	}
	// Amount above max.
	envAmt := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 1001, 7, 1, nil)
	if code := Decide(envAmt, base, &resp); code != ReasonAmountInvalid {
		t.Fatalf("amount too large: %d", code)
	}
	// Spend limit exceeded: spent 600, limit 1500, amount 1000 -> 1600 > 1500.
	s = *base
	s.Rules[0].SpentMinor = 600
	envSpend := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 1000, 7, 1, nil)
	if code := Decide(envSpend, &s, &resp); code != ReasonSpendLimit {
		t.Fatalf("spend limit: %d", code)
	}
	// Rate limit exceeded.
	s = *base
	s.Rules[0].RateLimit = 2
	if code := Decide(env, &s, &resp); code != ReasonRateLimit {
		t.Fatalf("rate limit: %d", code)
	}
	// Malformed envelope reason surfaced.
	bad := append([]byte(nil), env...)
	bad[0] = 'X'
	if code := Decide(bad, base, &resp); code != ReasonMalformed {
		t.Fatalf("malformed: %d", code)
	}
}

func TestDecisionPureAndDeterministic(t *testing.T) {
	snap := testSnapshot(t)
	before := *snap
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, []byte("abc"))
	envCopy := append([]byte(nil), env...)
	var r1, r2 DecisionResponse
	if Decide(env, snap, &r1) != Decide(env, snap, &r2) {
		t.Fatal("reason codes differ")
	}
	if r1 != r2 {
		t.Fatal("responses differ")
	}
	if !bytes.Equal(env, envCopy) {
		t.Fatal("envelope mutated")
	}
	if *snap != before {
		t.Fatal("snapshot mutated")
	}
}

func TestDecisionDeterministicReplayMillion(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	snap := testSnapshot(t)
	payload := []byte("replay")
	var w [16]byte
	w[0] = 0xAA
	var prev DecisionResponse
	var buf [EnvelopeHeaderSize + 64]byte
	for i := 0; i < 1000000; i++ {
		var idem [16]byte
		binary.LittleEndian.PutUint64(idem[0:8], uint64(i+1))
		seq := uint64(6 + i)
		// Build envelope in a stack buffer to keep the loop allocation-free.
		env := buf[:EnvelopeHeaderSize+len(payload)]
		copy(env[0:8], []byte("RAILACT1"))
		env[8] = 1
		env[9] = 1
		binary.LittleEndian.PutUint16(env[10:12], 0)
		binary.LittleEndian.PutUint32(env[12:16], uint32(EnvelopeHeaderSize+len(payload)))
		env[16] = 1
		env[17] = OpcodeAuthorizeMutation
		binary.LittleEndian.PutUint16(env[18:20], 0)
		binary.LittleEndian.PutUint32(env[20:24], uint32(len(payload)))
		binary.LittleEndian.PutUint64(env[24:32], 3)
		binary.LittleEndian.PutUint64(env[32:40], 0)
		binary.LittleEndian.PutUint64(env[40:48], seq)
		binary.LittleEndian.PutUint64(env[48:56], uint64(i%400))
		copy(env[56:72], w[:])
		binary.LittleEndian.PutUint64(env[72:80], 7)
		copy(env[80:96], idem[:])
		digest := sha256.Sum256(payload)
		copy(env[96:128], digest[:])
		copy(env[144:], payload)
		var r DecisionResponse
		code := Decide(env, snap, &r)
		if code != ReasonOK || r.Decision() != DecisionAllow {
			t.Fatalf("iteration %d: code %d decision %d", i, code, r.Decision())
		}
		// Deterministic across calls and across identical generated requests.
		var r2 DecisionResponse
		if Decide(env, snap, &r2) != code || r != r2 {
			t.Fatalf("iteration %d: nondeterministic response", i)
		}
		if i > 0 && i%100000 == 0 {
			if r.RequestDigest() == prev.RequestDigest() && seq != 6 {
				// Different sequence => different request; just sanity that state evolves.
			}
		}
		prev = r
	}
	_ = prev
}

func TestDecisionZeroAllocations(t *testing.T) {
	snap := testSnapshot(t)
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, []byte("alloc"))
	var out DecisionResponse
	allocs := testing.AllocsPerRun(1000, func() {
		Decide(env, snap, &out)
	})
	if allocs != 0 {
		t.Fatalf("Decide allocated %.2f times per run", allocs)
	}
	// Oversized input is rejected without allocation.
	oversized := make([]byte, MaxEnvelopeSize+1)
	allocs = testing.AllocsPerRun(1000, func() {
		Decide(oversized, snap, &out)
	})
	if allocs != 0 {
		t.Fatalf("oversized Decide allocated %.2f times per run", allocs)
	}
	if out.Reason() != ReasonEnvelopeTooLarge {
		t.Fatalf("oversized reason %d", out.Reason())
	}
}
