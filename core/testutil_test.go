// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"testing"
)

func testKeys(seedBase byte, n int) ([]ed25519.PrivateKey, []ed25519.PublicKey) {
	privs := make([]ed25519.PrivateKey, n)
	pubs := make([]ed25519.PublicKey, n)
	for i := 0; i < n; i++ {
		seed := make([]byte, ed25519.SeedSize)
		for j := range seed {
			seed[j] = seedBase + byte(i*17+j)
		}
		privs[i] = ed25519.NewKeyFromSeed(seed)
		pubs[i] = privs[i].Public().(ed25519.PublicKey)
	}
	return privs, pubs
}

func mustPolicy(t *testing.T, epoch, authEpoch uint64) (*CompiledPolicy, []byte) {
	t.Helper()
	rules := []PolicyRule{
		{
			ResourceID:           7,
			AllowedOps:           0x0007,
			Flags:                0,
			MaxAmountMinor:       1000,
			SpendLimitMinor:      1500,
			RateLimit:            100,
			EscrowThresholdMinor: 500,
		},
		{
			ResourceID:           8,
			AllowedOps:           0x0007,
			Flags:                0,
			MaxAmountMinor:       1000,
			SpendLimitMinor:      1500,
			RateLimit:            100,
			EscrowThresholdMinor: 0,
		},
		{
			ResourceID:           11,
			AllowedOps:           0x0007,
			Flags:                PolicyRuleFlagRequireEscrow,
			MaxAmountMinor:       1000,
			SpendLimitMinor:      1500,
			RateLimit:            100,
			EscrowThresholdMinor: 0,
		},
	}
	raw, err := BuildPolicy(epoch, authEpoch, epoch, 5000, 900000, 0x0007, rules)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}

func testSnapshot(t *testing.T) *Snapshot {
	t.Helper()
	p, _ := mustPolicy(t, 3, 2)
	s := NewSnapshot(p, 100)
	s.Rules[0].SpentMinor = 200
	s.Rules[0].RateUsed = 2
	s.WorkloadCount = 1
	s.Workloads[0] = WorkloadState{WorkloadID: [16]byte{0xAA}, LastSequence: 5}
	return s
}

func testEnvelope(t *testing.T, opcode uint8, flags uint16, policyEpoch, fencing, seq uint64, amount int64, resource uint64, idem byte, payload []byte) []byte {
	t.Helper()
	var w [16]byte
	w[0] = 0xAA
	var k [16]byte
	k[0] = idem
	k[15] = 0x55
	env, err := BuildEnvelope(opcode, flags, policyEpoch, fencing, seq, amount, w, resource, k, payload)
	if err != nil {
		t.Fatalf("build envelope: %v", err)
	}
	return env
}

func testEntry(seq uint64, prev [32]byte, token uint64, idem byte) *ReceiptEntry {
	var key [16]byte
	key[0] = idem
	e := &ReceiptEntry{
		PrevEntryHash:  prev,
		Sequence:       seq,
		FencingToken:   token,
		IdempotencyKey: key,
		AuthorityEpoch: 1,
		OutcomeCode:    OutcomeCommitted,
	}
	for i := range e.ActionDigest {
		e.ActionDigest[i] = byte(i + 1)
		e.DecisionDigest[i] = byte(i + 2)
		e.PolicyHash[i] = byte(i + 3)
	}
	return e
}
