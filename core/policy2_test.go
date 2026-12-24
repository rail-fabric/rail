// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"testing"
)

func buildLargePolicy2(t *testing.T, n int) ([]byte, []PolicyRule2) {
	t.Helper()
	rules := make([]PolicyRule2, n)
	for i := 0; i < n; i++ {
		rules[i] = PolicyRule2{
			PolicyRule: PolicyRule{
				ResourceID:           uint64(i + 1),
				AllowedOps:           0x0007,
				MaxAmountMinor:       1000000,
				SpendLimitMinor:      10000000,
				RateLimit:            1000,
				EscrowThresholdMinor: 500000,
			},
			AllowedMethods: 0x3e,
			MaxBodyBytes:   65536,
			PathPrefix:     "/v1/",
		}
	}
	b, err := BuildPolicy2(2, 1, 0, 5000, 900000, 0x0007, rules)
	if err != nil {
		t.Fatalf("build policy2: %v", err)
	}
	return b, rules
}

func TestPolicy2LargeArena(t *testing.T) {
	const n = MaxPolicy2Rules
	b, rules := buildLargePolicy2(t, n)
	if len(b) != Policy2HardCapBytes {
		t.Fatalf("arena size %d want %d", len(b), Policy2HardCapBytes)
	}
	p, err := ParsePolicy2(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.RuleCount != n || len(p.Rules) != n || len(p.Index) != n {
		t.Fatalf("rule count %d/%d/%d", p.RuleCount, len(p.Rules), len(p.Index))
	}
	if p.Rules[0].ResourceID != 1 || p.Rules[n-1].ResourceID != uint64(n) {
		t.Fatal("rule order mismatch")
	}
	if p.Rules[n-1].PathPrefix != "/v1/" || p.Rules[n-1].MaxBodyBytes != 65536 || p.Rules[n-1].AllowedMethods != 0x3e {
		t.Fatalf("constraints not preserved: %+v", p.Rules[n-1])
	}
	if p.Hash != Policy2Hash(b) {
		t.Fatal("hash mismatch")
	}
	// Snapshot and constraint evaluation.
	snap := &Snapshot{Rules2: &Policy2Table{Rules: p.Rules, Usage: map[uint64]Policy2Usage{}, Hash: p.Hash}}
	if code := CheckRuleConstraints(snap, 77777, EgressMethodGET, "/v1/items/42", 128); code != ReasonOK {
		t.Fatalf("allowed check: %v", code)
	}
	if code := CheckRuleConstraints(snap, 77777, 9, "/v1/items", 1); code != ReasonCapabilityDenied {
		t.Fatalf("bad method: %v", code)
	}
	if code := CheckRuleConstraints(snap, 77777, EgressMethodPOST, "/v2/items", 1); code != ReasonCapabilityDenied {
		t.Fatalf("bad path: %v", code)
	}
	if code := CheckRuleConstraints(snap, 77777, EgressMethodPOST, "/v1/items", 65537); code != ReasonCapabilityDenied {
		t.Fatalf("bad body: %v", code)
	}
	if code := CheckRuleConstraints(snap, 9999999, EgressMethodGET, "/v1/items", 1); code != ReasonResourceNotAllowed {
		t.Fatalf("missing resource: %v", code)
	}
	// Binary search boundary checks.
	for _, id := range []uint64{1, 2, 50000, uint64(n - 1), uint64(n)} {
		if code := CheckRuleConstraints(snap, id, EgressMethodGET, "/v1/x", 0); code != ReasonOK {
			t.Fatalf("resource %d rejected: %v", id, code)
		}
	}
	// Zero allocations on the steady-state lookup/constraint path.
	allocs := testing.AllocsPerRun(2000, func() {
		if CheckRuleConstraints(snap, 77777, EgressMethodPOST, "/v1/items", 256) != ReasonOK {
			t.Fatal("unexpected deny")
		}
	})
	if allocs != 0 {
		t.Fatalf("CheckRuleConstraints allocated %.1f times per run", allocs)
	}
	// Rule 1 has no constraints when zeroed.
	rules[0].AllowedMethods = 0
	rules[0].MaxBodyBytes = 0
	rules[0].PathPrefix = ""
	// (in-memory copy only; arena rules are immutable)
	r2 := p.Rules[0]
	r2.AllowedMethods, r2.MaxBodyBytes, r2.PathPrefix = 0, 0, ""
	snapUnconstrained := &Snapshot{Rules2: &Policy2Table{Rules: []PolicyRule2{r2}, Usage: map[uint64]Policy2Usage{}}}
	if code := CheckRuleConstraints(snapUnconstrained, 1, EgressMethodDELETE, "/anything", 1<<20); code != ReasonOK {
		t.Fatalf("unconstrained rule: %v", code)
	}
}

func BenchmarkPolicy2Lookup100k(b *testing.B) {
	rules := make([]PolicyRule2, MaxPolicy2Rules)
	for i := range rules {
		rules[i] = PolicyRule2{
			PolicyRule:     PolicyRule{ResourceID: uint64(i + 1), AllowedOps: 0x7, MaxAmountMinor: 1 << 20, SpendLimitMinor: 1 << 30},
			AllowedMethods: 0x3e,
			MaxBodyBytes:   65536,
			PathPrefix:     "/v1/",
		}
	}
	buf, err := BuildPolicy2(2, 1, 0, 5000, 900000, 0x7, rules)
	if err != nil {
		b.Fatal(err)
	}
	p, err := ParsePolicy2(buf)
	if err != nil {
		b.Fatal(err)
	}
	snap := &Snapshot{Rules2: &Policy2Table{Rules: p.Rules, Usage: map[uint64]Policy2Usage{}, Hash: p.Hash}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := uint64((i*7919)%MaxPolicy2Rules) + 1
		if CheckRuleConstraints(snap, id, EgressMethodPOST, "/v1/items/abc", 512) != ReasonOK {
			b.Fatal("denied")
		}
	}
}

func TestPolicy2ValidationAndTamper(t *testing.T) {
	rules := []PolicyRule2{
		{PolicyRule: PolicyRule{ResourceID: 10, AllowedOps: 0x7, MaxAmountMinor: 100, SpendLimitMinor: 1000}, AllowedMethods: 0x04, PathPrefix: "/a"},
		{PolicyRule: PolicyRule{ResourceID: 20, AllowedOps: 0x7, MaxAmountMinor: 100, SpendLimitMinor: 1000}},
	}
	b, err := BuildPolicy2(2, 1, 0, 5000, 900000, 0x7, rules)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy2(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.RuleCount != 2 || p.Rules[0].PathPrefix != "/a" || p.Rules[0].AllowedMethods != 0x04 {
		t.Fatal("parse mismatch")
	}
	// Integration through ParsePolicy/NewSnapshot.
	cp, perr := ParsePolicy(b)
	if perr != nil {
		t.Fatalf("ParsePolicy v2: %v", perr)
	}
	if cp.V2 == nil || cp.RuleCount != 2 || cp.Hash != Policy2Hash(b) {
		t.Fatal("compiled v2 mismatch")
	}
	snap := NewSnapshot(cp, 100)
	if snap.Rules2 == nil || len(snap.Rules2.Rules) != 2 {
		t.Fatal("snapshot rules2 missing")
	}
	if code := CheckRuleConstraints(snap, 10, EgressMethodGET, "/a/b", 1); code != ReasonCapabilityDenied {
		t.Fatalf("method mask: %v", code)
	}
	if code := CheckRuleConstraints(snap, 10, EgressMethodPOST, "/a/b", 1); code != ReasonOK {
		t.Fatalf("allowed post: %v", code)
	}
	if code := CheckRuleConstraints(snap, 20, EgressMethodDELETE, "/z", 999999); code != ReasonOK {
		t.Fatalf("unconstrained second rule: %v", code)
	}
	// Build rejections.
	bad := [][]PolicyRule2{
		{},
		{{PolicyRule: PolicyRule{ResourceID: 0}}},
		{{PolicyRule: PolicyRule{ResourceID: 5}}, {PolicyRule: PolicyRule{ResourceID: 5}}},
		{{PolicyRule: PolicyRule{ResourceID: 5}, PathPrefix: "relative"}},
		{{PolicyRule: PolicyRule{ResourceID: 5}, PathPrefix: "/12345678901234567890123456789"}},
		{{PolicyRule: PolicyRule{ResourceID: 5}, AllowedMethods: 0x80}},
		{{PolicyRule: PolicyRule{ResourceID: 5}, MaxBodyBytes: MaxStreamBodyBytes + 1}},
	}
	for i, r := range bad {
		if _, e := BuildPolicy2(2, 1, 0, 5000, 900000, 0x7, r); e == nil {
			t.Fatalf("bad build %d accepted", i)
		}
	}
	// Tamper rejections on parse.
	mut := func(f func([]byte)) []byte {
		c := append([]byte(nil), b...)
		f(c)
		return c
	}
	cases := [][]byte{
		b[:len(b)-1],
		append(append([]byte(nil), b...), 0),
		mut(func(c []byte) { c[0] = 'X' }),
		mut(func(c []byte) { c[8] = 2 }),
		mut(func(c []byte) { c[9] = 2 }),
		mut(func(c []byte) { binary.LittleEndian.PutUint16(c[10:12], 1) }),
		mut(func(c []byte) { binary.LittleEndian.PutUint16(c[66:68], 1) }),
		mut(func(c []byte) { c[72] = 1 }),
		mut(func(c []byte) { binary.LittleEndian.PutUint32(c[12:16], 0) }),
		mut(func(c []byte) { binary.LittleEndian.PutUint32(c[12:16], MaxPolicy2Rules+1) }),
		mut(func(c []byte) { binary.LittleEndian.PutUint32(c[16:20], Policy2HeaderSize+1) }),
		mut(func(c []byte) { binary.LittleEndian.PutUint32(c[20:24], Policy2HeaderSize) }),
		mut(func(c []byte) { binary.LittleEndian.PutUint32(c[68:72], uint32(len(b)-1)) }),
		mut(func(c []byte) {
			// Corrupt second rule resource id ordering (rules section start + rule size + 0).
			off := Policy2HeaderSize + 2*Policy2IndexSize + Policy2RuleSize
			binary.LittleEndian.PutUint64(c[off:off+8], 5)
		}),
		mut(func(c []byte) {
			// Corrupt index offset.
			binary.LittleEndian.PutUint32(c[Policy2HeaderSize+8:Policy2HeaderSize+12], 7)
		}),
		mut(func(c []byte) {
			// Corrupt rule path prefix to not start with '/'.
			off := Policy2HeaderSize + 2*Policy2IndexSize + 52
			c[off] = 'x'
		}),
		mut(func(c []byte) {
			// Corrupt rule allowed methods bits.
			off := Policy2HeaderSize + 2*Policy2IndexSize + 44
			binary.LittleEndian.PutUint32(c[off:off+4], 0x80)
		}),
		mut(func(c []byte) {
			// Corrupt rule max body bytes.
			off := Policy2HeaderSize + 2*Policy2IndexSize + 48
			binary.LittleEndian.PutUint32(c[off:off+4], MaxStreamBodyBytes+1)
		}),
		mut(func(c []byte) {
			// Corrupt rule escrow threshold > max amount.
			off := Policy2HeaderSize + 2*Policy2IndexSize + 36
			binary.LittleEndian.PutUint64(c[off:off+8], 1000000)
		}),
	}
	for i, c := range cases {
		if _, e := ParsePolicy2(c); e == nil {
			t.Fatalf("tampered arena %d accepted", i)
		}
	}
	if PolicyHash(b) != Policy2Hash(b) {
		t.Fatal("PolicyHash v2 dispatch mismatch")
	}
}
