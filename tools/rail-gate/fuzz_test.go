// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"
)

func FuzzParseLedger(f *testing.F) {
	f.Add([]byte(sampleLedgerForFuzz()))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParseLedger(data)
		if err != nil {
			return
		}
		if l == nil || len(l.Entries) == 0 || len(l.Entries)%2 != 0 {
			t.Fatalf("accepted ledger has invalid structure")
		}
		for _, e := range l.Entries {
			if len(e.Hash) != 64 {
				t.Fatalf("accepted entry has invalid hash length")
			}
		}
	})
}

func sampleLedgerForFuzz() string {
	gate1, h1 := makeEntry("GATE", 1, "RAIL-INIT-0001", [][2]string{
		{"Files", "base"}, {"Invariants", "I1"}, {"G1 research", "r"}, {"G2 attacks", "a"}, {"G2 failures", "f"},
		{"G3 spec", "SPEC-000 sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + " FROZEN"},
		{"G4 plan", "p"}, {"Verdict", "PASS"},
	}, "0000000000000000000000000000000000000000000000000000000000000000")
	res1, _ := makeEntry("RESULT", 1, "RAIL-INIT-0001", [][2]string{
		{"Commands", "c"}, {"Exit-Codes", "0 (all)"}, {"Key-Numbers", "k"}, {"Artifacts", "specs/SPEC-000.md"},
		{"GATE-0001-SHA256", "sha256:" + h1},
	}, h1)
	return ledgerHeader + gate1 + res1
}

func FuzzValidateRepoPath(f *testing.F) {
	f.Add("tools/rail-gate/main.go")
	f.Add("a/../b")
	f.Add("specs/SPEC-001.md")
	f.Fuzz(func(t *testing.T, p string) {
		if err := validateRepoPath(p); err == nil {
			if p == "" || len(p) > maxPathBytes {
				t.Fatalf("invalid length accepted")
			}
			for _, part := range splitPath(p) {
				if part == "" || part == "." || part == ".." {
					t.Fatalf("bad component accepted")
				}
			}
		}
	})
}

func splitPath(p string) []string {
	out := []string{}
	cur := ""
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(p[i])
		}
	}
	return append(out, cur)
}

func FuzzNormalizeRangeRefs(f *testing.F) {
	f.Add("0123456789abcdef0123456789abcdef01234567", "89abcdef0123456789abcdef0123456789abcdef")
	f.Add("HEAD", "0123456789abcdef0123456789abcdef01234567")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, base, head string) {
		b1, h1, err1 := normalizeRangeRefs(base, head)
		b2, h2, err2 := normalizeRangeRefs(base, head)
		if (err1 == nil) != (err2 == nil) || b1 != b2 || h1 != h2 {
			t.Fatal("normalizeRangeRefs is nondeterministic")
		}
		if err1 == nil {
			if !hexIDRe.MatchString(b1) || !hexIDRe.MatchString(h1) {
				t.Fatalf("accepted non-hex range refs: %q %q", b1, h1)
			}
		} else if err1.Code != "RANGE_REF_INVALID" {
			t.Fatalf("unexpected error code %q", err1.Code)
		}
	})
}

func FuzzParseTrailers(f *testing.F) {
	f.Add("change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n")
	f.Add("change\n\nRail-Change: bad\nRail-Gate: GATE-0002\n")
	f.Fuzz(func(t *testing.T, msg string) {
		c, g, err := ParseTrailers(msg)
		if err == nil {
			if !changeIDRe.MatchString(c) || !gateIDRe.MatchString(g) {
				t.Fatalf("accepted invalid trailer values")
			}
		}
	})
}

func FuzzRangeCommitAction(f *testing.F) {
	f.Add(0, false)
	f.Add(1, true)
	f.Add(2, false)
	f.Add(2, true)
	f.Add(5, true)
	f.Fuzz(func(t *testing.T, parents int, allow bool) {
		a1 := rangeCommitAction(parents, allow)
		a2 := rangeCommitAction(parents, allow)
		if a1 != a2 {
			t.Fatal("rangeCommitAction is nondeterministic")
		}
		switch a1 {
		case "VERIFY":
			if parents > 1 {
				t.Fatalf("merge commit reached VERIFY: parents=%d", parents)
			}
		case "SKIP":
			if parents <= 1 || !allow {
				t.Fatalf("invalid SKIP: parents=%d allow=%v", parents, allow)
			}
		case "REJECT_MERGE":
			if parents <= 1 || allow {
				t.Fatalf("invalid REJECT_MERGE: parents=%d allow=%v", parents, allow)
			}
		default:
			t.Fatalf("unknown action %q", a1)
		}
	})
}
