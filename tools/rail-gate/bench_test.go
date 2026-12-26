// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func BenchmarkValidateRepoPath(b *testing.B) {
	paths := []string{"tools/rail-gate/main.go", "specs/gates/LEDGER.md", "src/a/b/c.txt", "specs/SPEC-001.md"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := validateRepoPath(paths[i%len(paths)]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNormalizeRangeRefs(b *testing.B) {
	base := "0123456789abcdef0123456789abcdef01234567"
	head := "89abcdef0123456789abcdef0123456789abcdef"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := normalizeRangeRefs(base, head); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseTrailers(b *testing.B) {
	msg := "change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := ParseTrailers(msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseLedgerSmall(b *testing.B) {
	raw := []byte(sampleLedgerForFuzz())
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParseLedger(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRangeCommitAction(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = rangeCommitAction(2, i%2 == 0)
	}
}
