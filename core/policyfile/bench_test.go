// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import "testing"

func BenchmarkCompileTOMLStarter(b *testing.B) {
	src := []byte(starterTOML)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := CompileTOML(src)
		if len(r.Diagnostics) != 0 {
			b.Fatal("compile failed")
		}
	}
}

func BenchmarkCompileJSONStarter(b *testing.B) {
	src := []byte(starterJSON)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := CompileJSON(src)
		if len(r.Diagnostics) != 0 {
			b.Fatal("compile failed")
		}
	}
}

func BenchmarkCompileTOMLRejected(b *testing.B) {
	src := []byte("policy_epoch = 1\nfoo = 1\n")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := CompileTOML(src)
		if len(r.Diagnostics) == 0 {
			b.Fatal("expected diagnostic")
		}
	}
}
