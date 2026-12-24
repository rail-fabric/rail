// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import (
	"testing"

	"rail/core"
)

func FuzzCompileTOML(f *testing.F) {
	f.Add([]byte(starterTOML))
	f.Add([]byte("policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n"))
	f.Add([]byte("policy_epoch = 18446744073709551616\n"))
	f.Add([]byte("[[rules]]\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, src []byte) {
		r := CompileTOML(src)
		for _, d := range r.Diagnostics {
			if d.Line < 0 || d.Column < 0 || d.Code == "" || d.Message == "" {
				t.Fatalf("malformed diagnostic: %+v", d)
			}
		}
		if len(r.Diagnostics) == 0 {
			if _, err := core.ParsePolicy(r.Policy); err != nil {
				t.Fatalf("accepted source produced invalid policy: %v", err)
			}
			if r.PolicyHash != core.PolicyHash(r.Policy) {
				t.Fatal("hash mismatch")
			}
		} else if r.Policy != nil {
			t.Fatal("policy bytes with diagnostics")
		}
	})
}

func FuzzCompileJSON(f *testing.F) {
	f.Add([]byte(starterJSON))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"policy_epoch":1,"policy_epoch":2}`))
	f.Add([]byte(`{"rules":[]}`))
	f.Add([]byte(`[`))
	f.Fuzz(func(t *testing.T, src []byte) {
		r := CompileJSON(src)
		for _, d := range r.Diagnostics {
			if d.Line < 0 || d.Column < 0 || d.Code == "" || d.Message == "" {
				t.Fatalf("malformed diagnostic: %+v", d)
			}
		}
		if len(r.Diagnostics) == 0 {
			if _, err := core.ParsePolicy(r.Policy); err != nil {
				t.Fatalf("accepted source produced invalid policy: %v", err)
			}
		} else if r.Policy != nil {
			t.Fatal("policy bytes with diagnostics")
		}
	})
}
