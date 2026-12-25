// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math/rand"
	"strings"
	"testing"
)

func sampleLedger(t *testing.T) string {
	t.Helper()
	gate1, h1 := makeEntry("GATE", 1, "RAIL-INIT-0001", [][2]string{
		{"Files", "base"}, {"Invariants", "I1, I2, I3, I4, I5"}, {"G1 research", "r"},
		{"G2 attacks", "a"}, {"G2 failures", "f"}, {"G3 spec", "SPEC-000 sha256:" + strings.Repeat("a", 64) + " FROZEN"},
		{"G4 plan", "p"}, {"Verdict", "PASS"},
	}, strings.Repeat("0", 64))
	res1, rh1 := makeEntry("RESULT", 1, "RAIL-INIT-0001", [][2]string{
		{"Commands", "c"}, {"Exit-Codes", "0 (all)"}, {"Key-Numbers", "k"}, {"Artifacts", "specs/SPEC-000.md"},
		{"GATE-0001-SHA256", "sha256:" + h1},
	}, h1)
	gate2, h2 := makeEntry("GATE", 2, "RAIL-TEST-0002", [][2]string{
		{"Files", "x"}, {"Invariants", "I1"}, {"G1 research", "r"}, {"G2 attacks", "a"}, {"G2 failures", "f"},
		{"G3 spec", "SPEC-001 sha256:" + strings.Repeat("b", 64) + " FROZEN"}, {"G4 plan", "p"}, {"Verdict", "PASS"},
		{"Change-Manifest-SHA256", strings.Repeat("c", 64)},
	}, rh1)
	res2, _ := makeEntry("RESULT", 2, "RAIL-TEST-0002", [][2]string{
		{"Commands", "c"}, {"Exit-Codes", "0 (all)"}, {"Key-Numbers", "k"}, {"Artifacts", "specs/SPEC-001.md"},
		{"Evidence", "static, hash, adversarial"}, {"GATE-0002-SHA256", "sha256:" + h2},
	}, h2)
	return ledgerHeader + gate1 + res1 + gate2 + res2
}

func TestParseLedgerValidAndMutations(t *testing.T) {
	valid := sampleLedger(t)
	l, err := ParseLedger([]byte(valid))
	if err != nil {
		t.Fatalf("valid ledger rejected: %v", err)
	}
	if len(l.Entries) != 4 || l.LastGateID() != "GATE-0002" {
		t.Fatalf("unexpected parsed ledger: %+v", l.Entries)
	}
	rng := rand.New(rand.NewSource(1))
	bytes := []byte(valid)
	for i := 0; i < 2000; i++ {
		pos := rng.Intn(len(bytes))
		orig := bytes[pos]
		var repl byte
		for {
			repl = byte(rng.Intn(256))
			if repl != orig {
				break
			}
		}
		mut := append([]byte(nil), bytes...)
		mut[pos] = repl
		if _, err := ParseLedger(mut); err == nil {
			t.Fatalf("mutation at byte %d (%q -> %q) was accepted", pos, orig, repl)
		}
	}
	cases := []struct {
		name string
		text string
	}{
		{"crlf", strings.Replace(valid, "\n", "\r\n", 1)},
		{"trailing space", strings.Replace(valid, "- Verdict: PASS", "- Verdict: PASS ", 1)},
		{"unknown field", strings.Replace(valid, "- G4 plan: p", "- Mystery: p", 1)},
		{"broken prev", strings.Replace(valid, "- Prev: sha256:"+strings.Repeat("0", 64), "- Prev: sha256:"+strings.Repeat("1", 64), 1)},
		{"missing final lf", strings.TrimSuffix(valid, "\n")},
	}
	for _, tc := range cases {
		if _, err := ParseLedger([]byte(tc.text)); err == nil {
			t.Fatalf("%s was accepted", tc.name)
		}
	}
}

func TestValidateRepoPath(t *testing.T) {
	good := []string{".gitignore", "tools/rail-gate/main.go", "specs/gates/LEDGER.md", "a/b-c_d.txt"}
	for _, p := range good {
		if err := validateRepoPath(p); err != nil {
			t.Fatalf("good path %q rejected: %v", p, err)
		}
	}
	bad := []string{"", "/abs", "a/../b", "..", ".", "a//b", ".git/config", "A/.GIT/x", `a\b`, "C:x", "a:b", "a*b", "a?b", "a[b]", "a<b", "a>b", "a|b", "a\x00b", "a\x7fb", "a/ b", "a/b.", "caf\xc3\xa9"}
	for _, p := range bad {
		if err := validateRepoPath(p); err == nil {
			t.Fatalf("bad path %q accepted", p)
		}
	}
}

func TestParseTrailers(t *testing.T) {
	c, g, err := ParseTrailers("change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n")
	if err != nil || c != "RAIL-TEST-0002" || g != "GATE-0002" {
		t.Fatalf("valid trailers rejected: %q %q %v", c, g, err)
	}
	bad := []string{
		"change\n\nRail-Change: RAIL-TEST-0002\n",
		"change\n\nRail-Gate: GATE-0002\n",
		"change\n\nRail-Change: RAIL-TEST-0002\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n",
		"change\n\nRail-Change: bad\nRail-Gate: GATE-0002\n",
		"change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-2\n",
		"change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n\nbody\n",
	}
	for _, m := range bad {
		if _, _, err := ParseTrailers(m); err == nil {
			t.Fatalf("bad trailers accepted: %q", m)
		}
	}
}
