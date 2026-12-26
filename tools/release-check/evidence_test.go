// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func mustParseDecision(t *testing.T, m map[string]any) *decisionReport {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseDecision(data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func setLatency(r *decisionReport, name string, v int64) {
	f := float64(v)
	switch name {
	case "p50_ns":
		r.P50NS = &v
	case "p99_ns":
		r.P99NS = &v
	case "p999_ns":
		r.P999NS = &v
	case "batch_p50_ns":
		r.BatchP50NS = &v
	case "batch_p99_ns":
		r.BatchP99NS = &v
	case "batch_p999_ns":
		r.BatchP999NS = &v
	case "burst_p50_ns":
		r.BurstP50NS = &v
	case "burst_p99_ns":
		r.BurstP99NS = &v
	case "burst_p999_ns":
		r.BurstP999NS = &v
	case "tight_ns_per_op":
		r.TightNS = &f
	}
}

func TestDeterministicOutputAndBudget(t *testing.T) {
	root := repoRoot(t)
	checks := []struct {
		name string
		fn   func() *result
	}{
		{"license", func() *result { return checkLicense(root) }},
		{"workflows", func() *result { return checkWorkflows(root) }},
		{"ruleset", func() *result { return checkRuleset(root) }},
	}
	for _, c := range checks {
		const iterations = 15
		durations := make([]time.Duration, 0, iterations)
		var first []byte
		for i := 0; i < iterations; i++ {
			start := time.Now()
			res := c.fn()
			durations = append(durations, time.Since(start))
			if res.Verdict != "PASS" {
				t.Fatalf("%s: repository check failed: %v", c.name, res.Reasons)
			}
			data, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				first = data
			} else if !bytes.Equal(first, data) {
				t.Fatalf("%s: output is not deterministic across runs", c.name)
			}
		}
		sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
		p99 := durations[len(durations)-1]
		t.Logf("B11-RC %s: p99(max of %d)=%s median=%s", c.name, iterations, p99, durations[len(durations)/2])
		if p99 > 2*time.Second {
			t.Fatalf("%s: p99 %s exceeds 2s budget", c.name, p99)
		}
	}
}

func TestNoNetworkImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "net" || strings.HasPrefix(p, "net/") || strings.HasPrefix(p, "crypto/tls") {
				t.Errorf("%s imports network package %s", e.Name(), p)
			}
		}
	}
}

func TestBenchDiffBoundaryAndSchema(t *testing.T) {
	base := mustParseDecision(t, decisionMap())

	// p99_ns base=300000, rel=0.30 -> allowance 90000, allowed 390000.
	atLimit := decisionMap()
	atLimit["p99_ns"] = 390000
	if res := compareDecision([]*decisionReport{base}, []*decisionReport{mustParseDecision(t, atLimit)}); res.Verdict != "PASS" {
		t.Fatalf("candidate at exact allowance rejected: %v", res.Reasons)
	}
	overLimit := decisionMap()
	overLimit["p99_ns"] = 390001
	if res := compareDecision([]*decisionReport{base}, []*decisionReport{mustParseDecision(t, overLimit)}); res.Verdict != "REJECT" || !hasReason(res, "LATENCY_REGRESSION p99_ns") {
		t.Fatalf("candidate one ns over allowance accepted: %v", res.Reasons)
	}

	res := compareDecision([]*decisionReport{base}, []*decisionReport{base})
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "verdict", "reasons", "metrics", "runs"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("benchdiff JSON missing top-level %q: %s", key, data)
		}
	}
	if _, ok := top["details"]; ok {
		t.Fatalf("benchdiff JSON must not wrap verdict data in details: %s", data)
	}
	again, _ := json.Marshal(compareDecision([]*decisionReport{base}, []*decisionReport{base}))
	if !bytes.Equal(data, again) {
		t.Fatal("benchdiff JSON is not deterministic")
	}
}

func TestBenchDiffMetricProperties(t *testing.T) {
	base := mustParseDecision(t, decisionMap())
	for _, m := range latencyMetrics {
		t.Run(m.name, func(t *testing.T) {
			baseVal := m.base(base)
			allowance := int64(float64(baseVal) * m.rel)
			if allowance < m.floor {
				allowance = m.floor
			}
			allowed := baseVal + allowance

			passMap := decisionMap()
			passCand := mustParseDecision(t, passMap)
			setLatency(passCand, m.name, allowed)
			if res := compareDecision([]*decisionReport{base}, []*decisionReport{passCand}); res.Verdict != "PASS" {
				t.Fatalf("at allowance %d rejected: %v", allowed, res.Reasons)
			}

			failMap := decisionMap()
			failCand := mustParseDecision(t, failMap)
			setLatency(failCand, m.name, allowed+1)
			res := compareDecision([]*decisionReport{base}, []*decisionReport{failCand})
			if res.Verdict != "REJECT" || !hasReason(res, "LATENCY_REGRESSION "+m.name) {
				t.Fatalf("over allowance %d accepted: %v", allowed+1, res.Reasons)
			}

			// Shrinking any latency metric must always pass.
			fastMap := decisionMap()
			fastCand := mustParseDecision(t, fastMap)
			setLatency(fastCand, m.name, baseVal/2)
			if res := compareDecision([]*decisionReport{base}, []*decisionReport{fastCand}); res.Verdict != "PASS" {
				t.Fatalf("halved latency rejected: %v", res.Reasons)
			}
		})
	}
}

// TestModelWorkflowGateStateMachine exhaustively checks the SPEC-004 §5.3
// pull-request gate transition relation over all boolean flag combinations.
func TestModelWorkflowGateStateMachine(t *testing.T) {
	type state string
	const (
		prOpen    state = "PR_OPEN"
		prChecks  state = "PR_CHECKS"
		prApprove state = "PR_APPROVED"
		queued    state = "QUEUED"
		mergeGrp  state = "MERGE_GROUP_CHECKS"
		merged    state = "MERGED"
		blocked   state = "BLOCKED"
	)
	type flags struct{ checks, approved, codeOwner, mergeGroup bool }
	step := func(s state, f flags) []state {
		switch s {
		case prOpen:
			return []state{prChecks}
		case prChecks:
			if f.checks {
				return []state{prApprove}
			}
			return []state{blocked}
		case prApprove:
			if f.approved && f.codeOwner {
				return []state{queued}
			}
			return []state{blocked}
		case queued:
			return []state{mergeGrp}
		case mergeGrp:
			if f.mergeGroup {
				return []state{merged}
			}
			return []state{blocked}
		case blocked:
			return nil
		}
		return nil
	}
	reachable := func(f flags) map[state]bool {
		seen := map[state]bool{prOpen: true}
		queue := []state{prOpen}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, next := range step(cur, f) {
				if !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		return seen
	}
	for mask := 0; mask < 16; mask++ {
		f := flags{mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0}
		seen := reachable(f)
		wantMerged := f.checks && f.approved && f.codeOwner && f.mergeGroup
		if seen[merged] != wantMerged {
			t.Fatalf("flags %+v: MERGED reachable=%v want %v", f, seen[merged], wantMerged)
		}
		if !wantMerged && !seen[blocked] {
			t.Fatalf("flags %+v: failed gate did not reach BLOCKED", f)
		}
		if len(step(blocked, f)) != 0 {
			t.Fatalf("BLOCKED has outgoing transitions")
		}
	}
}

// TestModelReleaseStateMachine checks the release state machine is acyclic,
// requires both publish stages before RELEASED, and never leaves PARTIAL_RELEASE.
func TestModelReleaseStateMachine(t *testing.T) {
	transitions := map[string][]string{
		"TAG":             {"ENV_APPROVAL"},
		"ENV_APPROVAL":    {"DRY_RUN_PASS"},
		"DRY_RUN_PASS":    {"ATTEST"},
		"ATTEST":          {"PUBLISH_CRATE"},
		"PUBLISH_CRATE":   {"PUBLISH_NPM", "PARTIAL_RELEASE"},
		"PUBLISH_NPM":     {"RELEASED"},
		"RELEASED":        nil,
		"PARTIAL_RELEASE": nil,
	}
	// Enumerate all paths from TAG.
	var paths [][]string
	var walk func(cur string, path []string)
	walk = func(cur string, path []string) {
		path = append(append([]string(nil), path...), cur)
		if len(transitions[cur]) == 0 {
			paths = append(paths, path)
			return
		}
		for _, next := range transitions[cur] {
			walk(next, path)
		}
	}
	walk("TAG", nil)
	sawReleased := false
	for _, p := range paths {
		last := p[len(p)-1]
		if last == "RELEASED" {
			sawReleased = true
			idxCrate, idxNpm := -1, -1
			for i, s := range p {
				if s == "PUBLISH_CRATE" {
					idxCrate = i
				}
				if s == "PUBLISH_NPM" {
					idxNpm = i
				}
			}
			if idxCrate < 0 || idxNpm < 0 || idxCrate > idxNpm {
				t.Fatalf("RELEASED path missing ordered publishes: %v", p)
			}
		}
		if last == "PARTIAL_RELEASE" {
			idxCrate := -1
			for i, s := range p {
				if s == "PUBLISH_CRATE" {
					idxCrate = i
				}
			}
			if idxCrate < 0 || idxCrate != len(p)-2 {
				t.Fatalf("PARTIAL_RELEASE reached without prior crate publish: %v", p)
			}
		}
	}
	if !sawReleased {
		t.Fatal("RELEASED is unreachable in the release model")
	}
	if len(transitions["PARTIAL_RELEASE"]) != 0 {
		t.Fatal("PARTIAL_RELEASE must be terminal")
	}
}

func TestMetadataWarningDetection(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"Packaging rail-wire v0.1.2\n", false},
		{"warning: manifest has no description, license or repository\n", true},
		{"warning: missing description\n", true},
		{"warning: unused manifest key: foo\n", false},
	}
	for _, c := range cases {
		if got := hasMetadataWarning(c.out); got != c.want {
			t.Fatalf("hasMetadataWarning(%q)=%v want %v", c.out, got, c.want)
		}
	}
}

func FuzzCheckSPDXHeader(f *testing.F) {
	f.Add("// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n")
	f.Add("package main\n")
	f.Add("// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: MIT\n\npackage main\n")
	f.Add("#!/usr/bin/env python3\n# SPDX-FileCopyrightText: 2026 Rail Contributors\n# SPDX-License-Identifier: Apache-2.0\n")
	f.Add("// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n// SPDX-License-Identifier: AGPL-3.0-only\n")
	f.Fuzz(func(t *testing.T, content string) {
		for _, rel := range []string{"tools/x.go", "core/x.go", "a.py", "w.yml"} {
			code1, detail1 := checkSPDXHeaderText(rel, []byte(content))
			code2, detail2 := checkSPDXHeaderText(rel, []byte(content))
			if code1 != code2 || detail1 != detail2 {
				t.Fatalf("nondeterministic header result for %s", rel)
			}
			switch code1 {
			case "", "SPDX_MISSING", "SPDX_MISMATCH", "SPDX_DUPLICATE", "LICENSE_DISALLOWED":
			default:
				t.Fatalf("unexpected code %q for %s", code1, rel)
			}
			if code1 == "" {
				lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
				start := 0
				if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
					start = 1
				}
				comment := expectedComment(rel)
				if len(lines) < start+2 ||
					lines[start] != comment+" SPDX-FileCopyrightText: 2026 Rail Contributors" ||
					lines[start+1] != comment+" SPDX-License-Identifier: "+expectedLicense(rel) {
					t.Fatalf("accepted %s without exact header lines", rel)
				}
			}
		}
	})
}

func FuzzParseWorkflow(f *testing.F) {
	seeds := []string{
		"name: x\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n",
		"on:\n  pull_request_target:\npermissions: write-all\n",
		"on:\n  push:\n    tags:\n      - 'v*'\npermissions:\n  contents: read\n  id-token: write\n",
	}
	for _, p := range []string{"ci.yml", "release-publish.yml", "rail-gate-merge-group.yml"} {
		if data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", p)); err == nil {
			seeds = append(seeds, string(data))
		}
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc := parseWorkflow("fuzz.yml", data)
		if doc == nil {
			t.Fatal("parseWorkflow returned nil")
		}
		r1 := newResult("workflows")
		checkOneWorkflow("", doc, r1)
		r2 := newResult("workflows")
		checkOneWorkflow("", parseWorkflow("fuzz.yml", data), r2)
		if r1.Verdict != "PASS" && r1.Verdict != "REJECT" {
			t.Fatalf("unexpected verdict %q", r1.Verdict)
		}
		if strings.Join(r1.Reasons, "|") != strings.Join(r2.Reasons, "|") {
			t.Fatal("workflow check is nondeterministic")
		}
	})
}

func FuzzParseDecision(f *testing.F) {
	valid, _ := json.Marshal(decisionMap())
	f.Add(valid)
	f.Add([]byte("{}"))
	f.Add([]byte(`{"p50_ns":"x"}`))
	f.Add([]byte("null"))
	f.Add([]byte(`{"host":"h","go_version":"g","cpus":1,"allocs_per_decision":0,"tight_ops":1,"tight_ns_per_op":1,"tight_ops_per_sec":1,"batch_p50_ns":1,"batch_p99_ns":1,"batch_p999_ns":1,"rate":1,"duration_sec":1,"p50_ns":1,"p99_ns":1,"p999_ns":1,"burst_rate":1,"burst_duration_sec":1,"burst_p50_ns":1,"burst_p99_ns":1,"burst_p999_ns":1,"cpu_percent":1,"budget_b1":true,"budget_b2":true,"budget_b12":true}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseDecision(data)
		if err != nil {
			return
		}
		res1 := compareDecision([]*decisionReport{r}, []*decisionReport{r})
		res2 := compareDecision([]*decisionReport{r}, []*decisionReport{r})
		if res1.Verdict != "PASS" && res1.Verdict != "REJECT" {
			t.Fatalf("unexpected verdict %q", res1.Verdict)
		}
		b1, err := json.Marshal(res1)
		if err != nil {
			t.Fatal(err)
		}
		b2, err := json.Marshal(res2)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatal("benchdiff is nondeterministic for parsed report")
		}
	})
}
