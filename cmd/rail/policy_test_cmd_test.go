// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

const starterCasesJSON = `{"cases":[
 {"name":"small mutation allowed","resource":1,"op":"authorize_mutation","amount":100,"expect":"ALLOW","reason":"OK"},
 {"name":"over max denied","resource":1,"op":"authorize_mutation","amount":2000,"expect":"DENY","reason":"AMOUNT_INVALID"},
 {"name":"escrow threshold","resource":1,"op":"authorize_mutation","amount":600,"expect":"ESCROW","reason":"ESCROW_REQUIRED"},
 {"name":"unknown resource denied","resource":9,"op":"authorize_mutation","amount":10,"expect":"DENY","reason":"RESOURCE_NOT_ALLOWED"},
 {"name":"read allowed","resource":1,"op":"read","expect":"ALLOW"}
]}`

func writePolicyFixture(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyTestAndDiffCLI(t *testing.T) {
	dir := t.TempDir()
	policy := writePolicyFixture(t, dir, "rail.toml", initStarterTOML)
	cases := writePolicyFixture(t, dir, "cases.json", starterCasesJSON)

	code, stdout, stderr := captureRun(t, "policy", "test", "--file", policy, "--cases", cases, "--json")
	if code != exitOK {
		t.Fatalf("policy test exit %d: %s %s", code, stdout, stderr)
	}
	var out policyTestOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("policy test JSON invalid: %v", err)
	}
	if !out.Passed || out.Total != 5 || out.Failed != 0 {
		t.Fatalf("unexpected policy test result: %+v", out)
	}
	// Human output must be printable ASCII.
	code, human, _ := captureRun(t, "policy", "test", "--file", policy, "--cases", cases)
	if code != exitOK {
		t.Fatalf("policy test human exit %d: %s", code, human)
	}
	assertPrintableASCII(t, "policy test human", human)
	if !strings.Contains(human, "policy test: passed=true total=5 failed=0") {
		t.Fatalf("unexpected human output: %s", human)
	}

	// Negative assertion must exit non-zero.
	badCases := writePolicyFixture(t, dir, "bad.json",
		`{"cases":[{"name":"wrong","resource":1,"op":"authorize_mutation","amount":100,"expect":"DENY"}]}`)
	code, stdout, _ = captureRun(t, "policy", "test", "--file", policy, "--cases", badCases, "--json")
	if code != exitVerify {
		t.Fatalf("assertion mismatch exit %d, want %d", code, exitVerify)
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out.Passed || out.Failed != 1 {
		t.Fatalf("mismatch not reported: %+v", out)
	}

	// Wrong expected reason must also fail.
	wrongReason := writePolicyFixture(t, dir, "wrong-reason.json",
		`{"cases":[{"resource":1,"op":"authorize_mutation","amount":100,"expect":"ALLOW","reason":"ESCROW_REQUIRED"}]}`)
	if code, _, _ := captureRun(t, "policy", "test", "--file", policy, "--cases", wrongReason, "--json"); code != exitVerify {
		t.Fatalf("wrong reason exit %d, want %d", code, exitVerify)
	}

	// Diff identical policies exits 0 with no changes.
	code, stdout, _ = captureRun(t, "policy", "diff", "--old", policy, "--new", policy, "--cases", cases, "--json")
	if code != exitOK {
		t.Fatalf("policy diff same exit %d: %s", code, stdout)
	}
	var dout policyDiffOutput
	if err := json.Unmarshal([]byte(stdout), &dout); err != nil {
		t.Fatal(err)
	}
	if dout.Changed || dout.ChangedCount != 0 || dout.Total != 5 {
		t.Fatalf("unexpected identical diff: %+v", dout)
	}

	// Diff changed policy reports changed decisions and exits 2.
	changed := writePolicyFixture(t, dir, "rail2.toml", strings.Replace(initStarterTOML, "max_amount_minor = 1000", "max_amount_minor = 5000", 1))
	code, stdout, _ = captureRun(t, "policy", "diff", "--old", policy, "--new", changed, "--cases", cases, "--json")
	if code != exitVerify {
		t.Fatalf("policy diff changed exit %d, want %d: %s", code, exitVerify, stdout)
	}
	if err := json.Unmarshal([]byte(stdout), &dout); err != nil {
		t.Fatal(err)
	}
	if !dout.Changed || dout.ChangedCount == 0 {
		t.Fatalf("policy change not reported: %+v", dout)
	}
}

func TestPolicyTestCompiledPolicyParity(t *testing.T) {
	dir := t.TempDir()
	src := writePolicyFixture(t, dir, "rail.toml", initStarterTOML)
	bin := filepath.Join(dir, "policy.bin")
	cases := writePolicyFixture(t, dir, "cases.json", starterCasesJSON)
	if code, out, errOut := captureRun(t, "policy", "compile", "--file", src, "--out", bin, "--json"); code != exitOK {
		t.Fatalf("compile failed: %d %s %s", code, out, errOut)
	}
	code, srcOut, _ := captureRun(t, "policy", "test", "--file", src, "--cases", cases, "--json")
	if code != exitOK {
		t.Fatalf("source test failed: %d %s", code, srcOut)
	}
	code, binOut, _ := captureRun(t, "policy", "test", "--file", bin, "--cases", cases, "--json")
	if code != exitOK {
		t.Fatalf("compiled test failed: %d %s", code, binOut)
	}
	var a, b policyTestOutput
	if err := json.Unmarshal([]byte(srcOut), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(binOut), &b); err != nil {
		t.Fatal(err)
	}
	if a.PolicyHash != b.PolicyHash || len(a.Cases) != len(b.Cases) {
		t.Fatalf("source/compiled mismatch: %s vs %s", a.PolicyHash, b.PolicyHash)
	}
}

func TestPolicyTestStrictCasesRejected(t *testing.T) {
	dir := t.TempDir()
	policy := writePolicyFixture(t, dir, "rail.toml", initStarterTOML)
	bad := []struct {
		name string
		body []byte
	}{
		{"empty", []byte("")},
		{"bom", append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"cases":[]}`)...)},
		{"duplicate_key", []byte(`{"cases":[{"resource":1,"op":"read","resource":2,"expect":"ALLOW"}]}`)},
		{"unknown_field", []byte(`{"cases":[{"resource":1,"op":"read","expect":"ALLOW","extra":true}]}`)},
		{"unknown_top", []byte(`{"cases":[],"extra":1}`)},
		{"trailing", []byte(`{"cases":[{"resource":1,"op":"read","expect":"ALLOW"}]} {}`)},
		{"empty_cases", []byte(`{"cases":[]}`)},
		{"zero_resource", []byte(`{"cases":[{"resource":0,"op":"read","expect":"ALLOW"}]}`)},
		{"bad_op", []byte(`{"cases":[{"resource":1,"op":"delete","expect":"ALLOW"}]}`)},
		{"bad_expect", []byte(`{"cases":[{"resource":1,"op":"read","expect":"MAYBE"}]}`)},
		{"negative_amount", []byte(`{"cases":[{"resource":1,"op":"authorize_mutation","amount":-1,"expect":"DENY"}]}`)},
		{"read_with_amount", []byte(`{"cases":[{"resource":1,"op":"read","amount":1,"expect":"ALLOW"}]}`)},
		{"deep_nesting", []byte(`{"cases":[{"resource":1,"op":"read","expect":"ALLOW","name":[[[[[[[[[1]]]]]]]]]}]}`)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, tc.body, 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, _ := captureRun(t, "policy", "test", "--file", policy, "--cases", p, "--json")
			if code != exitVerify {
				t.Fatalf("%s: exit %d, want %d (stdout=%s)", tc.name, code, exitVerify, stdout)
			}
		})
	}
	// Missing flags are usage errors.
	if code, _, _ := captureRun(t, "policy", "test", "--file", policy); code != exitUsage {
		t.Fatalf("missing cases flag exit %d, want %d", code, exitUsage)
	}
	if code, _, _ := captureRun(t, "policy", "diff", "--old", policy, "--new", policy); code != exitUsage {
		t.Fatalf("missing diff flag exit %d, want %d", code, exitUsage)
	}
}

func FuzzParsePolicyCases(f *testing.F) {
	f.Add([]byte(starterCasesJSON))
	f.Add([]byte(`{"cases":[{"resource":1,"op":"read","expect":"ALLOW"}]}`))
	f.Add([]byte(`{"cases":[{"resource":1,"op":"authorize_mutation","amount":600,"expect":"ESCROW"}]}`))
	f.Add([]byte(`{"cases":[{"resource":1,"resource":2,"op":"read","expect":"ALLOW"}]}`))
	f.Add([]byte(`not json`))
	polBytes, berr := core.BuildPolicy2(1, 1, 1, 5000, 900000, 0x0007, []core.PolicyRule2{{
		PolicyRule: core.PolicyRule{ResourceID: 1, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 5000, RateLimit: 100, EscrowThresholdMinor: 500},
		PathPrefix: "/v1/echo",
	}})
	if berr != nil {
		f.Fatalf("build policy: %v", berr)
	}
	policy, perr := core.ParsePolicy(polBytes)
	if perr != nil {
		f.Fatalf("parse policy: %v", perr)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxPolicyCasesBytes+16 {
			return
		}
		cases, err := parsePolicyCases(data)
		if err != nil {
			return
		}
		if len(cases) > 64 {
			return
		}
		for i, tc := range cases {
			_, _ = evaluatePolicyCase(policy, tc, i)
		}
	})
}

func BenchmarkPolicyTestEvaluate(b *testing.B) {
	polBytes, berr := core.BuildPolicy2(1, 1, 1, 5000, 900000, 0x0007, []core.PolicyRule2{{
		PolicyRule: core.PolicyRule{ResourceID: 1, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 5000, RateLimit: 100, EscrowThresholdMinor: 500},
		PathPrefix: "/v1/echo",
	}})
	if berr != nil {
		b.Fatal(berr)
	}
	policy, perr := core.ParsePolicy(polBytes)
	if perr != nil {
		b.Fatal(perr)
	}
	cases, err := parsePolicyCases([]byte(starterCasesJSON))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j, tc := range cases {
			if _, err := evaluatePolicyCase(policy, tc, j); err != nil {
				b.Fatal(err)
			}
		}
	}
}
