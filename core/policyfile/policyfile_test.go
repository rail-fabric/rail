// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"rail/core"
)

const starterTOML = `# Rail starter policy (SPEC-006)
policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation"]
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 100
escrow_threshold_minor = 500
require_escrow = false
label = "starter"
`

const starterJSON = `{
  "policy_epoch": 1,
  "authority_epoch": 1,
  "min_policy_epoch": 1,
  "lease_ttl": 5000,
  "max_escrow_ticks": 900000,
  "default_allowed_ops": ["read", "authorize_mutation"],
  "rules": [
    {
      "resource_id": 1,
      "ops": ["read", "authorize_mutation"],
      "max_amount_minor": 1000,
      "spend_limit_minor": 5000,
      "rate_limit": 100,
      "escrow_threshold_minor": 500,
      "require_escrow": false,
      "label": "starter"
    }
  ]
}`

func TestCompileStarterTOMLAndJSON(t *testing.T) {
	rt := CompileTOML([]byte(starterTOML))
	if len(rt.Diagnostics) != 0 {
		t.Fatalf("toml diagnostics: %+v", rt.Diagnostics)
	}
	rj := CompileJSON([]byte(starterJSON))
	if len(rj.Diagnostics) != 0 {
		t.Fatalf("json diagnostics: %+v", rj.Diagnostics)
	}
	if !bytes.Equal(rt.Policy, rj.Policy) || rt.PolicyHash != rj.PolicyHash {
		t.Fatalf("TOML and JSON compiled differently")
	}
	if rt.RuleCount != 1 || len(rt.Rules) != 1 || rt.Rules[0].Label != "starter" {
		t.Fatalf("unexpected rule info: %+v", rt.Rules)
	}
	p, perr := core.ParsePolicy(rt.Policy)
	if perr != nil {
		t.Fatalf("ParsePolicy: %v", perr)
	}
	if p.PolicyEpoch != 1 || p.AuthorityEpoch != 1 || p.MinPolicyEpoch != 1 || p.LeaseTTL != 5000 || p.MaxEscrowTicks != 900000 {
		t.Fatalf("policy header mismatch: %+v", p)
	}
	if p.DefaultAllowedOps != 0x0003 {
		t.Fatalf("default ops = %#x", p.DefaultAllowedOps)
	}
	r := p.Rules[0]
	if r.ResourceID != 1 || r.AllowedOps != 0x0003 || r.MaxAmountMinor != 1000 || r.SpendLimitMinor != 5000 ||
		r.RateLimit != 100 || r.EscrowThresholdMinor != 500 || r.Flags != 0 {
		t.Fatalf("rule mismatch: %+v", r)
	}
	if rt.PolicyHash != core.PolicyHash(rt.Policy) {
		t.Fatal("policy hash mismatch")
	}
	// Determinism: compiling twice yields identical bytes.
	if again := CompileTOML([]byte(starterTOML)); !bytes.Equal(again.Policy, rt.Policy) {
		t.Fatal("compile is not deterministic")
	}
}

func TestCompileDefaultsAndSorting(t *testing.T) {
	src := `policy_epoch = 7
authority_epoch = 2
default_allowed_ops = []

[[rules]]
resource_id = 9
ops = ["read"]
max_amount_minor = 0
spend_limit_minor = 0
label = "nine"

[[rules]]
resource_id = 3
ops = ["authorize_mutation", "escrow_release"]
max_amount_minor = 50
spend_limit_minor = 60
require_escrow = true
label = "three"
`
	res := CompileTOML([]byte(src))
	if len(res.Diagnostics) != 0 {
		t.Fatalf("diagnostics: %+v", res.Diagnostics)
	}
	p, err := core.ParsePolicy(res.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if p.MinPolicyEpoch != 7 || p.LeaseTTL != core.DefaultLeaseTTL || p.MaxEscrowTicks != core.DefaultMaxEscrow {
		t.Fatalf("defaults not applied: %+v", p)
	}
	if p.DefaultAllowedOps != 0 {
		t.Fatalf("default ops should be empty mask, got %#x", p.DefaultAllowedOps)
	}
	if p.RuleCount != 2 || p.Rules[0].ResourceID != 3 || p.Rules[1].ResourceID != 9 {
		t.Fatalf("rules not sorted: %+v", p.Rules[:2])
	}
	if p.Rules[0].Flags != core.PolicyRuleFlagRequireEscrow || p.Rules[0].AllowedOps != 0x0005 {
		t.Fatalf("rule 3 mismatch: %+v", p.Rules[0])
	}
	if res.Rules[0].Label != "three" || res.Rules[1].Label != "nine" {
		t.Fatalf("labels not aligned after sort: %+v", res.Rules)
	}
}

func TestCompileAuto(t *testing.T) {
	if r := CompileAuto("rail.toml", []byte(starterTOML)); len(r.Diagnostics) != 0 {
		t.Fatal("auto toml failed")
	}
	if r := CompileAuto("rail.json", []byte(starterJSON)); len(r.Diagnostics) != 0 {
		t.Fatal("auto json failed")
	}
	if r := CompileAuto("anything", []byte("  "+starterJSON)); len(r.Diagnostics) != 0 {
		t.Fatal("auto content-detected json failed")
	}
}

func TestDiagnostics(t *testing.T) {
	cases := []struct {
		name string
		src  string
		json bool
		code string
		line int
	}{
		{"toml unknown key", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\nfoo = 1\n", false, CodeUnknownKey, 4},
		{"toml duplicate key", "policy_epoch = 1\npolicy_epoch = 2\n", false, CodeDuplicateKey, 2},
		{"toml missing required", "policy_epoch = 1\n", false, CodeField, 1},
		{"toml unknown op", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = [\"admin\"]\n", false, CodeField, 3},
		{"toml negative amount", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n[[rules]]\nresource_id = 1\nops = []\nmax_amount_minor = -1\nspend_limit_minor = 0\n", false, CodeRange, 7},
		{"toml u64 overflow", "policy_epoch = 18446744073709551616\nauthority_epoch = 1\ndefault_allowed_ops = []\n", false, CodeRange, 1},
		{"toml epoch zero", "policy_epoch = 0\nauthority_epoch = 1\ndefault_allowed_ops = []\n", false, CodeRange, 1},
		{"toml lease range", "policy_epoch = 1\nauthority_epoch = 1\nlease_ttl = 3600001\ndefault_allowed_ops = []\n", false, CodeRange, 3},
		{"toml min gt policy", "policy_epoch = 1\nauthority_epoch = 1\nmin_policy_epoch = 2\ndefault_allowed_ops = []\n", false, CodeRange, 3},
		{"toml escrow gt max", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n[[rules]]\nresource_id = 1\nops = []\nmax_amount_minor = 10\nspend_limit_minor = 10\nescrow_threshold_minor = 11\n", false, CodeRange, 9},
		{"toml duplicate resource", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n[[rules]]\nresource_id = 1\nops = []\nmax_amount_minor = 1\nspend_limit_minor = 1\n[[rules]]\nresource_id = 1\nops = []\nmax_amount_minor = 1\nspend_limit_minor = 1\n", false, CodeDuplicateKey, 10},
		{"toml bad syntax", "policy_epoch = \"x\"\n", false, CodeField, 1},
		{"toml unterminated", "policy_epoch = \"abc\n", false, CodeSyntax, 1},
		{"toml trailing junk", "policy_epoch = 1 junk\n", false, CodeSyntax, 1},
		{"toml bad escape", "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n[[rules]]\nresource_id = 1\nops = []\nmax_amount_minor = 1\nspend_limit_minor = 1\nlabel = \"a\\q\"\n", false, CodeSyntax, 9},
		{"json duplicate key", `{"policy_epoch":1,"policy_epoch":2,"authority_epoch":1,"default_allowed_ops":[]}`, true, CodeDuplicateKey, 1},
		{"json unknown key", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],"x":1}`, true, CodeUnknownKey, 1},
		{"json float", `{"policy_epoch":1.0,"authority_epoch":1,"default_allowed_ops":[]}`, true, CodeSyntax, 1},
		{"json leading zero", `{"policy_epoch":01,"authority_epoch":1,"default_allowed_ops":[]}`, true, CodeSyntax, 1},
		{"json negative zero", `{"policy_epoch":-0,"authority_epoch":1,"default_allowed_ops":[]}`, true, CodeSyntax, 1},
		{"json trailing comma", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],}`, true, CodeSyntax, 1},
		{"json trailing data", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[]} x`, true, CodeSyntax, 1},
		{"json not object", `[]`, true, CodeField, 1},
		{"json deep nesting", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[[[[[[]]]]]]}`, true, CodeSyntax, 1},
		{"json duplicate rule key", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],"rules":[{"resource_id":1,"resource_id":2,"ops":[],"max_amount_minor":1,"spend_limit_minor":1}]}`, true, CodeDuplicateKey, 1},
		{"json missing rule field", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],"rules":[{"resource_id":1,"ops":[],"max_amount_minor":1}]}`, true, CodeField, 1},
		{"json unknown rule key", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],"rules":[{"resource_id":1,"ops":[],"max_amount_minor":1,"spend_limit_minor":1,"x":1}]}`, true, CodeUnknownKey, 1},
		{"json surrogate escape", `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":[],"rules":[{"resource_id":1,"ops":[],"max_amount_minor":1,"spend_limit_minor":1,"label":"\ud800"}]}`, true, CodeSyntax, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r Result
			if tc.json {
				r = CompileJSON([]byte(tc.src))
			} else {
				r = CompileTOML([]byte(tc.src))
			}
			if len(r.Diagnostics) == 0 {
				t.Fatalf("expected diagnostic %s, got success", tc.code)
			}
			if r.Policy != nil {
				t.Fatal("diagnostics present but policy bytes produced")
			}
			found := false
			for _, d := range r.Diagnostics {
				if d.Code == tc.code && d.Line == tc.line {
					found = true
				}
				if d.Line < 1 || d.Column < 1 {
					t.Fatalf("non-positive position: %+v", d)
				}
				if strings.ContainsAny(d.Message, "\x1b\n\r") {
					t.Fatalf("message not static ASCII: %q", d.Message)
				}
			}
			if !found {
				t.Fatalf("wanted code %s line %d, got %+v", tc.code, tc.line, r.Diagnostics)
			}
		})
	}
}

func TestTooManyRulesAndTooLarge(t *testing.T) {
	var b strings.Builder
	b.WriteString("policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n")
	for i := 1; i <= 65; i++ {
		b.WriteString("[[rules]]\nresource_id = ")
		b.WriteString(itoa(i))
		b.WriteString("\nops = []\nmax_amount_minor = 1\nspend_limit_minor = 1\n")
	}
	r := CompileTOML([]byte(b.String()))
	if len(r.Diagnostics) != 0 {
		t.Fatalf("expected 65-rule RAILPOL2 compile, got %+v", r.Diagnostics)
	}
	if len(r.Policy) < 8 || string(r.Policy[0:8]) != "RAILPOL2" {
		t.Fatalf("expected RAILPOL2 output for >64 rules")
	}
	if r.RuleCount != 65 {
		t.Fatalf("expected 65 rules, got %d", r.RuleCount)
	}
	big := bytes.Repeat([]byte(" "), MaxSourceBytes+1)
	r = CompileTOML(big)
	if len(r.Diagnostics) == 0 || r.Diagnostics[0].Code != CodeTooLarge {
		t.Fatalf("expected too large, got %+v", r.Diagnostics)
	}
	badUTF8 := append([]byte("policy_epoch = 1\n"), 0xff, 0xfe)
	r = CompileTOML(badUTF8)
	if len(r.Diagnostics) == 0 || r.Diagnostics[0].Code != CodeSyntax {
		t.Fatalf("expected invalid utf8 syntax, got %+v", r.Diagnostics)
	}
}

func TestLabelEscapeIsPreservedForSanitizer(t *testing.T) {
	src := "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = []\n[[rules]]\nresource_id = 1\nops = [\"read\"]\nmax_amount_minor = 1\nspend_limit_minor = 1\nlabel = \"\\u001b[31mred\\u001b[0m\"\n"
	r := CompileTOML([]byte(src))
	if len(r.Diagnostics) != 0 {
		t.Fatalf("diagnostics: %+v", r.Diagnostics)
	}
	if len(r.Rules) != 1 || r.Rules[0].Label != "\x1b[31mred\x1b[0m" {
		t.Fatalf("escape not preserved: %q", r.Rules[0].Label)
	}
}

func TestEquivalentSourcesProduceIdenticalBytes(t *testing.T) {
	a := "policy_epoch = 2\nauthority_epoch = 3\ndefault_allowed_ops = [\"escrow_release\", \"read\"]\n[[rules]]\nresource_id = 5\nops = [\"read\"]\nmax_amount_minor = 7\nspend_limit_minor = 9\nrate_limit = 2\nlabel = \"five\"\n"
	b := `{"rules":[{"spend_limit_minor":9,"label":"five","max_amount_minor":7,"ops":["read"],"rate_limit":2,"resource_id":5}],"default_allowed_ops":["escrow_release","read"],"authority_epoch":3,"policy_epoch":2}`
	ra := CompileTOML([]byte(a))
	rb := CompileJSON([]byte(b))
	if len(ra.Diagnostics) != 0 || len(rb.Diagnostics) != 0 {
		t.Fatalf("diags: %+v / %+v", ra.Diagnostics, rb.Diagnostics)
	}
	if !bytes.Equal(ra.Policy, rb.Policy) || ra.PolicyHash != rb.PolicyHash {
		t.Fatalf("equivalent sources differ:\n%s\n%s", hex.EncodeToString(ra.Policy), hex.EncodeToString(rb.Policy))
	}
}

func TestRandomInputsNeverPanic(t *testing.T) {
	// Deterministic xorshift generator; bounded mutation property check.
	var state uint64 = 0x9e3779b97f4a7c15
	next := func() uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state
	}
	alphabet := []byte("{}[],:\"'\\ \t\r\n#=_-0123456789abcdefghijklmnopqrstuvwxyz\x00\x1b\xff")
	validCodes := map[string]bool{
		CodeTooLarge: true, CodeSyntax: true, CodeDuplicateKey: true, CodeUnknownKey: true,
		CodeField: true, CodeRange: true, CodeTooManyRules: true,
	}
	for i := 0; i < 600; i++ {
		n := int(next() % 96)
		buf := make([]byte, n)
		for j := range buf {
			buf[j] = alphabet[int(next()%uint64(len(alphabet)))]
		}
		for _, r := range []Result{CompileTOML(buf), CompileJSON(buf)} {
			for _, d := range r.Diagnostics {
				if !validCodes[d.Code] {
					t.Fatalf("unexpected diagnostic code %q", d.Code)
				}
			}
			if len(r.Diagnostics) == 0 {
				if _, err := core.ParsePolicy(r.Policy); err != nil {
					t.Fatalf("compiler produced invalid policy: %v", err)
				}
			}
		}
	}
	// Mutations of a valid source must be either rejected or produce a valid policy.
	base := []byte(starterTOML)
	for i := 0; i < 400; i++ {
		mut := append([]byte(nil), base...)
		pos := int(next() % uint64(len(mut)))
		mut[pos] = alphabet[int(next()%uint64(len(alphabet)))]
		r := CompileTOML(mut)
		if len(r.Diagnostics) == 0 {
			if _, err := core.ParsePolicy(r.Policy); err != nil {
				t.Fatalf("mutated source accepted but invalid: %v", err)
			}
		}
	}
}
