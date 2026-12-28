// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import (
	"testing"

	"rail/core"
)

func TestPhase3ExtendedPolicyCompileJSONAndTOML(t *testing.T) {
	jsonSrc := `{
	  "policy_epoch": 3,
	  "authority_epoch": 1,
	  "default_allowed_ops": ["authorize_mutation", "escrow_release"],
	  "rules": [{
	    "resource_id": 11,
	    "ops": ["authorize_mutation", "escrow_release"],
	    "max_amount_minor": 10000,
	    "spend_limit_minor": 50000,
	    "escrow_threshold_minor": 1000,
	    "require_escrow": true,
	    "auto_release_after_ms": 500,
	    "max_calls_per_window": 5,
	    "max_spend_micros_per_window": 100000,
	    "window_ms": 1000
	  }]
	}`
	tomlSrc := `policy_epoch = 3
authority_epoch = 1
default_allowed_ops = ["authorize_mutation", "escrow_release"]
[[rules]]
resource_id = 11
ops = ["authorize_mutation", "escrow_release"]
max_amount_minor = 10000
spend_limit_minor = 50000
escrow_threshold_minor = 1000
require_escrow = true
auto_release_after_ms = 500
max_calls_per_window = 5
max_spend_micros_per_window = 100000
window_ms = 1000
`
	for name, src := range map[string]string{"json": jsonSrc, "toml": tomlSrc} {
		res := CompileAuto("rail."+name, []byte(src))
		if len(res.Diagnostics) > 0 {
			t.Fatalf("%s diagnostics: %+v", name, res.Diagnostics)
		}
		if len(res.Policy) < 9 || res.Policy[8] != 2 {
			t.Fatalf("%s did not emit RAILPOL2 v2", name)
		}
		p, err := core.ParsePolicy(res.Policy)
		if err != nil {
			t.Fatalf("%s parse: %v", name, err)
		}
		r := p.V2.Rules[0]
		if r.AutoReleaseAfterMs != 500 || r.MaxCallsPerWindow != 5 ||
			r.MaxSpendMicrosPerWindow != 100000 || r.WindowMs != 1000 {
			t.Fatalf("%s extended fields lost: %+v", name, r)
		}
	}
}

func TestPhase3ExtendedPolicyRejections(t *testing.T) {
	base := `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":["authorize_mutation"],"rules":[{"resource_id":1,"ops":["authorize_mutation"],"max_amount_minor":100,"spend_limit_minor":100,"require_escrow":true,%s}]}`
	cases := []struct {
		name, extra string
		wantCode    string
	}{
		{"auto release too low", `"auto_release_after_ms":99`, CodeRange},
		{"auto release too high", `"auto_release_after_ms":86400001`, CodeRange},
		{"window without threshold", `"window_ms":1000`, CodeField},
		{"threshold without window", `"max_calls_per_window":5`, CodeRange},
		{"zero window", `"max_calls_per_window":5,"window_ms":0`, CodeRange},
	}
	for _, tc := range cases {
		src := base
		if tc.extra != "" {
			src = replaceFirst(src, "%s", tc.extra)
		}
		res := CompileJSON([]byte(src))
		if len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != tc.wantCode {
			t.Fatalf("%s: diagnostics=%+v want code %s", tc.name, res.Diagnostics, tc.wantCode)
		}
	}
	// auto_release_after_ms requires an escrow rule.
	nonEscrow := `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":["authorize_mutation"],"rules":[{"resource_id":1,"ops":["authorize_mutation"],"max_amount_minor":100,"spend_limit_minor":100,"auto_release_after_ms":500}]}`
	res := CompileJSON([]byte(nonEscrow))
	if len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != CodeField {
		t.Fatalf("non-escrow auto release accepted: %+v", res.Diagnostics)
	}
}

func replaceFirst(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}
