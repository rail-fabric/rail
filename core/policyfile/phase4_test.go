// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import (
	"testing"

	"rail/core"
)

func TestPhase4EgressGuardPolicyCompileJSONAndTOML(t *testing.T) {
	jsonSrc := `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":["authorize_mutation"],"rules":[{"resource_id":1,"ops":["authorize_mutation"],"max_amount_minor":100,"spend_limit_minor":100,"max_request_bytes":512,"allowed_content_types":["application/json","text/plain"],"deny_body_patterns":["AKIA","BEGIN PRIVATE KEY"]}]}`
	tomlSrc := `policy_epoch = 1
authority_epoch = 1
default_allowed_ops = ["authorize_mutation"]
[[rules]]
resource_id = 1
ops = ["authorize_mutation"]
max_amount_minor = 100
spend_limit_minor = 100
max_request_bytes = 512
allowed_content_types = ["application/json", "text/plain"]
deny_body_patterns = ["AKIA", "BEGIN PRIVATE KEY"]
`
	for name, src := range map[string]string{"json": jsonSrc, "toml": tomlSrc} {
		res := CompileAuto("rail."+name, []byte(src))
		if len(res.Diagnostics) > 0 {
			t.Fatalf("%s diagnostics: %+v", name, res.Diagnostics)
		}
		if len(res.Policy) < 9 || res.Policy[8] != 3 {
			t.Fatalf("%s did not emit RAILPOL2 v3", name)
		}
		p, err := core.ParsePolicy(res.Policy)
		if err != nil {
			t.Fatalf("%s parse: %v", name, err)
		}
		r := p.V2.Rules[0]
		if r.MaxRequestBytes != 512 || r.AllowedContentTypes != "application/json,text/plain" || r.DenyBodyPatterns != "AKIA\nBEGIN PRIVATE KEY" {
			t.Fatalf("%s guard fields: %+v", name, r)
		}
	}
}

func TestPhase4EgressGuardPolicyRejections(t *testing.T) {
	base := `{"policy_epoch":1,"authority_epoch":1,"default_allowed_ops":["authorize_mutation"],"rules":[{"resource_id":1,"ops":["authorize_mutation"],"max_amount_minor":100,"spend_limit_minor":100,%s}]}`
	cases := []struct{ extra, code string }{
		{`"max_request_bytes":0`, CodeRange},
		{`"max_request_bytes":16777217`, CodeRange},
		{`"allowed_content_types":[]`, CodeRange},
		{`"allowed_content_types":["bad;type"]`, CodeRange},
		{`"deny_body_patterns":[""]`, CodeRange},
		{`"deny_body_patterns":["123456789012345678901234567890123"]`, CodeRange},
	}
	for _, tc := range cases {
		res := CompileJSON([]byte(replaceFirst(base, "%s", tc.extra)))
		if len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != tc.code {
			t.Fatalf("%s: diagnostics=%+v", tc.extra, res.Diagnostics)
		}
	}
}
