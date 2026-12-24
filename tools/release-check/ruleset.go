// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asFloat(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func checkRuleset(repo string) *result {
	res := newResult("ruleset")
	path := filepath.Join(repo, ".github", "rulesets", "main.json")
	data, err := os.ReadFile(path)
	if err != nil {
		res.reject("RULESET_INVALID missing")
		res.Details = map[string]any{"ruleset": false}
		return res
	}
	var root map[string]any
	if jerr := json.Unmarshal(data, &root); jerr != nil {
		res.reject("RULESET_INVALID json_invalid")
		res.Details = map[string]any{"ruleset": false}
		return res
	}
	if asString(root["name"]) == "" {
		res.reject("RULESET_INVALID name_missing")
	}
	if asString(root["target"]) != "branch" {
		res.reject("RULESET_INVALID target_invalid")
	}
	if asString(root["enforcement"]) != "active" {
		res.reject("RULESET_INVALID enforcement_invalid")
	}
	cond := asMap(root["conditions"])
	ref := asMap(cond["ref_name"])
	include := asSlice(ref["include"])
	foundDefault := false
	for _, v := range include {
		if asString(v) == "~DEFAULT_BRANCH" {
			foundDefault = true
		}
	}
	if !foundDefault {
		res.reject("RULESET_INVALID default_branch_missing")
	}
	if bypass, ok := root["bypass_actors"].([]any); !ok || len(bypass) != 0 {
		res.reject("RULESET_INVALID bypass_actors_present")
	}
	rules := map[string]map[string]any{}
	for _, raw := range asSlice(root["rules"]) {
		m := asMap(raw)
		t := asString(m["type"])
		if t == "" {
			continue
		}
		rules[t] = asMap(m["parameters"])
	}
	for _, simple := range []string{"deletion", "non_fast_forward", "required_linear_history"} {
		if _, ok := rules[simple]; !ok {
			res.reject("RULESET_INVALID rule_missing " + simple)
		}
	}
	pr, ok := rules["pull_request"]
	if !ok {
		res.reject("RULESET_INVALID rule_missing pull_request")
	} else {
		if n, ok := asFloat(pr["required_approving_review_count"]); !ok || n < 1 {
			res.reject("RULESET_INVALID review_count_invalid")
		}
		for _, b := range []string{"require_code_owner_review", "dismiss_stale_reviews_on_push", "require_last_push_approval", "required_review_thread_resolution"} {
			if v, ok := asBool(pr[b]); !ok || !v {
				res.reject("RULESET_INVALID pr_param_invalid " + b)
			}
		}
		methods := asSlice(pr["allowed_merge_methods"])
		foundSquash := false
		for _, m := range methods {
			if asString(m) == "squash" {
				foundSquash = true
			}
		}
		if !foundSquash {
			res.reject("RULESET_INVALID merge_method_invalid")
		}
	}
	sc, ok := rules["required_status_checks"]
	if !ok {
		res.reject("RULESET_INVALID rule_missing required_status_checks")
	} else {
		if v, ok := asBool(sc["strict_required_status_checks_policy"]); !ok || !v {
			res.reject("RULESET_INVALID strict_checks_invalid")
		}
		if v, ok := asBool(sc["do_not_enforce_on_create"]); !ok || v {
			res.reject("RULESET_INVALID enforce_on_create_invalid")
		}
		contexts := map[string]bool{}
		for _, raw := range asSlice(sc["required_status_checks"]) {
			contexts[asString(asMap(raw)["context"])] = true
		}
		for _, want := range []string{"rail-gate/authoritative", "ci-verify", "ci-benchmark-diff", "ci-release-dry-run"} {
			if !contexts[want] {
				res.reject("RULESET_INVALID required_context_missing " + want)
			}
		}
	}
	mq, ok := rules["merge_queue"]
	if !ok {
		res.reject("RULESET_INVALID rule_missing merge_queue")
	} else {
		if asString(mq["merge_method"]) != "SQUASH" {
			res.reject("RULESET_INVALID mq_method_invalid")
		}
		if asString(mq["grouping_strategy"]) != "ALLGREEN" {
			res.reject("RULESET_INVALID mq_grouping_invalid")
		}
		for _, pair := range []struct {
			key  string
			want float64
		}{{"min_entries_to_merge", 1}, {"max_entries_to_merge", 5}, {"max_entries_to_build", 5}, {"check_response_timeout_minutes", 60}, {"min_entries_to_merge_wait_minutes", 5}} {
			if v, ok := asFloat(mq[pair.key]); !ok || v != pair.want {
				res.reject("RULESET_INVALID mq_param_invalid " + pair.key)
			}
		}
	}

	codeownersPath := filepath.Join(repo, ".github", "CODEOWNERS")
	co, cerr := os.ReadFile(codeownersPath)
	if cerr != nil {
		res.reject("RULESET_INVALID codeowners_missing")
	} else {
		cos := string(co)
		for _, want := range []string{"* @", "/core/", "/specs/", "/tools/", "/packages/", "/.github/"} {
			if !strings.Contains(cos, want) {
				res.reject("RULESET_INVALID codeowners_coverage_missing " + strings.TrimSpace(want))
			}
		}
	}
	res.Details = map[string]any{"ruleset": true, "rule_types": len(rules)}
	sort.Strings(res.Reasons)
	return res
}

func runRuleset(args []string) int {
	fs := flag.NewFlagSet("ruleset", flag.ContinueOnError)
	repo := addRepoFlag(fs)
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	res := checkRuleset(*repo)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	return 1
}
