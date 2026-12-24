// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var allowedActionPins = map[string]string{
	"actions/checkout":                "3d3c42e5aac5ba805825da76410c181273ba90b1",
	"actions/setup-go":                "924ae3a1cded613372ab5595356fb5720e22ba16",
	"actions/setup-node":              "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
	"dtolnay/rust-toolchain":          "d915a31d3cb64096b97269d1c7dd6373c82e7d31",
	"rust-lang/crates-io-auth-action": "3268eb413133e2960fa4ae0e963ca76380c54cd9",
	"actions/attest-build-provenance": "4d101475d8b20a2381f78447822ac1eab6504dd8",
}

var usesRe = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)['"]?`)

type workflowDoc struct {
	name     string
	lines    []string
	triggers map[string]bool
	perms    map[string]string
	permAll  string
	uses     []string
}

func stripComment(s string) string {
	if idx := strings.Index(s, " #"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func indentOf(s string) int {
	n := 0
	for _, c := range s {
		if c == ' ' {
			n++
		} else if c == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func parseWorkflow(name string, data []byte) *workflowDoc {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	doc := &workflowDoc{name: name, lines: lines, triggers: map[string]bool{}, perms: map[string]string{}}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(stripComment(line))
		if trim == "" {
			continue
		}
		ind := indentOf(line)
		if ind == 0 && (trim == "on:" || strings.HasPrefix(trim, "on: ")) {
			// Collect the trigger block until the next top-level key.
			for j := i + 1; j < len(lines); j++ {
				raw := lines[j]
				if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
					continue
				}
				if indentOf(raw) == 0 {
					break
				}
				t := strings.TrimSpace(stripComment(raw))
				if strings.HasSuffix(t, ":") {
					doc.triggers[strings.TrimSuffix(t, ":")] = true
				}
				if strings.HasPrefix(t, "tags:") && strings.Contains(t, "v*") {
					doc.triggers["tags:v*"] = true
				}
			}
			if strings.HasPrefix(trim, "on: ") {
				doc.triggers[strings.TrimSpace(strings.TrimPrefix(trim, "on: "))] = true
			}
		}
		if ind == 0 && (trim == "permissions:" || strings.HasPrefix(trim, "permissions: ")) {
			if strings.HasPrefix(trim, "permissions: ") {
				doc.permAll = strings.TrimSpace(strings.TrimPrefix(trim, "permissions: "))
			}
			for j := i + 1; j < len(lines); j++ {
				raw := lines[j]
				if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
					continue
				}
				if indentOf(raw) == 0 {
					break
				}
				t := strings.TrimSpace(stripComment(raw))
				parts := strings.SplitN(t, ":", 2)
				if len(parts) == 2 {
					doc.perms[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
				}
			}
		}
		if m := usesRe.FindStringSubmatch(line); m != nil {
			doc.uses = append(doc.uses, m[1])
		}
	}
	return doc
}

// stepBlock returns the lines belonging to the step containing line index i.
func stepBlock(lines []string, i int) []string {
	stepStart := i
	stepIndent := indentOf(lines[i])
	if strings.HasPrefix(strings.TrimSpace(lines[i]), "- ") {
		stepIndent = indentOf(lines[i])
	} else {
		for j := i - 1; j >= 0; j-- {
			t := strings.TrimSpace(lines[j])
			if strings.HasPrefix(t, "- ") && indentOf(lines[j]) < stepIndent {
				stepStart = j
				stepIndent = indentOf(lines[j])
				break
			}
			if t != "" && indentOf(lines[j]) == 0 {
				break
			}
		}
	}
	end := len(lines)
	for j := stepStart + 1; j < len(lines); j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := indentOf(lines[j])
		if ind < stepIndent {
			end = j
			break
		}
		if ind == stepIndent && strings.HasPrefix(t, "- ") {
			end = j
			break
		}
	}
	return lines[stepStart:end]
}

func runBlocks(lines []string) []string {
	var blocks []string
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		idx := strings.Index(line, "run:")
		if idx < 0 {
			continue
		}
		prefix := strings.TrimSpace(line[:idx])
		if prefix != "" && prefix != "-" {
			continue
		}
		val := strings.TrimSpace(line[idx+len("run:"):])
		baseIndent := indentOf(line)
		if val == "|" || val == ">" || val == "|-" || val == ">-" {
			var b strings.Builder
			for j := i + 1; j < len(lines); j++ {
				raw := lines[j]
				if strings.TrimSpace(raw) != "" && indentOf(raw) <= baseIndent {
					break
				}
				b.WriteString(raw)
				b.WriteByte('\n')
			}
			blocks = append(blocks, b.String())
		} else {
			blocks = append(blocks, val)
		}
	}
	return blocks
}

func checkWorkflows(repo string) *result {
	res := newResult("workflows")
	dir := filepath.Join(repo, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		res.reject("WORKFLOW_DIR_MISSING")
		res.Details = map[string]any{"workflows": 0}
		return res
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yml") && !strings.HasSuffix(e.Name(), ".yaml")) {
			continue
		}
		seen[e.Name()] = true
		data, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			res.reject("WORKFLOW_READ_ERROR " + e.Name())
			continue
		}
		doc := parseWorkflow(e.Name(), data)
		checkOneWorkflow(doc, res)
	}
	required := []string{"rail-gate-pr.yml", "rail-gate-authoritative.yml", "rail-gate-merge-group.yml", "ci.yml", "benchmark-diff.yml", "release-dry-run.yml", "release-publish.yml"}
	for _, name := range required {
		if !seen[name] {
			res.reject("WORKFLOW_REQUIRED_MISSING " + name)
		}
	}
	res.Details = map[string]any{"workflows": len(seen)}
	sort.Strings(res.Reasons)
	return res
}

func checkOneWorkflow(doc *workflowDoc, res *result) {
	all := strings.Join(doc.lines, "\n")
	nonComment := make([]string, 0, len(doc.lines))
	for _, line := range doc.lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		nonComment = append(nonComment, stripComment(line))
	}
	joined := strings.Join(nonComment, "\n")
	name := doc.name

	if strings.Contains(joined, "pull_request_target") {
		res.reject("WORKFLOW_PULL_REQUEST_TARGET " + name)
	}
	if strings.Contains(joined, "allow-unsafe-pr-checkout") {
		res.reject("WORKFLOW_UNSAFE_CHECKOUT " + name)
	}
	if strings.Contains(joined, "self-hosted") {
		res.reject("WORKFLOW_SELF_HOSTED " + name)
	}
	if strings.Contains(joined, "secrets.") {
		res.reject("WORKFLOW_SECRET_REFERENCE " + name)
	}
	if doc.permAll == "" {
		if len(doc.perms) == 0 {
			res.reject("WORKFLOW_PERMISSIONS_MISSING " + name)
		}
	} else if doc.permAll != "read-all" && doc.permAll != "{}" {
		res.reject("WORKFLOW_PERMISSIONS_INVALID " + name)
	}

	// All action references must be full SHA pins from the allowlist.
	hasCheckout := false
	for _, ref := range doc.uses {
		if strings.HasPrefix(ref, "./") {
			continue
		}
		if strings.HasPrefix(ref, "actions/checkout@") {
			hasCheckout = true
		}
		at := strings.LastIndex(ref, "@")
		if at <= 0 {
			res.reject("WORKFLOW_ACTION_UNPINNED " + name + " " + ref)
			continue
		}
		repoName, sha := ref[:at], ref[at+1:]
		want, ok := allowedActionPins[repoName]
		if !ok {
			res.reject("WORKFLOW_ACTION_NOT_ALLOWED " + name + " " + repoName)
			continue
		}
		if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(sha) || sha != want {
			res.reject("WORKFLOW_ACTION_UNPINNED " + name + " " + ref)
		}
	}
	if !hasCheckout {
		res.reject("WORKFLOW_CHECKOUT_MISSING " + name)
	}

	// Per-step hardening inputs.
	for i, line := range doc.lines {
		m := usesRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ref := m[1]
		block := strings.Join(stepBlock(doc.lines, i), "\n")
		switch {
		case strings.HasPrefix(ref, "actions/checkout@"):
			if !strings.Contains(block, "persist-credentials: false") {
				res.reject("WORKFLOW_CHECKOUT_CREDENTIALS " + name)
			}
		case strings.HasPrefix(ref, "actions/setup-go@"):
			if !strings.Contains(block, "cache: false") {
				res.reject("WORKFLOW_SETUP_GO_CACHE " + name)
			}
		case strings.HasPrefix(ref, "actions/setup-node@"):
			if !strings.Contains(block, "package-manager-cache: false") {
				res.reject("WORKFLOW_SETUP_NODE_CACHE " + name)
			}
		}
	}

	// Untrusted interpolation in run blocks.
	for _, block := range runBlocks(doc.lines) {
		if strings.Contains(block, "${{") {
			for _, bad := range []string{"github.event.", "github.head_ref", "github.ref_name", "github.actor", "github.ref"} {
				if strings.Contains(block, bad) {
					res.reject("WORKFLOW_INLINE_EXPRESSION " + name)
				}
			}
		}
	}

	hasPR := doc.triggers["pull_request"]
	if hasPR {
		if !strings.Contains(joined, "permissions:") || strings.Contains(joined, ": write") || strings.Contains(joined, "write-all") {
			res.reject("WORKFLOW_PR_WRITE_PERMISSION " + name)
		}
	}

	if strings.Contains(name, "rail-gate-authoritative") || strings.Contains(name, "rail-gate-merge-group") {
		for _, block := range runBlocks(doc.lines) {
			for _, bad := range []string{"go test", "go run", "cargo ", "npm ", "make ", "python ", "bash "} {
				if strings.Contains(block, bad) {
					res.reject("WORKFLOW_TRUSTED_EXECUTES_CANDIDATE " + name)
				}
			}
		}
	}

	switch name {
	case "ci.yml":
		for _, t := range []string{"pull_request", "merge_group", "push"} {
			if !doc.triggers[t] {
				res.reject("WORKFLOW_TRIGGER_MISSING ci.yml " + t)
			}
		}
	case "benchmark-diff.yml", "release-dry-run.yml":
		for _, t := range []string{"pull_request", "merge_group"} {
			if !doc.triggers[t] {
				res.reject("WORKFLOW_TRIGGER_MISSING " + name + " " + t)
			}
		}
	case "rail-gate-merge-group.yml":
		if !doc.triggers["merge_group"] {
			res.reject("WORKFLOW_TRIGGER_MISSING rail-gate-merge-group.yml merge_group")
		}
		if doc.perms["statuses"] != "write" {
			res.reject("WORKFLOW_PERMISSION_MISSING rail-gate-merge-group.yml statuses:write")
		}
		if hasPR {
			res.reject("WORKFLOW_MERGE_GROUP_HAS_PR_TRIGGER")
		}
	case "rail-gate-pr.yml":
		if !doc.triggers["pull_request"] {
			res.reject("WORKFLOW_TRIGGER_MISSING rail-gate-pr.yml pull_request")
		}
	case "rail-gate-authoritative.yml":
		if !doc.triggers["workflow_run"] {
			res.reject("WORKFLOW_TRIGGER_MISSING rail-gate-authoritative.yml workflow_run")
		}
	case "release-publish.yml":
		if !doc.triggers["push"] || !doc.triggers["tags:v*"] {
			res.reject("WORKFLOW_RELEASE_TRIGGER_INVALID")
		}
		if hasPR || doc.triggers["merge_group"] || doc.triggers["workflow_run"] {
			res.reject("WORKFLOW_RELEASE_PRIVILEGED_TRIGGER")
		}
		if !strings.Contains(joined, "environment: release") {
			res.reject("WORKFLOW_RELEASE_ENVIRONMENT_MISSING")
		}
		if doc.perms["id-token"] != "write" {
			res.reject("WORKFLOW_RELEASE_OIDC_MISSING")
		}
		if doc.perms["attestations"] != "write" {
			res.reject("WORKFLOW_RELEASE_ATTESTATION_PERMISSION_MISSING")
		}
		if !strings.Contains(joined, "actions/attest-build-provenance@") {
			res.reject("WORKFLOW_RELEASE_ATTESTATION_MISSING")
		}
		if strings.Contains(joined, "secrets.NPM_TOKEN") || strings.Contains(joined, "secrets.CARGO_REGISTRY_TOKEN") || strings.Contains(joined, "secrets.NODE_AUTH_TOKEN") {
			res.reject("WORKFLOW_RELEASE_LONG_LIVED_TOKEN")
		}
		if !strings.Contains(joined, "cargo publish") || !strings.Contains(joined, "npm publish") {
			res.reject("WORKFLOW_RELEASE_PUBLISH_COMMAND_MISSING")
		}
		if !strings.Contains(joined, "--provenance") && !strings.Contains(joined, "provenance") {
			res.reject("WORKFLOW_RELEASE_PROVENANCE_MISSING")
		}
	}
	_ = all
}

func runWorkflows(args []string) int {
	fs := flag.NewFlagSet("workflows", flag.ContinueOnError)
	repo := addRepoFlag(fs)
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	res := checkWorkflows(*repo)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	return 1
}
