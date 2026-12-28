// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"os"
	"path"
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

type runBlock struct {
	body       string
	workingDir string
}

func stepWorkingDir(step []string) string {
	for _, line := range step {
		t := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(t, "working-directory:") {
			v := strings.TrimSpace(strings.TrimPrefix(t, "working-directory:"))
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

func runBlocks(lines []string) []runBlock {
	var blocks []runBlock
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
		step := stepBlock(lines, i)
		wd := stepWorkingDir(step)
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
			blocks = append(blocks, runBlock{body: b.String(), workingDir: wd})
		} else {
			blocks = append(blocks, runBlock{body: val, workingDir: wd})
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
		checkOneWorkflow(repo, doc, res)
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

func checkOneWorkflow(repo string, doc *workflowDoc, res *result) {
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
	for _, rb := range runBlocks(doc.lines) {
		if strings.Contains(rb.body, "${{") {
			for _, bad := range []string{"github.event.", "github.head_ref", "github.ref_name", "github.actor", "github.ref"} {
				if strings.Contains(rb.body, bad) {
					res.reject("WORKFLOW_INLINE_EXPRESSION " + name)
				}
			}
		}
	}
	checkWorkflowModules(repo, doc, res)

	hasPR := doc.triggers["pull_request"]
	if hasPR {
		if !strings.Contains(joined, "permissions:") || strings.Contains(joined, ": write") || strings.Contains(joined, "write-all") {
			res.reject("WORKFLOW_PR_WRITE_PERMISSION " + name)
		}
	}

	if strings.Contains(name, "rail-gate-authoritative") || strings.Contains(name, "rail-gate-merge-group") {
		for _, rb := range runBlocks(doc.lines) {
			for _, bad := range []string{"go test", "go run", "cargo ", "npm ", "make ", "python ", "bash "} {
				if strings.Contains(rb.body, bad) {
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
		if !strings.Contains(joined, "verify-range") || !strings.Contains(joined, "--merge-group") || !strings.Contains(joined, "git rev-list --no-merges") {
			res.reject("WORKFLOW_MERGE_RANGE_MISSING rail-gate-merge-group.yml")
		}
	case "rail-gate-pr.yml":
		if !doc.triggers["pull_request"] {
			res.reject("WORKFLOW_TRIGGER_MISSING rail-gate-pr.yml pull_request")
		}
		if !strings.Contains(joined, "verify-range") {
			res.reject("WORKFLOW_GATE_RANGE_MISSING rail-gate-pr.yml")
		}
	case "rail-gate-authoritative.yml":
		if !doc.triggers["workflow_run"] {
			res.reject("WORKFLOW_TRIGGER_MISSING rail-gate-authoritative.yml workflow_run")
		}
		if !strings.Contains(joined, "verify-range") {
			res.reject("WORKFLOW_GATE_RANGE_MISSING rail-gate-authoritative.yml")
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
		for _, target := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
			if !strings.Contains(joined, target) {
				res.reject("WORKFLOW_RELEASE_TARGET_MISSING " + target)
			}
		}
		if !strings.Contains(joined, "CGO_ENABLED=0") {
			res.reject("WORKFLOW_RELEASE_CGO_MISSING")
		}
		if !strings.Contains(joined, "SHA256SUMS.txt") {
			res.reject("WORKFLOW_RELEASE_CHECKSUM_MISSING")
		}
		if !strings.Contains(joined, "bom.json") || !strings.Contains(joined, "sbom --repo") {
			res.reject("WORKFLOW_RELEASE_SBOM_MISSING")
		}
		if !strings.Contains(joined, "gh release upload") {
			res.reject("WORKFLOW_RELEASE_UPLOAD_MISSING")
		}
		if !releaseCreateDraftRe.MatchString(joined) {
			res.reject("WORKFLOW_RELEASE_DRAFT_MISSING")
		}
		if !releasePublishRe.MatchString(joined) {
			res.reject("WORKFLOW_RELEASE_IMMUTABLE_PUBLISH_MISSING")
		}
	}
	_ = all
}

var (
	goVersionFileRe      = regexp.MustCompile(`(?m)^\s*go-version-file:\s*['"]?([^'"\s#]+)['"]?`)
	goCommandRe          = regexp.MustCompile(`\b(?:go\s+(?:build|test|vet|run|install|list)|gofmt)\b`)
	goToolsPathRe        = regexp.MustCompile(`\bgo\s+(?:build|test|vet|run|install|list)\b[^\n]*\s\./tools/`)
	cargoCmdRe           = regexp.MustCompile(`\bcargo\s+(?:test|build|check|fmt|clippy|package|publish|run|metadata)\b`)
	npmCmdRe             = regexp.MustCompile(`\bnpm\s+(?:test|pack|publish|install|ci|run)\b`)
	pythonCmdRe          = regexp.MustCompile(`\bpython3?\s+-m\s+unittest\b`)
	cdCommandRe          = regexp.MustCompile(`^\(?cd\s+([^\s&;)]+)(.*)$`)
	subshellCdRe         = regexp.MustCompile(`\(cd\s+([^\s&)]+)\s*&&\s*(.+)\)`)
	releaseCreateDraftRe = regexp.MustCompile(`gh release create[^\n]*--draft(?:\s|$)`)
	releasePublishRe     = regexp.MustCompile(`gh release edit[^\n]*--draft=false`)
)

func trimShellToken(s string) string {
	return strings.Trim(strings.TrimSpace(s), `"'`)
}

func joinShellDir(cwd, dir string) string {
	dir = trimShellToken(dir)
	if dir == "" {
		return cwd
	}
	if strings.HasPrefix(dir, "$") || strings.HasPrefix(dir, "/") {
		return dir
	}
	if cwd == "" || cwd == "." {
		return path.Clean(dir)
	}
	if strings.HasPrefix(cwd, "$") || strings.HasPrefix(cwd, "/") {
		return path.Clean(cwd + "/" + dir)
	}
	return path.Clean(path.Join(cwd, dir))
}

func repoRelativeDir(cwd string) string {
	c := strings.ReplaceAll(trimShellToken(cwd), "\\", "/")
	switch {
	case c == "", c == ".", c == "./":
		return ""
	case strings.HasPrefix(c, "$RUNNER_TEMP/base/"):
		c = strings.TrimPrefix(c, "$RUNNER_TEMP/base/")
	case strings.HasPrefix(c, "$GITHUB_WORKSPACE/"):
		c = strings.TrimPrefix(c, "$GITHUB_WORKSPACE/")
	case strings.HasPrefix(c, "trusted/"):
		c = strings.TrimPrefix(c, "trusted/")
	case c == "trusted":
		c = ""
	case strings.HasPrefix(c, "$"):
		return ""
	}
	c = path.Clean(c)
	if c == "." {
		return ""
	}
	return c
}

func goModuleExists(repo, rel string) bool {
	if repo == "" {
		return true
	}
	fi, err := os.Stat(filepath.Join(repo, filepath.FromSlash(rel), "go.mod"))
	return err == nil && !fi.IsDir()
}

func checkCommandLine(repo, name, cwd, line string, loopCrate bool, res *result) {
	if goToolsPathRe.MatchString(line) {
		res.reject("WORKFLOW_GO_PACKAGE_PATH " + name)
	}
	if goCommandRe.MatchString(line) {
		rel := repoRelativeDir(cwd)
		if !goModuleExists(repo, rel) {
			res.reject("WORKFLOW_GO_MODULE_DIR_INVALID " + name + " " + cwd)
		}
	}
	if cargoCmdRe.MatchString(line) {
		rel := repoRelativeDir(cwd)
		if !(strings.HasPrefix(rel, "packages/rust/") || (loopCrate && cwd == "$crate")) {
			res.reject("WORKFLOW_CARGO_DIR_INVALID " + name + " " + cwd)
		}
	}
	if npmCmdRe.MatchString(line) {
		rel := repoRelativeDir(cwd)
		if !strings.HasPrefix(rel, "packages/npm/") {
			res.reject("WORKFLOW_NPM_DIR_INVALID " + name + " " + cwd)
		}
	}
	if pythonCmdRe.MatchString(line) {
		rel := repoRelativeDir(cwd)
		if rel != "packages/python" {
			res.reject("WORKFLOW_PYTHON_DIR_INVALID " + name + " " + cwd)
		}
	}
}

func checkWorkflowModules(repo string, doc *workflowDoc, res *result) {
	name := doc.name
	for _, m := range goVersionFileRe.FindAllStringSubmatch(strings.Join(doc.lines, "\n"), -1) {
		p := strings.TrimPrefix(m[1], "trusted/")
		if repo != "" {
			fi, err := os.Stat(filepath.Join(repo, filepath.FromSlash(p)))
			if err != nil || fi.IsDir() || filepath.Base(p) != "go.mod" {
				res.reject("WORKFLOW_GO_VERSION_FILE_MISSING " + name + " " + m[1])
			}
		}
	}
	for _, rb := range runBlocks(doc.lines) {
		cwd := rb.workingDir
		if cwd == "" {
			cwd = "."
		}
		loopCrate := strings.Contains(rb.body, "for crate in packages/rust/")
		for _, raw := range strings.Split(rb.body, "\n") {
			line := strings.TrimSpace(stripComment(raw))
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "for crate in packages/rust/") && repoRelativeDir(cwd) != "" {
				res.reject("WORKFLOW_LOOP_CWD_INVALID " + name + " " + cwd)
			}
			if m := subshellCdRe.FindStringSubmatch(line); m != nil {
				checkCommandLine(repo, name, joinShellDir(cwd, m[1]), m[2], loopCrate, res)
				continue
			}
			if m := cdCommandRe.FindStringSubmatch(line); m != nil {
				cwd = joinShellDir(cwd, m[1])
				rest := strings.TrimSpace(m[2])
				if strings.HasPrefix(rest, "&&") {
					checkCommandLine(repo, name, cwd, strings.TrimPrefix(rest, "&&"), loopCrate, res)
				}
				continue
			}
			checkCommandLine(repo, name, cwd, line, loopCrate, res)
		}
	}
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
