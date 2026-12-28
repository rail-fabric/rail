// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeLicenseRepo(t *testing.T) string {
	t.Helper()
	src := repoRoot(t)
	root := t.TempDir()
	for _, rel := range []string{
		"LICENSE", "LICENSE-APACHE-2.0", "NOTICE", "LICENSES/AGPL-3.0-only.txt", "LICENSES/Apache-2.0.txt",
		"packages/rust/rail-wire/Cargo.toml", "packages/rust/rail-wire/LICENSE",
		"packages/rust/rail-verify/Cargo.toml", "packages/rust/rail-verify/LICENSE",
		"packages/rust/rail-sdk/Cargo.toml", "packages/rust/rail-sdk/LICENSE",
		"packages/npm/rail-wire/package.json", "packages/npm/rail-wire/LICENSE",
		"packages/npm/sdk/package.json", "packages/npm/sdk/LICENSE",
	} {
		copyFile(t, filepath.Join(src, filepath.FromSlash(rel)), filepath.Join(root, filepath.FromSlash(rel)))
	}
	writeFile(t, filepath.Join(root, "core", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: AGPL-3.0-only\n\npackage core\n")
	writeFile(t, filepath.Join(root, "tools", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n")
	writeFile(t, filepath.Join(root, ".github", "workflows", "a.yml"), "# SPDX-FileCopyrightText: 2026 Rail Contributors\n# SPDX-License-Identifier: Apache-2.0\nname: x\n")
	return root
}

func hasReason(res *result, prefix string) bool {
	for _, r := range res.Reasons {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

func TestLicenseRepositoryAndTamper(t *testing.T) {
	res := checkLicense(repoRoot(t))
	if res.Verdict != "PASS" {
		t.Fatalf("repository license check failed: %v", res.Reasons)
	}
	if res.Details["spdx_files_checked"].(int) < 50 {
		t.Fatalf("unexpected header count: %v", res.Details)
	}

	root := makeLicenseRepo(t)
	if res := checkLicense(root); res.Verdict != "PASS" {
		t.Fatalf("fixture should pass: %v", res.Reasons)
	}

	// Missing header.
	writeFile(t, filepath.Join(root, "tools", "b.go"), "package main\n")
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "SPDX_MISSING") {
		t.Fatalf("missing header not rejected: %v", res.Reasons)
	}
	writeFile(t, filepath.Join(root, "tools", "b.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n")

	// Disallowed identifier.
	writeFile(t, filepath.Join(root, "tools", "c.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: MIT\n\npackage main\n")
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "LICENSE_DISALLOWED") {
		t.Fatalf("disallowed license not rejected: %v", res.Reasons)
	}
	writeFile(t, filepath.Join(root, "tools", "c.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n")

	// Wrong identifier on core.
	writeFile(t, filepath.Join(root, "core", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage core\n")
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "SPDX_MISMATCH") {
		t.Fatalf("core apache header not rejected: %v", res.Reasons)
	}
	writeFile(t, filepath.Join(root, "core", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: AGPL-3.0-only\n\npackage core\n")

	// Modified canonical license.
	lic := filepath.Join(root, "LICENSE")
	data, _ := os.ReadFile(lic)
	data[len(data)-2] ^= 1
	_ = os.WriteFile(lic, data, 0o644)
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "LICENSE_HASH_MISMATCH") {
		t.Fatalf("modified license not rejected: %v", res.Reasons)
	}
	copyFile(t, filepath.Join(repoRoot(t), "LICENSE"), lic)

	// Wrong package metadata.
	npm := filepath.Join(root, "packages", "npm", "rail-wire", "package.json")
	data, _ = os.ReadFile(npm)
	_ = os.WriteFile(npm, []byte(strings.Replace(string(data), "Apache-2.0", "MIT", 1)), 0o644)
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "PACKAGE_LICENSE_MISMATCH") {
		t.Fatalf("wrong package license not rejected: %v", res.Reasons)
	}
	copyFile(t, filepath.Join(repoRoot(t), "packages", "npm", "rail-wire", "package.json"), npm)

	// Apache-2.0 tools/packages importing AGPL core must be rejected.
	writeFile(t, filepath.Join(root, "tools", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n\nimport _ \"rail/core\"\n")
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "LICENSE_BOUNDARY_VIOLATION tools/a.go") {
		t.Fatalf("AGPL import from tools not rejected: %v", res.Reasons)
	}
	writeFile(t, filepath.Join(root, "tools", "a.go"), "// SPDX-FileCopyrightText: 2026 Rail Contributors\n// SPDX-License-Identifier: Apache-2.0\n\npackage main\n")
	writeFile(t, filepath.Join(root, "packages", "python", "adapter.py"), "# SPDX-FileCopyrightText: 2026 Rail Contributors\n# SPDX-License-Identifier: Apache-2.0\nimport rail_core\n")
	if res := checkLicense(root); res.Verdict != "REJECT" || !hasReason(res, "LICENSE_BOUNDARY_VIOLATION packages/python/adapter.py") {
		t.Fatalf("AGPL python import not rejected: %v", res.Reasons)
	}
}

func makeWorkflowRepo(t *testing.T) string {
	t.Helper()
	src := filepath.Join(repoRoot(t), ".github", "workflows")
	root := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		copyFile(t, filepath.Join(src, e.Name()), filepath.Join(root, ".github", "workflows", e.Name()))
	}
	for _, rel := range []string{"core/go.mod", "cmd/rail/go.mod", "tools/rail-gate/go.mod", "tools/release-check/go.mod"} {
		writeFile(t, filepath.Join(root, filepath.FromSlash(rel)), "module rail/test\n\ngo 1.26.0\n")
	}
	return root
}

func mutateWorkflow(t *testing.T, root, name, old, new string) {
	t.Helper()
	p := filepath.Join(root, ".github", "workflows", name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("fixture missing %q in %s", old, name)
	}
	writeFile(t, p, strings.Replace(string(data), old, new, 1))
}

func TestWorkflowRepositoryAndTamper(t *testing.T) {
	if res := checkWorkflows(repoRoot(t)); res.Verdict != "PASS" {
		t.Fatalf("repository workflows failed: %v", res.Reasons)
	}
	cases := []struct {
		name string
		file string
		old  string
		new  string
		want string
	}{
		{"pull_request_target", "ci.yml", "on:\n", "on:\n  pull_request_target:\n", "WORKFLOW_PULL_REQUEST_TARGET"},
		{"unpinned", "ci.yml", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7", "WORKFLOW_ACTION_UNPINNED"},
		{"credentials", "ci.yml", "persist-credentials: false", "persist-credentials: true", "WORKFLOW_CHECKOUT_CREDENTIALS"},
		{"secret", "ci.yml", "          set -euo pipefail", "          set -euo pipefail\n          echo \"${{ secrets.FOO }}\"", "WORKFLOW_SECRET_REFERENCE"},
		{"pr_write", "ci.yml", "permissions:\n  contents: read", "permissions:\n  contents: read\n  actions: write", "WORKFLOW_PR_WRITE_PERMISSION"},
		{"inline", "ci.yml", "echo \"invalid base sha\"", "echo \"${{ github.event.pull_request.title }}\"", "WORKFLOW_INLINE_EXPRESSION"},
		{"merge_group", "ci.yml", "  merge_group:\n", "", "WORKFLOW_TRIGGER_MISSING ci.yml merge_group"},
		{"node_token", "release-publish.yml", "          registry-url: 'https://registry.npmjs.org'", "          registry-url: 'https://registry.npmjs.org'\n          token: ${{ secrets.NPM_TOKEN }}", "WORKFLOW_SECRET_REFERENCE"},
		{"go_module_dir", "rail-gate-authoritative.yml", "        working-directory: trusted/tools/rail-gate\n        run: go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-gate\" .", "        working-directory: trusted\n        run: go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-gate\" ./tools/rail-gate", "WORKFLOW_GO_MODULE_DIR_INVALID"},
		{"go_package_path", "rail-gate-pr.yml", "        working-directory: tools/rail-gate\n        run: go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-gate\" .", "        run: go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-gate\" ./tools/rail-gate", "WORKFLOW_GO_PACKAGE_PATH"},
		{"go_version_file", "ci.yml", "go-version-file: core/go.mod", "go-version-file: go.mod", "WORKFLOW_GO_VERSION_FILE_MISSING"},
		{"gate_range", "rail-gate-pr.yml", "verify-range", "verify", "WORKFLOW_GATE_RANGE_MISSING rail-gate-pr.yml"},
		{"merge_no_merges", "rail-gate-merge-group.yml", "git rev-list --no-merges", "git rev-list", "WORKFLOW_MERGE_RANGE_MISSING rail-gate-merge-group.yml"},
		{"cargo_dir", "ci.yml", "(cd \"$crate\" && cargo fmt --check && cargo test --locked)", "cargo test --locked", "WORKFLOW_CARGO_DIR_INVALID"},
		{"loop_cwd", "release-publish.yml", "          (cd tools/release-check && go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-release-check\" .)\n          \"$RUNNER_TEMP/rail-release-check\" license", "          cd tools/release-check\n          go build -trimpath -buildvcs=false -o \"$RUNNER_TEMP/rail-release-check\" .\n          \"$RUNNER_TEMP/rail-release-check\" license", "WORKFLOW_LOOP_CWD_INVALID release-publish.yml"},
		{"npm_dir", "ci.yml", "(cd packages/npm/sdk && npm test)", "npm test", "WORKFLOW_NPM_DIR_INVALID"},
		{"python_dir", "ci.yml", "cd packages/python", "cd .", "WORKFLOW_PYTHON_DIR_INVALID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := makeWorkflowRepo(t)
			mutateWorkflow(t, root, tc.file, tc.old, tc.new)
			res := checkWorkflows(root)
			if res.Verdict != "REJECT" || !hasReason(res, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, res.Reasons)
			}
		})
	}
	t.Run("merge_range", func(t *testing.T) {
		root := makeWorkflowRepo(t)
		p := filepath.Join(root, ".github", "workflows", "rail-gate-merge-group.yml")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "--merge-group") {
			t.Fatal("fixture missing --merge-group")
		}
		writeFile(t, p, strings.ReplaceAll(string(data), "--merge-group", ""))
		res := checkWorkflows(root)
		if res.Verdict != "REJECT" || !hasReason(res, "WORKFLOW_MERGE_RANGE_MISSING rail-gate-merge-group.yml") {
			t.Fatalf("want WORKFLOW_MERGE_RANGE_MISSING, got %v", res.Reasons)
		}
	})
	t.Run("attest", func(t *testing.T) {
		root := makeWorkflowRepo(t)
		p := filepath.Join(root, ".github", "workflows", "release-publish.yml")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		const attest = "uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2"
		const checkout = "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
		if strings.Count(string(data), attest) != 3 {
			t.Fatalf("fixture expected three attestation steps, got %d", strings.Count(string(data), attest))
		}
		writeFile(t, p, strings.ReplaceAll(string(data), attest, checkout))
		res := checkWorkflows(root)
		if res.Verdict != "REJECT" || !hasReason(res, "WORKFLOW_RELEASE_ATTESTATION_MISSING") {
			t.Fatalf("want WORKFLOW_RELEASE_ATTESTATION_MISSING, got %v", res.Reasons)
		}
	})
	releaseMutations := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"target", "windows/arm64", "windows/arm32", "WORKFLOW_RELEASE_TARGET_MISSING windows/arm64"},
		{"cgo", "CGO_ENABLED=0", "CGO_ENABLED=1", "WORKFLOW_RELEASE_CGO_MISSING"},
		{"checksum", "SHA256SUMS.txt", "SUMS.txt", "WORKFLOW_RELEASE_CHECKSUM_MISSING"},
		{"sbom", "sbom --repo", "bom --repo", "WORKFLOW_RELEASE_SBOM_MISSING"},
		{"upload", "gh release upload", "gh release create", "WORKFLOW_RELEASE_UPLOAD_MISSING"},
		{"draft", "--draft --verify-tag", "--verify-tag", "WORKFLOW_RELEASE_DRAFT_MISSING"},
		{"publish", "--draft=false", "--draft=true", "WORKFLOW_RELEASE_IMMUTABLE_PUBLISH_MISSING"},
	}
	for _, tc := range releaseMutations {
		t.Run("release_"+tc.name, func(t *testing.T) {
			root := makeWorkflowRepo(t)
			p := filepath.Join(root, ".github", "workflows", "release-publish.yml")
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			mutated := strings.ReplaceAll(string(data), tc.old, tc.new)
			if mutated == string(data) {
				t.Fatalf("mutation %s did not change fixture", tc.name)
			}
			writeFile(t, p, mutated)
			res := checkWorkflows(root)
			if res.Verdict != "REJECT" || !hasReason(res, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, res.Reasons)
			}
		})
	}
}

func TestRulesetRepositoryAndTamper(t *testing.T) {
	if res := checkRuleset(repoRoot(t)); res.Verdict != "PASS" {
		t.Fatalf("repository ruleset failed: %v", res.Reasons)
	}
	makeFixture := func(t *testing.T) string {
		root := t.TempDir()
		copyFile(t, filepath.Join(repoRoot(t), ".github", "rulesets", "main.json"), filepath.Join(root, ".github", "rulesets", "main.json"))
		copyFile(t, filepath.Join(repoRoot(t), ".github", "CODEOWNERS"), filepath.Join(root, ".github", "CODEOWNERS"))
		return root
	}
	t.Run("missing_merge_queue", func(t *testing.T) {
		root := makeFixture(t)
		p := filepath.Join(root, ".github", "rulesets", "main.json")
		data, _ := os.ReadFile(p)
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		rules := m["rules"].([]any)
		filtered := []any{}
		for _, r := range rules {
			if asString(asMap(r)["type"]) != "merge_queue" {
				filtered = append(filtered, r)
			}
		}
		m["rules"] = filtered
		out, _ := json.Marshal(m)
		_ = os.WriteFile(p, out, 0o644)
		res := checkRuleset(root)
		if res.Verdict != "REJECT" || !hasReason(res, "RULESET_INVALID rule_missing merge_queue") {
			t.Fatalf("missing merge queue not rejected: %v", res.Reasons)
		}
	})
	t.Run("bypass", func(t *testing.T) {
		root := makeFixture(t)
		p := filepath.Join(root, ".github", "rulesets", "main.json")
		data, _ := os.ReadFile(p)
		_ = os.WriteFile(p, []byte(strings.Replace(string(data), `"bypass_actors": []`, `"bypass_actors": [{"actor_type": "OrganizationAdmin"}]`, 1)), 0o644)
		res := checkRuleset(root)
		if res.Verdict != "REJECT" || !hasReason(res, "RULESET_INVALID bypass_actors_present") {
			t.Fatalf("bypass not rejected: %v", res.Reasons)
		}
	})
	t.Run("missing_context", func(t *testing.T) {
		root := makeFixture(t)
		p := filepath.Join(root, ".github", "rulesets", "main.json")
		data, _ := os.ReadFile(p)
		_ = os.WriteFile(p, []byte(strings.Replace(string(data), `"ci-benchmark-diff"`, `"other"`, 1)), 0o644)
		res := checkRuleset(root)
		if res.Verdict != "REJECT" || !hasReason(res, "RULESET_INVALID required_context_missing ci-benchmark-diff") {
			t.Fatalf("missing context not rejected: %v", res.Reasons)
		}
	})
}

func decisionMap() map[string]any {
	return map[string]any{
		"host": "linux/amd64", "go_version": "go1.26.3", "cpus": 4,
		"allocs_per_decision": 0.0, "allocs_total": 0, "alloc_ops": 200000,
		"tight_ops": 2000000, "tight_ns_per_op": 100.0, "tight_ops_per_sec": 5000000.0,
		"batch_p50_ns": 100000, "batch_p99_ns": 300000, "batch_p999_ns": 600000,
		"rate": 5000, "duration_sec": 3,
		"p50_ns": 100000, "p99_ns": 300000, "p999_ns": 600000,
		"burst_rate": 10000, "burst_duration_sec": 1,
		"burst_p50_ns": 100000, "burst_p99_ns": 300000, "burst_p999_ns": 600000,
		"cpu_percent": 10.0,
		"budget_b1":   true, "budget_b2": true, "budget_b12": true,
	}
}

func writeDecision(t *testing.T, dir, name string, m map[string]any) string {
	t.Helper()
	p := filepath.Join(dir, name)
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadDecisions(t *testing.T, paths ...string) []*decisionReport {
	t.Helper()
	out := []*decisionReport{}
	for _, p := range paths {
		r, err := loadDecision(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestBenchDiffPolicy(t *testing.T) {
	dir := t.TempDir()
	base := decisionMap()
	basePath := writeDecision(t, dir, "base.json", base)

	run := func(cand map[string]any) *result {
		p := writeDecision(t, dir, "cand.json", cand)
		return compareDecision(loadDecisions(t, basePath), loadDecisions(t, p))
	}

	if res := run(decisionMap()); res.Verdict != "PASS" {
		t.Fatalf("identical candidate rejected: %v", res.Reasons)
	}

	jitter := decisionMap()
	jitter["p99_ns"] = 330000 // +10%, within 30%
	if res := run(jitter); res.Verdict != "PASS" {
		t.Fatalf("jitter rejected: %v", res.Reasons)
	}

	slow := decisionMap()
	slow["p99_ns"] = 600000 // 2x
	if res := run(slow); res.Verdict != "REJECT" || !hasReason(res, "LATENCY_REGRESSION p99_ns") {
		t.Fatalf("2x p99 not rejected: %v", res.Reasons)
	}

	alloc := decisionMap()
	alloc["allocs_per_decision"] = 1.0
	if res := run(alloc); res.Verdict != "REJECT" || !hasReason(res, "ALLOCATION_REGRESSION") {
		t.Fatalf("allocation increase not rejected: %v", res.Reasons)
	}

	detAlloc := decisionMap()
	detAlloc["allocs_total"] = 200000
	if res := run(detAlloc); res.Verdict != "REJECT" || !hasReason(res, "DETERMINISTIC_ALLOC_CANDIDATE") {
		t.Fatalf("deterministic allocation counter not rejected: %v", res.Reasons)
	}

	throughput := decisionMap()
	throughput["tight_ops_per_sec"] = 1000000.0
	if res := run(throughput); res.Verdict != "REJECT" || !hasReason(res, "THROUGHPUT_REGRESSION") {
		t.Fatalf("throughput drop not rejected: %v", res.Reasons)
	}

	env := decisionMap()
	env["cpus"] = 8
	if res := run(env); res.Verdict != "REJECT" || !hasReason(res, "ENVIRONMENT_MISMATCH") {
		t.Fatalf("environment mismatch not rejected: %v", res.Reasons)
	}

	param := decisionMap()
	param["rate"] = 6000
	if res := run(param); res.Verdict != "REJECT" || !hasReason(res, "PARAMETER_MISMATCH") {
		t.Fatalf("parameter mismatch not rejected: %v", res.Reasons)
	}

	budget := decisionMap()
	budget["budget_b1"] = false
	if res := run(budget); res.Verdict != "REJECT" || !hasReason(res, "CANDIDATE_BUDGET_FALSE") {
		t.Fatalf("budget false not rejected: %v", res.Reasons)
	}

	// Median-of-three ignores a single noisy outlier.
	c1 := decisionMap()
	c1["p99_ns"] = 330000
	c2 := decisionMap()
	c2["p99_ns"] = 5000000
	c3 := decisionMap()
	c3["p99_ns"] = 310000
	c1p := writeDecision(t, dir, "c1.json", c1)
	c2p := writeDecision(t, dir, "c2.json", c2)
	c3p := writeDecision(t, dir, "c3.json", c3)
	if res := compareDecision(loadDecisions(t, basePath), loadDecisions(t, c1p, c2p, c3p)); res.Verdict != "PASS" {
		t.Fatalf("median did not filter outlier: %v", res.Reasons)
	}
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func gitCommit(t *testing.T, dir, msg string) string {
	t.Helper()
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "-c", "commit.gpgsign=false", "commit", "-q", "-m", msg)
	return gitRun(t, dir, "rev-parse", "HEAD")
}

func TestDCOAndCLA(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "config", "user.name", "Test Contributor")
	gitRun(t, dir, "config", "user.email", "test@example.com")
	writeFile(t, filepath.Join(dir, "README.md"), "base\n")
	base := gitCommit(t, dir, "chore: base")

	writeFile(t, filepath.Join(dir, "tools", "a.txt"), "a\n")
	good := gitCommit(t, dir, "docs: tools\n\nSigned-off-by: Test Contributor <test@example.com>")
	if res := checkDCO(dir, base, good); res.Verdict != "PASS" {
		t.Fatalf("valid tools commit rejected: %v", res.Reasons)
	}

	writeFile(t, filepath.Join(dir, "tools", "b.txt"), "b\n")
	unsigned := gitCommit(t, dir, "docs: no signoff")
	if res := checkDCO(dir, good, unsigned); res.Verdict != "REJECT" || !hasReason(res, "DCO_MISSING") {
		t.Fatalf("unsigned commit accepted: %v", res.Reasons)
	}

	writeFile(t, filepath.Join(dir, "tools", "c.txt"), "c\n")
	wrongEmail := gitCommit(t, dir, "docs: wrong email\n\nSigned-off-by: Other <other@example.com>")
	if res := checkDCO(dir, unsigned, wrongEmail); res.Verdict != "REJECT" || !hasReason(res, "DCO_MISSING") {
		t.Fatalf("wrong email accepted: %v", res.Reasons)
	}

	writeFile(t, filepath.Join(dir, "core", "x.go"), "package core\n")
	coreNoCLA := gitCommit(t, dir, "feat: core change\n\nSigned-off-by: Test Contributor <test@example.com>")
	if res := checkDCO(dir, wrongEmail, coreNoCLA); res.Verdict != "REJECT" || !hasReason(res, "CLA_MISSING") {
		t.Fatalf("core commit without CLA accepted: %v", res.Reasons)
	}

	writeFile(t, filepath.Join(dir, "core", "y.go"), "package core\n")
	coreCLA := gitCommit(t, dir, "feat: core change with CLA\n\nSigned-off-by: Test Contributor <test@example.com>\nRail-CLA: v1")
	if res := checkDCO(dir, coreNoCLA, coreCLA); res.Verdict != "PASS" {
		t.Fatalf("valid CLA core commit rejected: %v", res.Reasons)
	}
}

func TestPackageFileValidation(t *testing.T) {
	validCrate := []string{"Cargo.toml", "Cargo.toml.orig", "Cargo.lock", "README.md", "LICENSE", "NOTICE", "src/lib.rs", "tests/wal.rs"}
	if reasons := validateCrateFileList(validCrate); len(reasons) != 0 {
		t.Fatalf("valid crate rejected: %v", reasons)
	}
	backslashCrate := []string{"Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "NOTICE", "src\\lib.rs", "tests\\wal.rs"}
	if reasons := validateCrateFileList(backslashCrate); len(reasons) != 0 {
		t.Fatalf("windows path crate rejected: %v", reasons)
	}
	missing := []string{"Cargo.toml", "Cargo.lock", "README.md", "NOTICE", "src/lib.rs", "tests/wal.rs"}
	if reasons := validateCrateFileList(missing); len(reasons) == 0 || !strings.Contains(strings.Join(reasons, "|"), "crate missing LICENSE") {
		t.Fatalf("missing crate LICENSE accepted: %v", reasons)
	}
	if reasons := validateCrateFileList(append(validCrate, ".env")); len(reasons) == 0 {
		t.Fatal("crate .env accepted")
	}
	if reasons := validateCrateFileList([]string{"Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "NOTICE", "src/lib.rs"}); len(reasons) == 0 || !strings.Contains(strings.Join(reasons, "|"), "crate missing tests") {
		t.Fatalf("crate without tests accepted: %v", reasons)
	}

	validNpm := []string{"package.json", "index.js", "index.d.ts", "LICENSE", "NOTICE", "README.md"}
	if reasons := validateNpmFileList(validNpm); len(reasons) != 0 {
		t.Fatalf("valid npm rejected: %v", reasons)
	}
	if reasons := validateNpmFileList([]string{"package.json", "index.js", "LICENSE", "README.md"}); len(reasons) < 2 {
		t.Fatalf("npm missing NOTICE/index.d.ts accepted: %v", reasons)
	}
	if reasons := validateNpmFileList(append(validNpm, "node_modules/x.js")); len(reasons) == 0 {
		t.Fatal("npm node_modules accepted")
	}
	if reasons := validateNpmFileList(append(validNpm, "extra.txt")); len(reasons) == 0 || !strings.Contains(strings.Join(reasons, "|"), "unexpected file extra.txt") {
		t.Fatalf("npm unexpected file accepted: %v", reasons)
	}
}

func TestPackageRepositoryDryRun(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Fatal("cargo unavailable; package dry-run test requires cargo")
	}
	if _, err := exec.LookPath("npm"); err != nil {
		t.Fatal("npm unavailable; package dry-run test requires npm")
	}
	res := checkPackage(repoRoot(t), true)
	if res.Verdict != "PASS" || len(res.Reasons) != 0 {
		t.Fatalf("package dry-run failed: verdict=%s reasons=%v", res.Verdict, res.Reasons)
	}
	checks, ok := res.Details["checks"].(map[string]bool)
	if !ok {
		t.Fatalf("missing checks detail: %v", res.Details)
	}
	for _, name := range []string{
		"cargo_package_list", "cargo_publish_dry_run", "cargo_test",
		"rail_verify_cargo_package_list", "rail_verify_cargo_publish_dry_run", "rail_verify_cargo_test",
		"rail_sdk_cargo_package_list", "rail_sdk_cargo_publish_dry_run", "rail_sdk_cargo_test",
		"npm_pack_dry_run", "npm_test", "npm_consumer_smoke",
		"sdk_npm_pack_dry_run", "sdk_npm_test", "sdk_npm_consumer_smoke",
	} {
		if !checks[name] {
			t.Fatalf("check %s not true: %v", name, res.Details)
		}
	}
}

func TestPackageFixtureRejects(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "packages", "rust", "rail-wire", "Cargo.toml"), "[package]\nname = \"rail-wire\"\nversion = \"0.1.2\"\nedition = \"2024\"\n")
	writeFile(t, filepath.Join(root, "packages", "npm", "rail-wire", "package.json"), `{"name":"rail-fixture","version":"0.1.2"}`)
	res := checkPackage(root, false)
	if res.Verdict != "REJECT" || len(res.Reasons) == 0 {
		t.Fatalf("incomplete package fixture not rejected: verdict=%s reasons=%v", res.Verdict, res.Reasons)
	}
}

func BenchmarkCheckLicense(b *testing.B) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := checkLicense(root)
		if res.Verdict != "PASS" {
			b.Fatalf("license check failed: %v", res.Reasons)
		}
	}
}

func BenchmarkCheckWorkflows(b *testing.B) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := checkWorkflows(root)
		if res.Verdict != "PASS" {
			b.Fatalf("workflow check failed: %v", res.Reasons)
		}
	}
}

func BenchmarkCheckBenchDiff(b *testing.B) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	_ = root
	dir := b.TempDir()
	base := decisionMap()
	data, _ := json.Marshal(base)
	p := filepath.Join(dir, "base.json")
	_ = os.WriteFile(p, data, 0o644)
	reports := loadDecisionsBench(b, p)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := compareDecision(reports, reports)
		if res.Verdict != "PASS" {
			b.Fatalf("benchdiff failed: %v", res.Reasons)
		}
	}
}

func loadDecisionsBench(b *testing.B, p string) []*decisionReport {
	b.Helper()
	r, err := loadDecision(p)
	if err != nil {
		b.Fatal(err)
	}
	return []*decisionReport{r}
}
