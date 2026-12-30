// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

func TestVersionAlignmentV020(t *testing.T) {
	if core.Version != "0.2.3" {
		t.Fatalf("core.Version=%q want 0.2.3", core.Version)
	}
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(raw)
	}
	for _, rel := range []string{"packages/npm/rail-wire/package.json", "packages/npm/sdk/package.json"} {
		var pkg struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal([]byte(read(rel)), &pkg); err != nil || pkg.Version != "0.2.3" {
			t.Fatalf("%s version=%q err=%v", rel, pkg.Version, err)
		}
	}
	for _, rel := range []string{
		"packages/rust/rail-wire/Cargo.toml", "packages/rust/rail-verify/Cargo.toml", "packages/rust/rail-sdk/Cargo.toml",
		"packages/python/pyproject.toml", "deploy/helm/rail/Chart.yaml", "scripts/install.sh",
	} {
		text := read(rel)
		if !strings.Contains(text, "0.2.3") {
			t.Fatalf("%s missing 0.2.3", rel)
		}
	}
	for _, rel := range []string{"packages/rust/rail-wire/Cargo.lock", "packages/rust/rail-verify/Cargo.lock", "packages/rust/rail-sdk/Cargo.lock"} {
		if !strings.Contains(read(rel), "version = \"0.2.3\"") {
			t.Fatalf("%s lock version not 0.2.3", rel)
		}
	}
	// Governance docs and skill must exist and be linked from README.
	readme := read("README.md")
	for _, want := range []string{"SECURITY.md", "CONTRIBUTING.md", "SKILL.md", "docs/DEPLOYMENT.md", "LICENSING.md"} {
		if !strings.Contains(readme, want) {
			t.Fatalf("README missing %s", want)
		}
	}
	skill := read("SKILL.md")
	for _, cmd := range []string{
		"rail doctor", "rail exec", "--sandbox", "rail policy test", "rail policy diff",
		"rail escrow list", "rail circuit status", "rail lease delegate", "rail recover",
		"rail audit query", "rail serve", "--webhook-url", "--metrics-addr", "rail version",
	} {
		if !strings.Contains(skill, cmd) {
			t.Fatalf("SKILL.md missing %q", cmd)
		}
	}
	// SKILL.md must stay self-sufficient for external agents: concrete
	// workspace/policy/cases schemas and the exec/verify/approve sequence.
	for _, want := range []string{
		"Complete Self-Contained Workspace & Policy Schemas",
		`"hosts": ["api.example.com"]`,
		`default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]`,
		"resource_id = 1",
		"max_amount_minor = 1000",
		"escrow_threshold_minor = 500",
		"max_calls_per_window = 10",
		"max_spend_micros_per_window = 1000000",
		"window_ms = 1000",
		`"cases": [`,
		"--alg both --pretty",
		"rail approve --workspace . --escrow-id <32-hex-request-id> --json",
	} {
		if !strings.Contains(skill, want) {
			t.Fatalf("SKILL.md missing self-sufficient schema %q", want)
		}
	}
}

// TestReleaseHygieneV020 guards the release/v0.2.0 pre-push cleanup: the
// superseded branch token must not appear in active user-facing files, frozen
// specs/ledger history stays intact, and SECURITY.md carries the exact row.
func TestReleaseHygieneV020(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(raw)
	}
	wantRow := "| `0.2.x` | **Supported** — active release line (v0.2.3 on release/v0.2.3, targeting main). |"
	if !strings.Contains(read("SECURITY.md"), wantRow) {
		t.Fatal("SECURITY.md missing exact 0.2.x supported row")
	}
	needle := "frontier-" + "2027"
	activeFiles := []string{"README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "ROADMAP.md", "LICENSING.md", "SKILL.md"}
	activeDirs := []string{"docs", "deploy", "scripts", "core", "cmd", "packages"}
	for _, f := range activeFiles {
		if strings.Contains(read(f), needle) {
			t.Fatalf("active file %s contains superseded branch token", f)
		}
	}
	for _, dir := range activeDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "target", ".workbuddy-ai":
					return filepath.SkipDir
				}
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			if strings.Contains(string(raw), needle) {
				rel, _ := filepath.Rel(root, path)
				t.Fatalf("active file %s contains superseded branch token", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}
