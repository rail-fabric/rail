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

func TestVersionAlignmentV020(t *testing.T) {
	if core.Version != "0.2.0" {
		t.Fatalf("core.Version=%q want 0.2.0", core.Version)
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
		if err := json.Unmarshal([]byte(read(rel)), &pkg); err != nil || pkg.Version != "0.2.0" {
			t.Fatalf("%s version=%q err=%v", rel, pkg.Version, err)
		}
	}
	for _, rel := range []string{
		"packages/rust/rail-wire/Cargo.toml", "packages/rust/rail-verify/Cargo.toml", "packages/rust/rail-sdk/Cargo.toml",
		"packages/python/pyproject.toml", "deploy/helm/rail/Chart.yaml", "scripts/install.sh",
	} {
		text := read(rel)
		if !strings.Contains(text, "0.2.0") {
			t.Fatalf("%s missing 0.2.0", rel)
		}
	}
	for _, rel := range []string{"packages/rust/rail-wire/Cargo.lock", "packages/rust/rail-verify/Cargo.lock", "packages/rust/rail-sdk/Cargo.lock"} {
		if !strings.Contains(read(rel), "version = \"0.2.0\"") {
			t.Fatalf("%s lock version not 0.2.0", rel)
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
}
