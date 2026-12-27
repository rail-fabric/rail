// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeArtifact(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSBOMCycloneDXFieldsAndDeterminism(t *testing.T) {
	dir := t.TempDir()
	writeArtifact(t, dir, "rail_0.1.4_linux_amd64", "linux-amd64-binary")
	writeArtifact(t, dir, "rail_0.1.4_windows_arm64.exe", "windows-arm64-binary")
	writeArtifact(t, dir, "SHA256SUMS.txt", "ignored")
	bom, err := buildSBOM("0.1.4", dir)
	if err != nil {
		t.Fatal(err)
	}
	if bom.Schema != "http://cyclonedx.org/schema/bom-1.7.schema.json" || bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.7" {
		t.Fatalf("unexpected CycloneDX header: %+v", bom)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") || len(bom.SerialNumber) != len("urn:uuid:")+36 {
		t.Fatalf("bad serial number: %s", bom.SerialNumber)
	}
	if bom.Metadata.Component.Name != "rail" || bom.Metadata.Component.Version != "0.1.4" {
		t.Fatalf("bad root component: %+v", bom.Metadata.Component)
	}
	byName := map[string]cdxComponent{}
	for _, c := range bom.Components {
		byName[c.Name] = c
	}
	core, ok := byName["rail-core"]
	if !ok || len(core.Licenses) != 1 || core.Licenses[0].License.ID != "AGPL-3.0-only" {
		t.Fatalf("rail-core component wrong: %+v", core)
	}
	cli, ok := byName["rail-cli"]
	if !ok || len(cli.Licenses) != 1 || cli.Licenses[0].License.ID != "Apache-2.0" {
		t.Fatalf("rail-cli component wrong: %+v", cli)
	}
	linux, ok := byName["rail_0.1.4_linux_amd64"]
	if !ok || len(linux.Hashes) != 1 || linux.Hashes[0].Alg != "SHA-256" {
		t.Fatalf("linux artifact component wrong: %+v", linux)
	}
	sum := sha256.Sum256([]byte("linux-amd64-binary"))
	if linux.Hashes[0].Content != hex.EncodeToString(sum[:]) {
		t.Fatalf("artifact hash mismatch: %s", linux.Hashes[0].Content)
	}
	props := map[string]string{}
	for _, p := range linux.Properties {
		props[p.Name] = p.Value
	}
	if props["rail:os"] != "linux" || props["rail:arch"] != "amd64" {
		t.Fatalf("artifact target props wrong: %+v", props)
	}
	win, ok := byName["rail_0.1.4_windows_arm64"]
	if !ok {
		t.Fatalf("windows artifact missing: %+v", byName)
	}
	wprops := map[string]string{}
	for _, p := range win.Properties {
		wprops[p.Name] = p.Value
	}
	if wprops["rail:os"] != "windows" || wprops["rail:arch"] != "arm64" {
		t.Fatalf("windows target props wrong: %+v", wprops)
	}
	// Deterministic encoding across runs.
	a, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	bom2, err := buildSBOM("0.1.4", dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(bom2, "", "  ")
	if string(a) != string(b) {
		t.Fatal("SBOM output is not deterministic")
	}
	// Tampering an artifact must change the recorded hash.
	writeArtifact(t, dir, "rail_0.1.4_linux_amd64", "tampered-binary")
	bom3, err := buildSBOM("0.1.4", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range bom3.Components {
		if c.Name == "rail_0.1.4_linux_amd64" && c.Hashes[0].Content == linux.Hashes[0].Content {
			t.Fatal("tampered artifact hash was not updated")
		}
	}
}

func TestSBOMRejectsBadInput(t *testing.T) {
	if _, err := buildSBOM("", ""); err == nil {
		t.Fatal("empty version accepted")
	}
	if _, err := buildSBOM("0.1.4;rm -rf", ""); err == nil {
		t.Fatal("invalid version accepted")
	}
	if _, err := buildSBOM("0.1.4", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing artifacts dir accepted")
	}
}

func TestModelSBOMLicenseMatrix(t *testing.T) {
	bom, err := buildSBOM("0.1.4", "")
	if err != nil {
		t.Fatal(err)
	}
	seenCore := false
	for _, c := range bom.Components {
		if len(c.Licenses) != 1 {
			t.Fatalf("component %s missing single license: %+v", c.Name, c.Licenses)
		}
		id := c.Licenses[0].License.ID
		if id != "AGPL-3.0-only" && id != "Apache-2.0" {
			t.Fatalf("component %s has unexpected license %s", c.Name, id)
		}
		if c.Name == "rail-core" {
			seenCore = true
			if id != "AGPL-3.0-only" {
				t.Fatalf("rail-core must be AGPL-3.0-only, got %s", id)
			}
		} else if id != "Apache-2.0" {
			t.Fatalf("first-party component %s must be Apache-2.0, got %s", c.Name, id)
		}
		if c.Name == "rail-cli" && id == "AGPL-3.0-only" {
			t.Fatal("rail-cli source must be Apache-2.0")
		}
	}
	if !seenCore {
		t.Fatal("rail-core missing from SBOM")
	}
}

func BenchmarkBuildSBOM(b *testing.B) {
	dir := b.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "rail_0.1.4_linux_amd64"), []byte("binary"), 0o755)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := buildSBOM("0.1.4", dir); err != nil {
			b.Fatal(err)
		}
	}
}
