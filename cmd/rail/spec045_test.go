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

func TestSpec045ChildHelper(t *testing.T) {
	for _, a := range os.Args[1:] {
		if a == "spec045-child" {
			os.Exit(0)
		}
	}
	t.Skip("helper process only")
}

func setupSpec045Workspace(t *testing.T, preset bool) string {
	t.Helper()
	isolateOperatorApprovalKey(t)
	ws := t.TempDir()
	args := []string{"init", "--dir", ws, "--json"}
	if preset {
		args = []string{"init", "--dir", ws, "--preset", "coding", "--json"}
	}
	code, stdout, stderr := captureRun(t, args...)
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	return ws
}

func TestSpec045InitPresetCodingAndAllow(t *testing.T) {
	ws := setupSpec045Workspace(t, true)
	raw, err := os.ReadFile(filepath.Join(ws, "rail.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[autonomous]", `preset = "coding"`, "loop_threshold = 15", "[receipts]", "max_local_mb = 250"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("coding preset rail.toml missing %q:\n%s", want, raw)
		}
	}
	code, stdout, stderr := captureRun(t, "allow", "api.github.com", "--method", "GET", "--method", "POST", "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("allow exit %d: %s %s", code, stdout, stderr)
	}
	var out struct {
		Allowed    bool     `json:"allowed"`
		Host       string   `json:"host"`
		Methods    []string `json:"methods"`
		PolicyHash string   `json:"policy_hash"`
		PolicyBin  string   `json:"policy_bin"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || !out.Allowed || out.Host != "api.github.com" || len(out.Methods) != 2 || len(out.PolicyHash) != 64 {
		t.Fatalf("allow output invalid: %v %s", err, stdout)
	}
	if _, err := os.Stat(filepath.Join(ws, ".rail", "policy.bin")); err != nil {
		t.Fatalf("allow did not recompile policy.bin: %v", err)
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"))
	if cerr != nil || !containsString(cfg.Hosts, "api.github.com") || !containsString(cfg.AllowedMethods, "POST") {
		t.Fatalf("allow did not update workspace config: %v %+v", cerr, cfg)
	}
	if code, _, _ := captureRun(t, "allow", "bad host!", "--workspace", ws); code != exitUsage {
		t.Fatalf("invalid host exit %d", code)
	}
}

func TestSpec045StatusTopReplayCompactAndDoctorFix(t *testing.T) {
	ws := setupSpec045Workspace(t, true)
	code, stdout, stderr := captureRun(t, "exec", "--workspace", ws, "--", os.Args[0], "-test.run=^TestSpec045ChildHelper$", "spec045-child")
	if code != exitOK {
		t.Fatalf("exec exit %d: %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = captureRun(t, "status", "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("status exit %d: %s %s", code, stdout, stderr)
	}
	var st statusOutput
	if err := json.Unmarshal([]byte(stdout), &st); err != nil || !st.Protected || st.I1Native == "" || len(st.LatestRoot) != 64 {
		t.Fatalf("status output invalid: %v %s", err, stdout)
	}
	code, stdout, stderr = captureRun(t, "top", "--workspace", ws, "--once", "--json")
	if code != exitOK {
		t.Fatalf("top exit %d: %s %s", code, stdout, stderr)
	}
	var snap topSnapshot
	if err := json.Unmarshal([]byte(stdout), &snap); err != nil || snap.Workspace == "" {
		t.Fatalf("top output invalid: %v %s", err, stdout)
	}
	code, stdout, stderr = captureRun(t, "replay", "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("replay exit %d: %s %s", code, stdout, stderr)
	}
	var rep struct {
		Entries []replayEntry `json:"entries"`
		Count   int           `json:"count"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || rep.Count < 1 {
		t.Fatalf("replay output invalid: %v %s", err, stdout)
	}
	// Compact with oversized archive.
	archive := filepath.Join(ws, ".rail", "receipts", "archive")
	if err := os.MkdirAll(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archive, "big.bin"), make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	rawToml, _ := os.ReadFile(filepath.Join(ws, "rail.toml"))
	_ = os.WriteFile(filepath.Join(ws, "rail.toml"), []byte(strings.Replace(string(rawToml), "max_local_mb = 250", "max_local_mb = 1", 1)), 0o644)
	code, stdout, stderr = captureRun(t, "compact", "--workspace", ws, "--json")
	if code != exitOK || !strings.Contains(stdout, `"compacted":true`) {
		t.Fatalf("compact exit %d: %s %s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(archive, "big.bin")); !os.IsNotExist(err) {
		t.Fatalf("compact did not prune oversized archive: %v", err)
	}
	// doctor --fix repairs missing dirs and policy.bin.
	_ = os.RemoveAll(filepath.Join(ws, ".rail", "pending"))
	_ = os.Remove(filepath.Join(ws, ".rail", "policy.bin"))
	code, stdout, stderr = captureRun(t, "doctor", "--workspace", ws, "--fix", "--json")
	if code != exitOK {
		t.Fatalf("doctor --fix exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"fixes"`) || !strings.Contains(stdout, "recompiled") {
		t.Fatalf("doctor --fix missing fixes: %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(ws, ".rail", "pending")); err != nil {
		t.Fatalf("doctor --fix did not recreate pending: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, ".rail", "policy.bin")); err != nil {
		t.Fatalf("doctor --fix did not recompile policy: %v", err)
	}
}

func TestSpec045ExportHTMLAndTrustDryRun(t *testing.T) {
	ws := setupSpec045Workspace(t, true)
	code, stdout, stderr := captureRun(t, "exec", "--workspace", ws, "--", os.Args[0], "-test.run=^TestSpec045ChildHelper$", "spec045-child")
	if code != exitOK {
		t.Fatalf("exec exit %d: %s %s", code, stdout, stderr)
	}
	htmlPath := filepath.Join(t.TempDir(), "audit.html")
	code, stdout, stderr = captureRun(t, "export", "--html", htmlPath, "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("export --html exit %d: %s %s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("html missing: %v", err)
	}
	html := string(raw)
	for _, want := range []string{"<!DOCTYPE html>", "crypto.subtle", "Ed25519", "ML-DSA-65", "VERIFIED", "receipt_b64", "entry_b64"} {
		if !strings.Contains(html, want) {
			t.Fatalf("exported HTML missing %q", want)
		}
	}
	if strings.Contains(html, "<script src=") || strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatal("exported HTML is not self-contained/offline")
	}
	code, stdout, stderr = captureRun(t, "trust", "install", "--workspace", ws, "--dry-run", "--json")
	if code != exitOK {
		t.Fatalf("trust install dry-run exit %d: %s %s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(ws, ".rail", "ca", "rail-root-ca.pem")); err != nil {
		t.Fatalf("root CA not generated: %v", err)
	}
	if !strings.Contains(stdout, `"dry_run":true`) || !strings.Contains(stdout, "commands") {
		t.Fatalf("trust dry-run output invalid: %s", stdout)
	}
	if strings.Contains(stdout, "update-ca-certificates") && !strings.Contains(stdout, `"commands"`) {
		t.Fatal("trust dry-run output malformed")
	}
}

func TestSpec045ProtectHelpersPresent(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, rel := range []string{
		"packages/python/rail_sdk/protect.py", "packages/node/src/protect.ts",
		"packaging/homebrew/rail.rb", "packaging/winget/rail-fabric.rail.yaml",
		".github/actions/verify/action.yml",
	} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("missing %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), "SPDX-License-Identifier: Apache-2.0") {
			t.Fatalf("%s missing SPDX header", rel)
		}
	}
	if _, err := exec.LookPath("python"); err == nil {
		// The Python helper is pure stdlib and importable.
		cmd := exec.Command("python", "-c", "import sys; sys.path.insert(0, 'packages/python'); from rail_sdk.protect import protect, verify_receipt_header; e={}; protect('.', 'http://127.0.0.1:8787', e); assert e['HTTPS_PROXY']=='http://127.0.0.1:8787'; assert verify_receipt_header({'Rail-Clearing-Receipt':'v1'})=='v1'")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python protect helper failed: %v %s", err, out)
		}
	}
}
