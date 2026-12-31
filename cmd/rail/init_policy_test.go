// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitCreatesStarterWorkspace(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	code, stdout, stderr := captureRun(t, "init", "--dir", dir, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	var out struct {
		Initialized bool     `json:"initialized"`
		Files       []string `json:"files"`
		PolicyHash  string   `json:"policy_hash"`
		WorkloadID  string   `json:"workload_id"`
		Next        []string `json:"next"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("init json: %v: %q", err, stdout)
	}
	if !out.Initialized || len(out.PolicyHash) != 64 || len(out.WorkloadID) != 32 {
		t.Fatalf("unexpected init output: %+v", out)
	}
	hybridVerify := false
	for _, n := range out.Next {
		if strings.HasPrefix(n, "rail verify receipt ") &&
			strings.Contains(n, "--pub-file .rail/receipts/log.pub") &&
			strings.Contains(n, "--mldsa-pub-file .rail/receipts/mldsa.pub") &&
			!strings.Contains(n, "$(cat") {
			hybridVerify = true
		}
	}
	if !hybridVerify {
		t.Fatalf("init next commands lack hybrid verify guidance: %+v", out.Next)
	}
	for _, rel := range []string{
		"rail.toml", "rail.workspace.json", "rail.secret",
		".rail/approver.key", ".rail/approver.pub", ".rail/.gitignore",
		".rail/receipts", ".rail/pending",
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("missing %s: %v", rel, err)
		}
	}
	secret, err := os.ReadFile(filepath.Join(dir, "rail.secret"))
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(secret))) != 64 {
		t.Fatalf("secret not 32 bytes hex: %q", secret)
	}
	if _, err := hex.DecodeString(strings.TrimSpace(string(secret))); err != nil {
		t.Fatalf("secret hex: %v", err)
	}
	key, err := os.ReadFile(filepath.Join(dir, ".rail", "approver.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hex.DecodeString(strings.TrimSpace(string(key))); err != nil || len(strings.TrimSpace(string(key))) != 64 {
		t.Fatalf("approver key invalid: %q", key)
	}
	pub, err := os.ReadFile(filepath.Join(dir, ".rail", "approver.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hex.DecodeString(strings.TrimSpace(string(pub))); err != nil || len(strings.TrimSpace(string(pub))) != 64 {
		t.Fatalf("approver pub invalid: %q", pub)
	}
	gi, err := os.ReadFile(filepath.Join(dir, ".rail", ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gi)) != "*" {
		t.Fatalf(".rail/.gitignore = %q", gi)
	}
	cfgRaw, err := os.ReadFile(filepath.Join(dir, "rail.workspace.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(dir, "rail.workspace.json"))
	if cerr != nil {
		t.Fatalf("workspace config: %v", cerr)
	}
	if cfg.Version != 1 || cfg.HeaderName != "X-API-Key" || cfg.Prefix != "Bearer " || cfg.ResourceID != 1 || len(cfg.Hosts) != 1 {
		t.Fatalf("unexpected workspace config: %s", cfgRaw)
	}
	if cfg.WorkloadID != out.WorkloadID {
		t.Fatalf("workload id mismatch: %s vs %s", cfg.WorkloadID, out.WorkloadID)
	}
	// Starter policy compiles and matches the reported hash.
	code, stdout, stderr = captureRun(t, "policy", "check", "--file", filepath.Join(dir, "rail.toml"), "--json")
	if code != exitOK {
		t.Fatalf("starter policy check exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, out.PolicyHash) {
		t.Fatalf("policy hash mismatch: %s vs %s", stdout, out.PolicyHash)
	}
}

func TestInitRefusesExistingWithoutForce(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, stdout, stderr := captureRun(t, "init", "--dir", dir); code != exitOK {
		t.Fatalf("first init exit %d: %s %s", code, stdout, stderr)
	}
	secretBefore, _ := os.ReadFile(filepath.Join(dir, "rail.secret"))
	keyBefore, _ := os.ReadFile(filepath.Join(dir, ".rail", "approver.key"))
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte("edited = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := captureRun(t, "init", "--dir", dir)
	if code != exitVerify {
		t.Fatalf("second init exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stderr, "FILE_EXISTS") {
		t.Fatalf("missing FILE_EXISTS: %q", stderr)
	}
	tomlAfter, _ := os.ReadFile(filepath.Join(dir, "rail.toml"))
	if string(tomlAfter) != "edited = true\n" {
		t.Fatalf("existing rail.toml was overwritten without --force")
	}
	// --force overwrites the policy but preserves keys and secret material.
	code, stdout, stderr := captureRun(t, "init", "--dir", dir, "--force")
	if code != exitOK {
		t.Fatalf("force init exit %d: %s %s", code, stdout, stderr)
	}
	tomlAfter, _ = os.ReadFile(filepath.Join(dir, "rail.toml"))
	if !strings.Contains(string(tomlAfter), "policy_epoch = 1") {
		t.Fatalf("force did not restore starter policy: %q", tomlAfter)
	}
	secretAfter, _ := os.ReadFile(filepath.Join(dir, "rail.secret"))
	keyAfter, _ := os.ReadFile(filepath.Join(dir, ".rail", "approver.key"))
	if string(secretBefore) != string(secretAfter) {
		t.Fatalf("--force rotated secret material")
	}
	if string(keyBefore) != string(keyAfter) {
		t.Fatalf("--force rotated approver key")
	}
}

func TestInitExistingTargetWritesNothing(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := captureRun(t, "init", "--dir", dir)
	if code != exitVerify {
		t.Fatalf("init exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stderr, "FILE_EXISTS") {
		t.Fatalf("missing FILE_EXISTS: %q", stderr)
	}
	for _, rel := range []string{"rail.workspace.json", "rail.secret", ".rail/approver.key"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("%s was created despite existing target", rel)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, "rail.toml"))
	if string(data) != "keep\n" {
		t.Fatalf("existing rail.toml modified: %q", data)
	}
}

func TestPolicyCompileCheckExplain(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, stdout, stderr := captureRun(t, "init", "--dir", dir); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	tomlPath := filepath.Join(dir, "rail.toml")
	jsonPath := filepath.Join(dir, "rail.json")
	jsonSrc := `{
  "policy_epoch": 1,
  "authority_epoch": 1,
  "min_policy_epoch": 1,
  "lease_ttl": 5000,
  "max_escrow_ticks": 900000,
  "default_allowed_ops": ["read", "authorize_mutation", "escrow_release"],
  "rules": [
    {
      "resource_id": 1,
      "ops": ["read", "authorize_mutation", "escrow_release"],
      "max_amount_minor": 1000,
      "spend_limit_minor": 5000,
      "rate_limit": 100,
      "escrow_threshold_minor": 500,
      "require_escrow": false,
      "label": "starter"
    }
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	binToml := filepath.Join(dir, "toml.bin")
	binJSON := filepath.Join(dir, "json.bin")
	code, stdout, stderr := captureRun(t, "policy", "compile", "--file", tomlPath, "--out", binToml, "--json")
	if code != exitOK {
		t.Fatalf("compile toml exit %d: %s %s", code, stdout, stderr)
	}
	var compiled struct {
		Compiled   bool   `json:"compiled"`
		RuleCount  int    `json:"rule_count"`
		PolicyHash string `json:"policy_hash"`
	}
	if err := json.Unmarshal([]byte(stdout), &compiled); err != nil || !compiled.Compiled || compiled.RuleCount != 1 || len(compiled.PolicyHash) != 64 {
		t.Fatalf("compile json: %v %q", err, stdout)
	}
	if code, stdout, stderr := captureRun(t, "policy", "compile", "--file", jsonPath, "--out", binJSON); code != exitOK {
		t.Fatalf("compile json exit %d: %s %s", code, stdout, stderr)
	}
	tb, err := os.ReadFile(binToml)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := os.ReadFile(binJSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(tb) < 8 || string(tb[:8]) != "RAILPOL2" {
		t.Fatalf("compiled output is not a RAILPOL2 arena")
	}
	if string(tb) != string(jb) {
		t.Fatalf("TOML and JSON sources compiled to different bytes")
	}
	code, stdout, stderr = captureRun(t, "policy", "check", "--file", binToml, "--json")
	if code != exitOK {
		t.Fatalf("check binary exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"source_kind":"binary"`) || !strings.Contains(stdout, compiled.PolicyHash) {
		t.Fatalf("check binary output: %s", stdout)
	}
	code, stdout, stderr = captureRun(t, "policy", "check", "--file", tomlPath, "--json")
	if code != exitOK || !strings.Contains(stdout, `"source_kind":"source"`) {
		t.Fatalf("check source exit %d: %s %s", code, stdout, stderr)
	}

	// Bad source: diagnostics, exit 2, no output file written.
	badPath := filepath.Join(dir, "bad.toml")
	badOut := filepath.Join(dir, "bad.bin")
	badSrc := "policy_epoch = 1\nauthority_epoch = 1\ndefault_allowed_ops = [\"read\"]\nunknown_key = 3\n"
	if err := os.WriteFile(badPath, []byte(badSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureRun(t, "policy", "compile", "--file", badPath, "--out", badOut)
	if code != exitVerify {
		t.Fatalf("bad compile exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stderr, "POLICY_UNKNOWN_KEY") || !strings.Contains(stderr, ":4:1:") {
		t.Fatalf("diagnostic missing code/position: %q", stderr)
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatalf("output file written despite diagnostics")
	}
	code, stdout, stderr = captureRun(t, "policy", "compile", "--file", badPath, "--json")
	if code != exitVerify {
		t.Fatalf("bad compile --json exit %d", code)
	}
	if !strings.Contains(stdout, `"compiled":false`) || !strings.Contains(stdout, "POLICY_UNKNOWN_KEY") {
		t.Fatalf("bad compile --json output: %s %s", stdout, stderr)
	}

	// Explain: ALLOW exit 0, ESCROW exit 2, DENY exit 2.
	code, stdout, _ = captureRun(t, "policy", "explain", "--file", tomlPath, "--resource", "1", "--op", "authorize_mutation", "--amount", "100", "--json")
	if code != exitOK || !strings.Contains(stdout, `"decision":"ALLOW"`) || !strings.Contains(stdout, `"reason_code":0`) {
		t.Fatalf("explain allow exit %d: %s", code, stdout)
	}
	code, stdout, _ = captureRun(t, "policy", "explain", "--file", tomlPath, "--resource", "1", "--op", "authorize_mutation", "--amount", "600", "--json")
	if code != exitVerify || !strings.Contains(stdout, `"decision":"ESCROW"`) || !strings.Contains(stdout, `"reason":"ESCROW_REQUIRED"`) {
		t.Fatalf("explain escrow exit %d: %s", code, stdout)
	}
	code, stdout, _ = captureRun(t, "policy", "explain", "--file", tomlPath, "--resource", "9", "--op", "authorize_mutation", "--amount", "1", "--json")
	if code != exitVerify || !strings.Contains(stdout, `"decision":"DENY"`) || !strings.Contains(stdout, `"reason":"RESOURCE_NOT_ALLOWED"`) {
		t.Fatalf("explain deny exit %d: %s", code, stdout)
	}
	code, stdout, _ = captureRun(t, "policy", "explain", "--file", tomlPath, "--pretty")
	if code != exitOK || !strings.Contains(stdout, "RAIL POLICY SUMMARY") || !strings.Contains(stdout, "resource_id=1") {
		t.Fatalf("explain summary exit %d: %s", code, stdout)
	}
	code, _, stderr = captureRun(t, "policy", "explain", "--file", badPath, "--resource", "1")
	if code != exitVerify || !strings.Contains(stderr, "POLICY_UNKNOWN_KEY") {
		t.Fatalf("explain bad policy exit %d: %q", code, stderr)
	}
}

func TestPlatformsCLI(t *testing.T) {
	code, stdout, stderr := captureRun(t, "platforms", "--json")
	if code != exitOK {
		t.Fatalf("platforms exit %d: %s %s", code, stdout, stderr)
	}
	var out struct {
		Count   int `json:"count"`
		Targets []struct {
			GOOS             string `json:"goos"`
			GOARCH           string `json:"goarch"`
			MemoryHardening  string `json:"memory_hardening"`
			ProcessHardening string `json:"process_hardening"`
			I1Default        string `json:"i1_default"`
			I2I5             string `json:"i2_i5"`
			Substrates       []struct {
				Name      string `json:"name"`
				Available bool   `json:"available"`
			} `json:"substrates"`
		} `json:"targets"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("platforms json: %v: %q", err, stdout)
	}
	if out.Count != 6 || len(out.Targets) != 6 {
		t.Fatalf("expected 6 targets, got %d", out.Count)
	}
	seen := map[string]bool{}
	for _, tg := range out.Targets {
		seen[tg.GOOS+"/"+tg.GOARCH] = true
		if tg.I1Default != "unavailable_without_external_isolation" || tg.I2I5 != "enforced" {
			t.Fatalf("unexpected declaration for %s/%s: %+v", tg.GOOS, tg.GOARCH, tg)
		}
		if len(tg.Substrates) != 4 {
			t.Fatalf("expected 4 substrates for %s/%s", tg.GOOS, tg.GOARCH)
		}
		for _, s := range tg.Substrates {
			if s.Name == "unix-socket-custodian" && !s.Available {
				t.Fatalf("unix socket unavailable on %s/%s", tg.GOOS, tg.GOARCH)
			}
			if s.Name == "linux-ebpf-egress" && s.Available != (tg.GOOS == "linux") {
				t.Fatalf("linux-ebpf-egress availability wrong on %s", tg.GOOS)
			}
		}
	}
	for _, want := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
		if !seen[want] {
			t.Fatalf("missing target %s", want)
		}
	}
	code, stdout, _ = captureRun(t, "platforms")
	if code != exitOK || !strings.Contains(stdout, "linux/amd64") || !strings.Contains(stdout, "MADV_DONTDUMP") {
		t.Fatalf("platforms table exit %d: %s", code, stdout)
	}
}
