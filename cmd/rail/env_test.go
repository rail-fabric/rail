// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvImportDeleteImportsWithoutLeaking(t *testing.T) {
	isolateOperatorApprovalKey(t)
	ws := t.TempDir()
	envPath := filepath.Join(ws, ".env")
	secrets := []string{"tok-secret-value-111", "pw-secret-value-222", "plain-secret-value-333", "hash#secret-value-444"}
	content := "# comment line\n" +
		"export API_TOKEN=\"tok-secret-value-111\"\n" +
		"DB_PASSWORD='pw-secret-value-222'\n" +
		"PLAIN=plain-secret-value-333 # inline comment\n" +
		"QUOTED_HASH=\"hash#secret-value-444\"\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "env", "import", envPath, "--workspace", ws, "--delete", "--json")
	if code != exitOK {
		t.Fatalf("env import exit %d: %s %s", code, stdout, stderr)
	}
	var out envImportOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("env import json: %v: %q", err, stdout)
	}
	if out.ImportedCount != 4 {
		t.Fatalf("imported_count = %d, want 4", out.ImportedCount)
	}
	wantKeys := []string{"API_TOKEN", "DB_PASSWORD", "PLAIN", "QUOTED_HASH"}
	if strings.Join(out.Keys, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("keys = %v, want %v", out.Keys, wantKeys)
	}
	if !out.DeletedSource {
		t.Fatal("deleted_source = false, want true")
	}
	for _, secret := range secrets {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("secret value leaked in output: %q %q", stdout, stderr)
		}
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf(".env still exists after --delete: %v", err)
	}
	for key, want := range map[string]string{
		"API_TOKEN": "tok-secret-value-111", "DB_PASSWORD": "pw-secret-value-222",
		"PLAIN": "plain-secret-value-333", "QUOTED_HASH": "hash#secret-value-444",
	} {
		got, err := os.ReadFile(filepath.Join(ws, ".rail", "secrets", key))
		if err != nil {
			t.Fatalf("secret %s not stored: %v", key, err)
		}
		if string(got) != want {
			t.Fatalf("secret %s = %q, want %q", key, got, want)
		}
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"))
	if cerr != nil {
		t.Fatalf("workspace config: %v", cerr)
	}
	if len(cfg.EnvSecrets) != 4 {
		t.Fatalf("env_secrets count = %d, want 4", len(cfg.EnvSecrets))
	}
	rawCfg, _ := os.ReadFile(filepath.Join(ws, "rail.workspace.json"))
	for _, secret := range secrets {
		if strings.Contains(string(rawCfg), secret) {
			t.Fatalf("workspace config leaked secret value %q", secret)
		}
	}
}

func TestEnvImportAllowHostBindsWorkspace(t *testing.T) {
	isolateOperatorApprovalKey(t)
	ws := t.TempDir()
	envPath := filepath.Join(ws, ".env")
	if err := os.WriteFile(envPath, []byte("OPENAI_API_KEY=\"sk-live-secret-999\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "env", "import", envPath, "--workspace", ws,
		"--allow-host", "api.openai.com", "--allow-host", "api2.example.com", "--json")
	if code != exitOK {
		t.Fatalf("env import exit %d: %s %s", code, stdout, stderr)
	}
	if strings.Contains(stdout, "sk-live-secret-999") || strings.Contains(stderr, "sk-live-secret-999") {
		t.Fatalf("secret value leaked: %q %q", stdout, stderr)
	}
	if _, err := os.Stat(envPath); err != nil {
		t.Fatalf("env file removed without --delete: %v", err)
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"))
	if cerr != nil {
		t.Fatalf("workspace config: %v", cerr)
	}
	for _, h := range []string{"api.openai.com", "api2.example.com"} {
		if !containsString(cfg.Hosts, h) {
			t.Fatalf("hosts missing %s: %v", h, cfg.Hosts)
		}
	}
	if len(cfg.EnvSecrets) != 1 || cfg.EnvSecrets[0].Name != "OPENAI_API_KEY" || len(cfg.EnvSecrets[0].Hosts) != 2 {
		t.Fatalf("env_secrets not bound: %+v", cfg.EnvSecrets)
	}
}

func TestEnvImportRejectsMalformedWithoutLeak(t *testing.T) {
	isolateOperatorApprovalKey(t)
	ws := t.TempDir()
	envPath := filepath.Join(ws, ".env")
	if err := os.WriteFile(envPath, []byte("THIS_IS_NOT_VALID_SECRET_abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "env", "import", envPath, "--workspace", ws, "--json")
	if code != exitUsage {
		t.Fatalf("malformed env exit %d, want %d", code, exitUsage)
	}
	if strings.Contains(stdout, "SECRET_abc123") || strings.Contains(stderr, "SECRET_abc123") {
		t.Fatalf("secret leaked on parse error: %q %q", stdout, stderr)
	}
	if code, _, _ := captureRun(t, "env", "import", filepath.Join(ws, "missing.env"), "--workspace", ws); code != exitUsage {
		t.Fatalf("missing env file exit %d, want %d", code, exitUsage)
	}
}

func TestParseDotEnvQuotesEscapesAndComments(t *testing.T) {
	entries, err := parseDotEnv([]byte("A=\"line1\\nline2\\t\\\"q\\\"\"\nB='raw # not comment'\nexport C=value # trailing\nD=\n"))
	if err != nil {
		t.Fatalf("parseDotEnv: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(entries))
	}
	if string(entries[0].Value) != "line1\nline2\t\"q\"" {
		t.Fatalf("A = %q", entries[0].Value)
	}
	if string(entries[1].Value) != "raw # not comment" {
		t.Fatalf("B = %q", entries[1].Value)
	}
	if string(entries[2].Value) != "value" {
		t.Fatalf("C = %q", entries[2].Value)
	}
	if string(entries[3].Value) != "" {
		t.Fatalf("D = %q", entries[3].Value)
	}
}
