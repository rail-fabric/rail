// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMCPInstallWrapsIdempotentlyAndRestoresByteForByte(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "mcp.json")
	original := []byte("{\n  \"mcpServers\": {\n    \"srv1\": {\"command\": \"npx\", \"args\": [\"-y\", \"server-fs\", \"/tmp\"], \"env\": {\"A\": \"B\"}},\n    \"srv2\": {\"command\": \"node\", \"args\": [\"x.js\"]}\n  },\n  \"other\": 1\n}\n")
	if err := os.WriteFile(cfgPath, original, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "mcp", "install", "--config", cfgPath, "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("mcp install exit %d: %s %s", code, stdout, stderr)
	}
	var out mcpInstallOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("mcp install json: %v: %q", err, stdout)
	}
	if out.Changed != 1 || len(out.Results) != 1 || len(out.Results[0].Wrapped) != 2 {
		t.Fatalf("unexpected result: %+v", out)
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Fatalf(".bak backup missing: %v", err)
	}
	rewritten, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
		Other int `json:"other"`
	}
	if err := json.Unmarshal(rewritten, &parsed); err != nil {
		t.Fatalf("rewritten config invalid: %v: %s", err, rewritten)
	}
	if parsed.Other != 1 {
		t.Fatalf("top-level unknown field lost: %d", parsed.Other)
	}
	absWS, _ := filepath.Abs(ws)
	srv1 := parsed.MCPServers["srv1"]
	if srv1.Command != "rail" {
		t.Fatalf("srv1 command = %q", srv1.Command)
	}
	wantArgs := []string{"wrap", "--workspace", filepath.ToSlash(absWS), "--", "npx", "-y", "server-fs", "/tmp"}
	if len(srv1.Args) != len(wantArgs) {
		t.Fatalf("srv1 args = %v, want %v", srv1.Args, wantArgs)
	}
	for i := range wantArgs {
		if srv1.Args[i] != wantArgs[i] {
			t.Fatalf("srv1 args[%d] = %q, want %q", i, srv1.Args[i], wantArgs[i])
		}
	}
	if srv1.Env["A"] != "B" {
		t.Fatalf("srv1 env lost: %+v", srv1.Env)
	}
	if parsed.MCPServers["srv2"].Command != "rail" || len(parsed.MCPServers["srv2"].Args) != 6 {
		t.Fatalf("srv2 not wrapped: %+v", parsed.MCPServers["srv2"])
	}
	// Second install must be a strict no-op.
	beforeSecond, _ := os.ReadFile(cfgPath)
	code, stdout, stderr = captureRun(t, "mcp", "install", "--config", cfgPath, "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("second mcp install exit %d: %s %s", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("second json: %v", err)
	}
	if out.Changed != 0 || len(out.Results[0].Wrapped) != 0 || len(out.Results[0].Skipped) != 2 {
		t.Fatalf("second install not idempotent: %+v", out)
	}
	afterSecond, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(beforeSecond, afterSecond) {
		t.Fatal("second install rewrote config bytes")
	}
	// Restore must return exact original bytes.
	code, stdout, stderr = captureRun(t, "mcp", "install", "--config", cfgPath, "--restore", "--json")
	if code != exitOK {
		t.Fatalf("mcp restore exit %d: %s %s", code, stdout, stderr)
	}
	restored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, original) {
		t.Fatalf("restore not byte-for-byte:\ngot:  %q\nwant: %q", restored, original)
	}
	if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup not removed after restore: %v", err)
	}
}

func TestMCPInstallDryRunDoesNotTouchDisk(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	original := []byte(`{"mcpServers":{"srv":{"command":"npx","args":["server"]}}}` + "\n")
	if err := os.WriteFile(cfgPath, original, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "mcp", "install", "--config", cfgPath, "--dry-run", "--json")
	if code != exitOK {
		t.Fatalf("dry-run exit %d: %s %s", code, stdout, stderr)
	}
	var out mcpInstallOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("dry-run json: %v: %q", err, stdout)
	}
	if !out.DryRun || out.Changed != 1 || len(out.Results) != 1 || len(out.Results[0].Wrapped) != 1 {
		t.Fatalf("unexpected dry-run output: %+v", out)
	}
	got, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(got, original) {
		t.Fatal("dry-run modified config")
	}
	if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("dry-run created backup: %v", err)
	}
}

func TestMCPInstallInvalidConfigExitsUsage(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(cfgPath, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ := captureRun(t, "mcp", "install", "--config", cfgPath)
	if code != exitUsage {
		t.Fatalf("invalid config exit %d, want %d", code, exitUsage)
	}
}
