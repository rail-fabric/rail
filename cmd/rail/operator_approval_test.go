// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

func TestInitOperatorApprovalKeyAndSignedApprove(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "operator", "approval.key")
	t.Setenv("RAIL_APPROVAL_KEY", keyPath)
	code, stdout, stderr := captureRun(t, "init", "--dir", dir, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	cfgRaw, err := os.ReadFile(filepath.Join(dir, "rail.workspace.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg workspaceConfig
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.WorkspaceID == "" || cfg.OperatorApprovalPubkey == "" {
		t.Fatalf("init did not pin operator approval key: %+v", cfg)
	}
	priv, pub, kerr := loadOperatorApprovalKey(keyPath, false)
	if kerr != nil {
		t.Fatalf("load operator key: %+v", kerr)
	}
	if hex.EncodeToString(pub) != cfg.OperatorApprovalPubkey {
		t.Fatalf("operator pubkey mismatch: config=%s key=%s", cfg.OperatorApprovalPubkey, hex.EncodeToString(pub))
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatal("invalid private key size")
	}
	// Private key must live outside the workspace .rail directory.
	rel, rerr := filepath.Rel(dir, keyPath)
	if rerr == nil && !strings.HasPrefix(rel, "..") {
		t.Fatalf("operator key unexpectedly inside workspace: %s", rel)
	}
	// Default location must be outside .rail.
	if p := defaultOperatorApprovalKeyPath(); strings.Contains(filepath.ToSlash(p), "/.rail/") {
		t.Fatalf("default operator key inside .rail: %s", p)
	}

	// Create a pending escrow, then approve it with the auto-discovered key.
	code, _, stderr = captureRun(t, "exec", "--workspace", dir, "--amount", "600", "--idempotency-key", strings.Repeat("41", 16), "--", "echo", "HELD")
	if code != exitVerify || !strings.Contains(stderr, "ESCROW") {
		t.Fatalf("escrow exec exit %d stderr=%s", code, stderr)
	}
	entries, err := os.ReadDir(filepath.Join(dir, ".rail", "pending"))
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".env") {
			id = strings.TrimSuffix(e.Name(), ".env")
		}
	}
	if id == "" {
		t.Fatal("pending escrow missing")
	}
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir, "--escrow-id", id, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("signed approve exit %d: %s %s", code, stdout, stderr)
	}
}

func TestApproveOperatorKeyMismatchAndLegacyCompatibility(t *testing.T) {
	dir := t.TempDir()
	key1 := filepath.Join(t.TempDir(), "k1.key")
	key2 := filepath.Join(t.TempDir(), "k2.key")
	t.Setenv("RAIL_APPROVAL_KEY", key1)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, out, errOut)
	}
	if code, out, errOut := captureRun(t, "exec", "--workspace", dir, "--amount", "600", "--idempotency-key", strings.Repeat("42", 16), "--", "echo", "HELD"); code != exitVerify {
		t.Fatalf("escrow exec exit %d: %s %s", code, out, errOut)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, ".rail", "pending"))
	var id string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".env") {
			id = strings.TrimSuffix(e.Name(), ".env")
		}
	}
	// Wrong key path (auto-created if missing) must fail closed.
	code, _, stderr := captureRun(t, "approve", "--workspace", dir, "--escrow-id", id, "--approval-key", key2, "--no-exec", "--json")
	if code != exitVerify || !strings.Contains(stderr, "APPROVAL_INVALID") {
		t.Fatalf("mismatched operator key exit %d stderr=%s", code, stderr)
	}
	// Positional escrow id + env key must succeed.
	t.Setenv("RAIL_APPROVAL_KEY", key1)
	code, stdout, stderr := captureRun(t, "approve", id, "--workspace", dir, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("positional approve exit %d: %s %s", code, stdout, stderr)
	}

	// Legacy v0.2.x workspace without operator_approval_pubkey keeps working.
	legacy := t.TempDir()
	t.Setenv("RAIL_APPROVAL_KEY", filepath.Join(t.TempDir(), "legacy.key"))
	if code, out, errOut := captureRun(t, "init", "--dir", legacy, "--json"); code != exitOK {
		t.Fatalf("legacy init exit %d: %s %s", code, out, errOut)
	}
	raw, err := os.ReadFile(filepath.Join(legacy, "rail.workspace.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(raw, &cfgMap); err != nil {
		t.Fatal(err)
	}
	delete(cfgMap, "operator_approval_pubkey")
	delete(cfgMap, "workspace_id")
	patched, _ := json.MarshalIndent(cfgMap, "", "  ")
	if err := os.WriteFile(filepath.Join(legacy, "rail.workspace.json"), patched, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := captureRun(t, "exec", "--workspace", legacy, "--amount", "600", "--idempotency-key", strings.Repeat("43", 16), "--", "echo", "LEGACY"); code != exitVerify {
		t.Fatalf("legacy escrow exec exit %d: %s %s", code, out, errOut)
	}
	entries, _ = os.ReadDir(filepath.Join(legacy, ".rail", "pending"))
	id = ""
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".env") {
			id = strings.TrimSuffix(e.Name(), ".env")
		}
	}
	t.Setenv("RAIL_APPROVAL_KEY", filepath.Join(t.TempDir(), "unused.key"))
	code, stdout, stderr = captureRun(t, "approve", "--workspace", legacy, "--escrow-id", id, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("legacy approve exit %d: %s %s", code, stdout, stderr)
	}
}

func TestApproveRejectsMissingOperatorKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "key.key")
	t.Setenv("RAIL_APPROVAL_KEY", keyPath)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, out, errOut)
	}
	if code, out, errOut := captureRun(t, "exec", "--workspace", dir, "--amount", "600", "--idempotency-key", strings.Repeat("44", 16), "--", "echo", "HELD"); code != exitVerify {
		t.Fatalf("escrow exec exit %d: %s %s", code, out, errOut)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, ".rail", "pending"))
	var id string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".env") {
			id = strings.TrimSuffix(e.Name(), ".env")
		}
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := captureRun(t, "approve", "--workspace", dir, "--escrow-id", id, "--no-exec", "--json")
	if code != exitVerify || !strings.Contains(stderr, "APPROVAL_INVALID") {
		t.Fatalf("missing operator key exit %d stderr=%s", code, stderr)
	}
}

func TestSignedApproveSelftestCheck(t *testing.T) {
	check := runSignedApproveSelftest()
	if !check.Passed {
		t.Fatalf("signed approve selftest failed: %+v", check)
	}
}

func TestOperatorApprovalCoreBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var h [32]byte
	op, serr := core.SignOperatorApproval(priv, "ws", "esc", h, 100)
	if serr != nil {
		t.Fatal(serr)
	}
	if verr := core.VerifyOperatorApproval(pub, op, "ws", "esc", h, 100); verr != nil {
		t.Fatalf("verify: %+v", verr)
	}
}
