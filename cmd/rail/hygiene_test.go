// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

func TestRejectSymlinkSecretAndRailDir(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, out, errOut)
	}
	// Symlinked rail.secret must be rejected before any child launch.
	realSecret := filepath.Join(t.TempDir(), "real-secret")
	if err := os.WriteFile(realSecret, []byte("secret-via-symlink\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "rail.secret")
	backup := secretPath + ".bak"
	if err := os.Rename(secretPath, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realSecret, secretPath); err != nil {
		t.Skipf("symlink unavailable on this host: %v", err)
	}
	code, _, stderr := captureRun(t, "exec", "--workspace", dir, "--no-policy", "--", "echo", "MUST_NOT_RUN")
	if code != exitUsage || !strings.Contains(stderr, "symlink rejected") {
		t.Fatalf("symlink secret exit %d stderr=%s", code, stderr)
	}
	// Restore real secret, then symlink .rail.
	if err := os.Remove(secretPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, secretPath); err != nil {
		t.Fatal(err)
	}
	realRail := filepath.Join(t.TempDir(), "real-rail")
	if err := os.Rename(filepath.Join(dir, ".rail"), realRail); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRail, filepath.Join(dir, ".rail")); err != nil {
		t.Skipf("symlink unavailable on this host: %v", err)
	}
	code, _, stderr = captureRun(t, "exec", "--workspace", dir, "--no-policy", "--", "echo", "MUST_NOT_RUN")
	if code != exitUsage || !strings.Contains(stderr, "symlink rejected") {
		t.Fatalf("symlink .rail exit %d stderr=%s", code, stderr)
	}
}

func TestOperatorApprovalKeyRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	key1 := filepath.Join(dir, "k1.key")
	if _, _, err := loadOperatorApprovalKey(key1, true); err != nil {
		t.Fatalf("create key: %+v", err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(key1, link); err != nil {
		t.Skipf("symlink unavailable on this host: %v", err)
	}
	_, _, err := loadOperatorApprovalKey(link, false)
	if err == nil || !strings.Contains(err.Detail, "symlink rejected") {
		t.Fatalf("symlink operator key not rejected: %+v", err)
	}
}

func TestValidateWorkspaceHygieneAllowsNormalWorkspace(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, out, errOut)
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(dir, "rail.workspace.json"))
	if cerr != nil {
		t.Fatal(cerr)
	}
	if err := validateWorkspaceHygiene(dir, cfg); err != nil {
		t.Fatalf("normal workspace rejected: %+v", err)
	}
	_ = core.ErrInvalidArgument
}

// isolateOperatorApprovalKey gives each test its own operator approval key
// path so rail init/approve never touches the user's real
// ~/.rail-operator/approval.key and tests cannot collide.
func isolateOperatorApprovalKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rail-operator", "approval.key")
	t.Setenv(operatorApprovalKeyEnv, path)
	return path
}
