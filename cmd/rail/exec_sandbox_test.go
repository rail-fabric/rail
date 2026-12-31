// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"rail/core/hostiso"
)

func TestExecSandboxFailsClosedOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux runtime sandbox is exercised by tools/blackbox/gateway_seal.sh")
	}
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init failed: %d %s %s", code, out, errOut)
	}
	marker := filepath.Join(dir, "child-ran.marker")
	code, stdout, stderr := captureRun(t, "exec", "--config", filepath.Join(dir, "rail.workspace.json"), "--sandbox", "--require-i1", "--", "sh", "-c", "echo ran > "+marker)
	if code != exitUnsupported {
		t.Fatalf("sandbox on %s exit %d, want %d: stdout=%s stderr=%s", runtime.GOOS, code, exitUnsupported, stdout, stderr)
	}
	if !strings.Contains(stderr, "UNSUPPORTED_SUBSTRATE") {
		t.Fatalf("missing UNSUPPORTED_SUBSTRATE: %s", stderr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child executed despite unsupported sandbox")
	}
	// Workspace config sandbox=true must fail closed identically.
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["sandbox"] = true
	patched, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, patched, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = captureRun(t, "exec", "--config", cfgPath, "--require-i1", "--", "sh", "-c", "echo ran > "+marker)
	if code != exitUnsupported || !strings.Contains(stderr, "UNSUPPORTED_SUBSTRATE") {
		t.Fatalf("config sandbox=true exit %d stderr=%s, want %d", code, stderr, exitUnsupported)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child executed with config sandbox=true on unsupported host")
	}
}

// TestExecSandboxForceEPERMFailsClosed verifies the deterministic EPERM hook:
// rail exec --sandbox/--require-i1 must exit 3 with the exact actionable
// AppArmor diagnostic and must never execute the child.
func TestExecSandboxForceEPERMFailsClosed(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, out, errOut := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init failed: %d %s %s", code, out, errOut)
	}
	marker := filepath.Join(dir, "force-eperm-marker")
	t.Setenv(hostiso.SandboxForceEPERMEnv, "1")
	code, stdout, stderr := captureRun(t, "exec", "--config", filepath.Join(dir, "rail.workspace.json"),
		"--sandbox", "--require-i1", "--", "sh", "-c", "echo ran > "+marker)
	if code != exitUnsupported {
		t.Fatalf("forced EPERM exit %d, want %d: stdout=%s stderr=%s", code, exitUnsupported, stdout, stderr)
	}
	want := "UNSUPPORTED_SUBSTRATE: linux sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)"
	if !strings.Contains(stderr, want) {
		t.Fatalf("forced EPERM stderr missing exact diagnostic %q: %s", want, stderr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child executed despite forced EPERM sandbox failure")
	}
}

// TestSandboxLaunchErrorPreservesCause verifies launch-time cmd.Start errors
// are wrapped with UNSUPPORTED_SUBSTRATE while keeping the exact underlying
// Go error chain, never relabeled as a probe failure.
func TestSandboxLaunchErrorPreservesCause(t *testing.T) {
	cause := errors.New("fork/exec /tmp/rail: operation not permitted")
	err := sandboxLaunchError(cause)
	if !errors.Is(err, cause) {
		t.Fatalf("wrapped error lost cause: %v", err)
	}
	got := err.Error()
	want := "UNSUPPORTED_SUBSTRATE: sandbox launch failed: fork/exec /tmp/rail: operation not permitted"
	if got != want {
		t.Fatalf("launch error=%q want %q", got, want)
	}
	if strings.Contains(got, "linux sandbox namespace probe failed") {
		t.Fatalf("launch error mislabeled as probe failure: %q", got)
	}
}
