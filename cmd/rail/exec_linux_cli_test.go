// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildLinuxRailCLI(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate cmd/rail source directory")
	}
	pkgDir := filepath.Dir(file)
	bin := filepath.Join(t.TempDir(), "rail")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", bin, ".")
	cmd.Dir = pkgDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build rail CLI: %v\n%s", err, out)
	}
	return bin
}

func linuxCLIEnv(overrides map[string]string) []string {
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		switch kv[:idx] {
		case "RAIL_APPROVAL_KEY", "RAIL_SANDBOX_FORCE_EPERM":
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	return env
}

func runLinuxRailCLI(t *testing.T, bin string, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = linuxCLIEnv(env)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("rail %v failed to run: %v (stderr=%s)", args, err, stderr.String())
		}
	}
	return code, stdout.String(), stderr.String()
}

// TestLinuxExecCLISubprocessLifecycle builds the real rail binary and runs the
// lifecycle through it, exercising the Linux os.Executable() re-exec helper
// path (__native-isolate-init) without relying on the test binary TestMain.
func TestLinuxExecCLISubprocessLifecycle(t *testing.T) {
	bin := buildLinuxRailCLI(t)
	ws := filepath.Join(t.TempDir(), "workspace with spaces")
	keyPath := filepath.Join(t.TempDir(), "rail-operator", "approval.key")
	baseEnv := map[string]string{"RAIL_APPROVAL_KEY": keyPath}

	code, stdout, stderr := runLinuxRailCLI(t, bin, baseEnv, "init", "--workspace", ws, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = runLinuxRailCLI(t, bin, baseEnv, "policy", "compile",
		"--file", filepath.Join(ws, "rail.toml"), "--out", filepath.Join(ws, ".rail", "policy.bin"))
	if code != exitOK {
		t.Fatalf("policy compile exit %d: %s %s", code, stdout, stderr)
	}

	// Default exec: native isolation re-execs /proc/self/exe with
	// __native-isolate-init when userns is permitted, and degrades cleanly when
	// the kernel blocks CLONE_NEWUSER. Neither path may print CLI usage.
	code, stdout, stderr = runLinuxRailCLI(t, bin, baseEnv, "exec", "--workspace", ws,
		"--idempotency-key", strings.Repeat("51", 16), "--", "/bin/echo", "ok")
	if code != exitOK || !strings.Contains(stdout, "ok") {
		t.Fatalf("exec /bin/echo ok exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stderr, "USAGE:") || strings.Contains(stderr, "deterministic clearing fabric CLI") {
		t.Fatalf("exec printed CLI usage: %s", stderr)
	}

	// Restricted-userns simulation: non-required exec must degrade and run the
	// child; --require-i1 must fail closed with exit 2.
	restrictedEnv := map[string]string{
		"RAIL_APPROVAL_KEY":        keyPath,
		"RAIL_SANDBOX_FORCE_EPERM": "1",
	}
	code, stdout, stderr = runLinuxRailCLI(t, bin, restrictedEnv, "exec", "--workspace", ws,
		"--idempotency-key", strings.Repeat("52", 16), "--", "/bin/echo", "degraded_ok")
	if code != exitOK || !strings.Contains(stdout, "degraded_ok") {
		t.Fatalf("restricted-userns exec exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "I1_NATIVE_DEGRADED") {
		t.Fatalf("restricted-userns exec missing degradation warning: %q", stderr)
	}
	code, stdout, stderr = runLinuxRailCLI(t, bin, restrictedEnv, "exec", "--workspace", ws,
		"--require-i1", "--idempotency-key", strings.Repeat("53", 16), "--", "/bin/echo", "MUST_NOT_RUN")
	if code != exitVerify || strings.Contains(stdout, "MUST_NOT_RUN") {
		t.Fatalf("--require-i1 on restricted userns exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stderr, "USAGE:") || strings.Contains(stderr, "deterministic clearing fabric CLI") {
		t.Fatalf("--require-i1 printed CLI usage: %s", stderr)
	}

	// Escrow + approve + offline hybrid receipt verification.
	code, stdout, stderr = runLinuxRailCLI(t, bin, baseEnv, "exec", "--workspace", ws,
		"--amount", "600", "--idempotency-key", strings.Repeat("54", 16), "--", "/bin/echo", "escrow_ok")
	if code != exitVerify {
		t.Fatalf("escrow exec exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	entries, err := os.ReadDir(filepath.Join(ws, ".rail", "pending"))
	if err != nil {
		t.Fatalf("read pending escrow dir: %v", err)
	}
	escrowID := ""
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			escrowID = strings.TrimSuffix(e.Name(), ".json")
			break
		}
	}
	if escrowID == "" {
		t.Fatal("no pending escrow metadata written")
	}
	code, stdout, stderr = runLinuxRailCLI(t, bin, baseEnv, "approve", "--workspace", ws,
		"--escrow-id", escrowID, "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("approve exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "escrow_ok") {
		t.Fatalf("approved held child output missing from stderr: %q", stderr)
	}
	receipts := filepath.Join(ws, ".rail", "receipts")
	code, stdout, stderr = runLinuxRailCLI(t, bin, baseEnv, "verify", "receipt",
		"--receipt", filepath.Join(receipts, "receipt.bin"),
		"--entry", filepath.Join(receipts, "entry.bin"),
		"--pub-file", filepath.Join(receipts, "log.pub"),
		"--mldsa-pub-file", filepath.Join(receipts, "mldsa.pub"),
		"--alg", "both", "--pretty")
	if code != exitOK || !strings.Contains(stdout, "RAIL RECEIPT VERIFIED") {
		t.Fatalf("verify receipt exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
