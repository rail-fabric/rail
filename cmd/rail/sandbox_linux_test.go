// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"rail/core/hostiso"
)

// TestNewSandboxedCommandUsesSharedSysProcAttr guarantees launch and preflight
// use the exact same clone flags and UID/GID mappings.
func TestNewSandboxedCommandUsesSharedSysProcAttr(t *testing.T) {
	cmd, err := newSandboxedCommand(context.Background(), []string{"/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	want := hostiso.NewSandboxSysProcAttr()
	if cmd.SysProcAttr == nil {
		t.Fatal("missing SysProcAttr")
	}
	got := cmd.SysProcAttr
	if got.Cloneflags != want.Cloneflags {
		t.Fatalf("Cloneflags=%#x want %#x", got.Cloneflags, want.Cloneflags)
	}
	if len(got.UidMappings) != len(want.UidMappings) || len(got.UidMappings) != 1 ||
		got.UidMappings[0].ContainerID != 0 || got.UidMappings[0].HostID != want.UidMappings[0].HostID || got.UidMappings[0].Size != 1 {
		t.Fatalf("UidMappings=%+v want %+v", got.UidMappings, want.UidMappings)
	}
	if len(got.GidMappings) != len(want.GidMappings) || len(got.GidMappings) != 1 ||
		got.GidMappings[0].ContainerID != 0 || got.GidMappings[0].HostID != want.GidMappings[0].HostID || got.GidMappings[0].Size != 1 {
		t.Fatalf("GidMappings=%+v want %+v", got.GidMappings, want.GidMappings)
	}
	if got.GidMappingsEnableSetgroups {
		t.Fatal("GidMappingsEnableSetgroups must be false")
	}
	if len(cmd.Args) < 2 || cmd.Args[1] != "__sandbox-init" {
		t.Fatalf("args=%v want __sandbox-init helper", cmd.Args)
	}
}

// TestNewSandboxedCommandMatchesProbeCmdContract verifies that a command built
// by newSandboxedCommand starts and completes whenever SandboxDiagnose reports
// the sandbox available: absolute os.Executable path, no altered cmd.Dir, the
// shared SysProcAttr, and the readiness handshake used by runChildWorkload.
func TestNewSandboxedCommandMatchesProbeCmdContract(t *testing.T) {
	ctx := context.Background()
	diag := hostiso.SandboxDiagnose(ctx)
	if !diag.Supported {
		t.Skipf("sandbox unavailable on this host: %s", diag.Detail)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(exe) {
		t.Fatalf("os.Executable not absolute: %q", exe)
	}
	cmd, serr := newSandboxedCommand(ctx, []string{"/bin/true"})
	if serr != nil {
		t.Fatalf("newSandboxedCommand: %v", serr)
	}
	if cmd.Path != exe {
		t.Fatalf("cmd.Path=%q want %q", cmd.Path, exe)
	}
	if cmd.Dir != "" {
		t.Fatalf("unexpected cmd.Dir=%q", cmd.Dir)
	}
	sockDir := t.TempDir()
	readyR, readyW, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	var stderr bytes.Buffer
	cmd.Env = append(os.Environ(),
		"RAIL_SANDBOX_HOST_SOCKET_DIR="+sockDir,
		"RAIL_SANDBOX_SOCKET_NAME=c.sock",
		"RAIL_IPC_SOCKET=/run/rail/c.sock",
		"RAIL_WORKLOAD_ID=11111111111111111111111111111111",
		"RAIL_SANDBOX_READY_FD=3",
	)
	cmd.ExtraFiles = []*os.File{readyR}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		t.Fatalf("cmd.Start failed although SandboxDiagnose is available: %v", err)
	}
	_ = readyR.Close()
	if _, werr := readyW.Write([]byte{1}); werr != nil {
		_ = readyW.Close()
		_ = cmd.Wait()
		t.Fatalf("readiness write: %v", werr)
	}
	_ = readyW.Close()
	if werr := cmd.Wait(); werr != nil {
		t.Fatalf("sandboxed /bin/true failed: %v stderr=%s", werr, stderr.String())
	}
}
