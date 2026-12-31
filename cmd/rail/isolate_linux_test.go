// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"os/exec"
	"syscall"
	"testing"

	"rail/core"
	"rail/core/hostiso"
)

func TestApplyIsolationConfiguresMappedUserNetMountNamespaces(t *testing.T) {
	cmd := &exec.Cmd{}
	if err := applyIsolation(cmd); err != nil {
		t.Fatalf("applyIsolation: %v", err)
	}
	if cmd.SysProcAttr == nil {
		t.Fatal("applyIsolation did not set SysProcAttr")
	}
	wantFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS)
	if cmd.SysProcAttr.Cloneflags != wantFlags {
		t.Fatalf("Cloneflags=%#x want %#x", cmd.SysProcAttr.Cloneflags, wantFlags)
	}
	if len(cmd.SysProcAttr.UidMappings) != 1 || cmd.SysProcAttr.UidMappings[0].ContainerID != 0 || cmd.SysProcAttr.UidMappings[0].Size != 1 {
		t.Fatalf("UidMappings=%+v", cmd.SysProcAttr.UidMappings)
	}
	if len(cmd.SysProcAttr.GidMappings) != 1 || cmd.SysProcAttr.GidMappings[0].ContainerID != 0 || cmd.SysProcAttr.GidMappings[0].Size != 1 {
		t.Fatalf("GidMappings=%+v", cmd.SysProcAttr.GidMappings)
	}
	if cmd.SysProcAttr.GidMappingsEnableSetgroups {
		t.Fatal("GidMappingsEnableSetgroups must be false")
	}
}

// TestNativeIsolationDegradesCleanlyWithoutRequireI1 verifies that Ubuntu
// 24.04 AppArmor userns restrictions (or any host where CLONE_NEWUSER fails)
// degrade to a warning when --require-i1 is unset and fail closed only when
// --require-i1 is set.
func TestNativeIsolationDegradesCleanlyWithoutRequireI1(t *testing.T) {
	diag := hostiso.SandboxDiagnose(context.Background())
	enabled, verified, warning, err := resolveNativeIsolation(false)
	if err != nil {
		t.Fatalf("native isolation must degrade cleanly when --require-i1 is unset: %+v", err)
	}
	if !diag.Supported {
		if enabled || verified {
			t.Fatalf("native isolation enabled on host with restricted CLONE_NEWUSER: diag=%+v enabled=%v verified=%v", diag, enabled, verified)
		}
		if warning == "" {
			t.Fatalf("restricted host degraded without warning: diag=%+v", diag)
		}
		_, _, _, rerr := resolveNativeIsolation(true)
		if rerr == nil || rerr.Code != core.ErrUnsupportedSubstrate {
			t.Fatalf("--require-i1 must fail closed on restricted host: %+v", rerr)
		}
		return
	}
	if !enabled || !verified {
		t.Fatalf("native isolation reported unavailable although namespace probe passed: diag=%+v warning=%q", diag, warning)
	}
}

// TestNativeIsolationSelftestSkipsRestrictedKernel skips kernel-namespace
// assertions when the runner kernel blocks unprivileged CLONE_NEWUSER (for
// example Ubuntu 24.04 with kernel.apparmor_restrict_unprivileged_userns=1).
func TestNativeIsolationSelftestSkipsRestrictedKernel(t *testing.T) {
	diag := hostiso.SandboxDiagnose(context.Background())
	if !diag.Supported {
		t.Skipf("host kernel blocks unprivileged CLONE_NEWUSER; skipping kernel namespace assertion: %s", diag.Detail)
	}
	if _, lerr := landlockABI(); lerr != nil {
		t.Skipf("host kernel lacks Landlock; skipping hard kernel isolation assertion: %v", lerr)
	}
	ok, detail, perr := runNativeIsolationSelftest()
	if !ok || perr != nil {
		t.Fatalf("native isolation selftest failed on namespace-capable host: ok=%v detail=%q err=%+v", ok, detail, perr)
	}
}
