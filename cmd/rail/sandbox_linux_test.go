// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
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
