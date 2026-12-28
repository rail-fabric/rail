// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package hostiso

import (
	"syscall"
	"testing"
)

// TestNewSandboxSysProcAttrMatchesSandboxContract pins the shared SysProcAttr
// used by both the preflight probe and rail exec --sandbox.
func TestNewSandboxSysProcAttrMatchesSandboxContract(t *testing.T) {
	attr := NewSandboxSysProcAttr()
	wantFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET)
	if attr.Cloneflags != wantFlags {
		t.Fatalf("Cloneflags=%#x want %#x", attr.Cloneflags, wantFlags)
	}
	if len(attr.UidMappings) != 1 || attr.UidMappings[0].ContainerID != 0 || attr.UidMappings[0].Size != 1 {
		t.Fatalf("UidMappings=%+v", attr.UidMappings)
	}
	if len(attr.GidMappings) != 1 || attr.GidMappings[0].ContainerID != 0 || attr.GidMappings[0].Size != 1 {
		t.Fatalf("GidMappings=%+v", attr.GidMappings)
	}
	if attr.GidMappingsEnableSetgroups {
		t.Fatal("GidMappingsEnableSetgroups must be false")
	}
	if attr.Chroot != "" || attr.Unshareflags != 0 || len(attr.AmbientCaps) != 0 || attr.Pdeathsig != 0 {
		t.Fatalf("unexpected extra SysProcAttr fields: %+v", attr)
	}
}
