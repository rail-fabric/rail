// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package hostiso

import (
	"testing"

	"rail/core"
)

func TestTargetsMatrix(t *testing.T) {
	targets := Targets()
	if len(targets) != 6 {
		t.Fatalf("expected 6 targets, got %d", len(targets))
	}
	want := [][2]string{
		{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"},
		{"darwin", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"},
	}
	base := NewUnixSocketAdapter(false).Declaration()
	for i, tg := range targets {
		if tg.GOOS != want[i][0] || tg.GOARCH != want[i][1] {
			t.Fatalf("target %d = %s/%s", i, tg.GOOS, tg.GOARCH)
		}
		if tg.MemoryHardening == "" || tg.ProcessHardening == "" {
			t.Fatalf("target %s missing hardening description", tg.Declaration.Name)
		}
		if tg.I1Default != "unavailable_without_external_isolation" || tg.I2I5 != "enforced" {
			t.Fatalf("target %s invariant defaults wrong: %+v", tg.Declaration.Name, tg)
		}
		if err := tg.Declaration.Validate(); err != nil {
			t.Fatalf("target %s declaration invalid: %v", tg.Declaration.Name, err)
		}
		if len(tg.Declaration.Enforced) != len(base.Enforced) || len(tg.Declaration.Unavailable) != len(base.Unavailable) || tg.Declaration.ExternalIsolation {
			t.Fatalf("target %s declaration does not match default adapter", tg.Declaration.Name)
		}
		if len(tg.Substrates) != 4 {
			t.Fatalf("target %s substrate count %d", tg.Declaration.Name, len(tg.Substrates))
		}
		for _, s := range tg.Substrates {
			if s.Name == "unix-socket-custodian" && !s.Available {
				t.Fatalf("target %s: unix socket must be available", tg.Declaration.Name)
			}
			if s.Name != "unix-socket-custodian" && s.Available != (tg.GOOS == "linux") {
				t.Fatalf("target %s: substrate %s availability %v", tg.Declaration.Name, s.Name, s.Available)
			}
			if s.Detail == "" {
				t.Fatalf("target %s: substrate %s missing detail", tg.Declaration.Name, s.Name)
			}
		}
	}
	switch targets[0].MemoryHardening {
	case "mmap+mlock+MADV_DONTDUMP":
	default:
		t.Fatalf("linux hardening = %q", targets[0].MemoryHardening)
	}
	if targets[2].MemoryHardening != "mmap+mlock" || targets[2].ProcessHardening != "setrlimit(RLIMIT_CORE, 0)" {
		t.Fatalf("darwin hardening = %q / %q", targets[2].MemoryHardening, targets[2].ProcessHardening)
	}
	if targets[4].MemoryHardening != "VirtualAlloc+VirtualLock" {
		t.Fatalf("windows hardening = %q", targets[4].MemoryHardening)
	}
	// Targets must be pure and return fresh slices.
	a := Targets()
	a[0].Substrates[0].Available = false
	if !Targets()[0].Substrates[0].Available {
		t.Fatal("Targets shares mutable state")
	}
	if err := core.CheckRequirements([]core.Capability{core.CapI1Isolation}, &targets[0].Declaration); err == nil || err.Code != core.ErrUnsupportedSubstrate {
		t.Fatalf("I1 requirement should fail on default target declaration: %v", err)
	}
}
