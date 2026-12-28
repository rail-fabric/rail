// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDoctorReportsUserNamespacesOnLinux verifies that `rail doctor --json`
// surfaces the Linux user-namespace probe: PASS when permitted, WARN with an
// actionable EPERM/AppArmor detail when restricted. Neither state may mark the
// workspace unhealthy on its own.
func TestDoctorReportsUserNamespacesOnLinux(t *testing.T) {
	dir := initDoctorWorkspace(t)
	code, stdout, stderr := captureRun(t, "doctor", "--workspace", dir, "--json")
	if code != exitOK && code != exitVerify {
		t.Fatalf("doctor exit %d: %s %s", code, stdout, stderr)
	}
	var rep doctorReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("doctor JSON invalid: %v", err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name != "user_namespaces" {
			continue
		}
		found = true
		switch c.Status {
		case doctorPass:
			if !strings.Contains(c.Detail, "namespace probe passed") {
				t.Fatalf("user_namespaces PASS detail: %q", c.Detail)
			}
		case doctorWarn:
			if c.Action == "" {
				t.Fatalf("user_namespaces WARN missing action: %+v", c)
			}
			if !strings.Contains(c.Detail, "unprivileged user namespaces") && !strings.Contains(c.Detail, "unshare") &&
				!strings.Contains(c.Detail, "user namespaces") {
				t.Fatalf("user_namespaces WARN detail not actionable: %q", c.Detail)
			}
			if strings.Contains(c.Detail, "EPERM") && !strings.Contains(c.Detail, "kernel/AppArmor") {
				t.Fatalf("EPERM detail missing AppArmor cause: %q", c.Detail)
			}
		default:
			t.Fatalf("user_namespaces unexpected status %q: %+v", c.Status, c)
		}
	}
	if !found {
		t.Fatalf("doctor missing user_namespaces check: %s", stdout)
	}
}
