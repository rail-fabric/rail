// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsSelftestRequireI1(t *testing.T) {
	code, stdout, stderr := captureRun(t, "selftest", "--require-i1", "--json")
	if code != exitOK {
		t.Fatalf("selftest --require-i1 exit %d: %s %s", code, stdout, stderr)
	}
	var out selftestOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("selftest json: %v: %q", err, stdout)
	}
	if !out.Passed || !out.NativeIsolationVerified || !out.I1Enforced {
		t.Fatalf("selftest did not verify native isolation: %+v", out)
	}
	probeOK, signedOK := false, false
	for _, c := range out.Checks {
		if c.Name == "native_isolation_probe" && c.Passed {
			probeOK = true
		}
		if c.Name == "signed_approve_enforcement" && c.Passed {
			signedOK = true
		}
	}
	if !probeOK || !signedOK {
		t.Fatalf("selftest missing passing native/signed checks: %+v", out.Checks)
	}
}

func TestIsolationProbeChildHelper(t *testing.T) {
	if os.Getenv("RAIL_ISOLATION_PROBE") != "1" {
		t.Skip("probe child helper only")
	}
	os.Exit(runIsolationProbe([]string{os.Getenv("RAIL_ISOLATION_PROBE_SECRET"), os.Getenv("RAIL_ISOLATION_PROBE_SENTINEL")}))
}

func TestIsolationProbeNoopHelper(t *testing.T) {
	if os.Getenv("RAIL_ISOLATION_NOOP") != "1" {
		t.Skip("probe noop helper only")
	}
}

func TestGrantIsolationAccessGrantsExeAndWorkingDir(t *testing.T) {
	base := t.TempDir()
	secret := filepath.Join(base, "rail.secret")
	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	railDir := filepath.Join(base, ".rail")
	if err := os.MkdirAll(railDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(railDir, "sentinel"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exeDir := t.TempDir()
	exe := filepath.Join(exeDir, "child.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	sid, cerr := deriveOrCreateAppContainer("rail.iso.grant.test")
	if cerr != nil {
		t.Fatalf("derive profile: %+v", cerr)
	}
	if err := grantIsolationAccess(sid, base, secret, exe, exeDir, base); err != nil {
		t.Fatalf("grantIsolationAccess: %+v", err)
	}
	// The probe child under the granted ACLs must be blocked from reading
	// rail.secret and .rail/ (AppContainer when available, DACL-deny fallback
	// on hosts where AppContainer child initialization is unavailable).
	ok, detail, perr := runNativeIsolationProbe(base, secret, filepath.Join(railDir, "sentinel"), true)
	if !ok || perr != nil {
		t.Fatalf("native isolation probe failed: ok=%v detail=%s err=%+v", ok, detail, perr)
	}
}
