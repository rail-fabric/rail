// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func initDoctorWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	code, stdout, stderr := captureRun(t, "init", "--dir", dir, "--json")
	if code != exitOK {
		t.Fatalf("rail init failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	return dir
}

func parseDoctorJSON(t *testing.T, out string) doctorReport {
	t.Helper()
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor JSON invalid: %v: %s", err, out)
	}
	return rep
}

func TestDoctorInitializedWorkspaceAndRedaction(t *testing.T) {
	dir := initDoctorWorkspace(t)
	sentinel := "rail-secret-sentinel-doctor-0123456789"
	if err := os.WriteFile(filepath.Join(dir, "rail.secret"), []byte(sentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://proxyuser:supersecretproxy@proxy.example:8080/path?token=leak")
	t.Setenv("SSL_CERT_FILE", "")

	code, stdout, stderr := captureRun(t, "doctor", "--workspace", dir, "--json")
	if code != exitOK {
		t.Fatalf("doctor exit %d: %s %s", code, stdout, stderr)
	}
	rep := parseDoctorJSON(t, stdout)
	if !rep.Healthy {
		t.Fatalf("healthy workspace reported unhealthy: %s", stdout)
	}
	names := map[string]bool{}
	for _, c := range rep.Checks {
		names[c.Name] = true
	}
	for _, want := range []string{"substrate", "memory_lock", "clock", "config", "key_permissions", "tls_ca_proxy", "state_paths", "durable_state"} {
		if !names[want] {
			t.Fatalf("missing check %s in %s", want, stdout)
		}
	}
	for _, secret := range []string{sentinel, "supersecretproxy", "proxyuser", "token=leak"} {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("doctor leaked %q: %s %s", secret, stdout, stderr)
		}
	}
	if !strings.Contains(stdout, "proxy.example:8080") {
		t.Fatalf("doctor did not report sanitized proxy host: %s", stdout)
	}
	// Human output must be printable ASCII and redacted too.
	code, human, _ := captureRun(t, "doctor", "--workspace", dir)
	if code != exitOK {
		t.Fatalf("doctor human exit %d: %s", code, human)
	}
	assertPrintableASCII(t, "doctor human", human)
	for _, secret := range []string{sentinel, "supersecretproxy"} {
		if strings.Contains(human, secret) {
			t.Fatalf("doctor human output leaked %q", secret)
		}
	}
	// The writability probe must leave no residue behind.
	matches, _ := filepath.Glob(filepath.Join(dir, ".rail", ".rail-doctor-probe-*"))
	if len(matches) != 0 {
		t.Fatalf("doctor left probe files: %v", matches)
	}
}

func TestDoctorPartialFailuresAndNextActions(t *testing.T) {
	t.Run("missing_workspace", func(t *testing.T) {
		dir := t.TempDir()
		code, stdout, _ := captureRun(t, "doctor", "--workspace", dir, "--json")
		if code != exitVerify {
			t.Fatalf("missing workspace exit %d, want %d", code, exitVerify)
		}
		rep := parseDoctorJSON(t, stdout)
		if rep.Healthy {
			t.Fatal("missing workspace reported healthy")
		}
		found := false
		for _, c := range rep.Checks {
			if c.Name == "config" && c.Status == doctorFail && strings.Contains(c.Action, "rail init") {
				found = true
			}
		}
		if !found {
			t.Fatalf("config failure action missing: %s", stdout)
		}
	})
	t.Run("corrupt_durable_state", func(t *testing.T) {
		dir := initDoctorWorkspace(t)
		if err := os.WriteFile(filepath.Join(dir, ".rail", "cli.wal"), []byte("not-a-wal-frame"), 0o600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, ".rail", "receipts", "serve-auth.state")
		if err := os.WriteFile(statePath, []byte("RAILAST1garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureRun(t, "doctor", "--workspace", dir, "--json")
		if code != exitVerify {
			t.Fatalf("corrupt state exit %d, want %d: %s", code, exitVerify, stdout)
		}
		rep := parseDoctorJSON(t, stdout)
		found := false
		for _, c := range rep.Checks {
			if c.Name == "durable_state" && c.Status == doctorFail && strings.Contains(c.Detail, "cli.wal corrupt") &&
				strings.Contains(c.Detail, "serve-auth.state corrupt") && c.Action != "" {
				found = true
			}
		}
		if !found {
			t.Fatalf("corrupt durable state not diagnosed with action: %s", stdout)
		}
	})
	t.Run("bad_ca_and_readonly_state", func(t *testing.T) {
		dir := initDoctorWorkspace(t)
		t.Setenv("SSL_CERT_FILE", filepath.Join(dir, "does-not-exist.pem"))
		// Replace .rail directory with a regular file to simulate an
		// unwritable/missing state path on any OS.
		railDir := filepath.Join(dir, ".rail")
		if err := os.RemoveAll(railDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(railDir, []byte("not-a-directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureRun(t, "doctor", "--workspace", dir, "--json")
		if code != exitVerify {
			t.Fatalf("bad state exit %d, want %d: %s", code, exitVerify, stdout)
		}
		rep := parseDoctorJSON(t, stdout)
		tlsFail, stateFail := false, false
		for _, c := range rep.Checks {
			if c.Name == "tls_ca_proxy" && c.Status == doctorFail && strings.Contains(c.Action, "never disable TLS verification") {
				tlsFail = true
			}
			if c.Name == "state_paths" && c.Status == doctorFail && strings.Contains(c.Action, "writable") {
				stateFail = true
			}
		}
		if !tlsFail || !stateFail {
			t.Fatalf("expected tls_ca_proxy and state_paths failures: %s", stdout)
		}
	})
	t.Run("freeze_marker", func(t *testing.T) {
		dir := initDoctorWorkspace(t)
		if err := os.WriteFile(filepath.Join(dir, ".rail", "freeze"), []byte("frozen\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureRun(t, "doctor", "--workspace", dir, "--json")
		if code != exitOK {
			t.Fatalf("freeze marker doctor exit %d: %s", code, stdout)
		}
		if !strings.Contains(stdout, "freeze marker present") {
			t.Fatalf("freeze marker not reported: %s", stdout)
		}
	})
}

func TestDoctorKeyPermissionsWindowsACLRemediation(t *testing.T) {
	win := keyPermissionsRemediation("windows")
	for _, want := range []string{
		`icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)"`,
		`icacls .rail\approver.key /inheritance:r /grant:r "%USERNAME%:(R,W)"`,
		`icacls .rail\attest.key /inheritance:r /grant:r "%USERNAME%:(R,W)"`,
		`icacls .rail\mldsa.key /inheritance:r /grant:r "%USERNAME%:(R,W)"`,
		"chmod 600 rail.secret .rail/approver.key .rail/attest.key .rail/mldsa.key",
	} {
		if !strings.Contains(win, want) {
			t.Fatalf("windows key remediation missing %q: %q", want, win)
		}
	}
	posix := keyPermissionsRemediation("linux")
	if strings.Contains(posix, "icacls") {
		t.Fatalf("POSIX remediation unexpectedly contains icacls: %q", posix)
	}
	if !strings.Contains(posix, "chmod 600 rail.secret .rail/approver.key .rail/attest.key .rail/mldsa.key") {
		t.Fatalf("POSIX remediation missing chmod 600: %q", posix)
	}
	if runtime.GOOS != "windows" {
		return
	}
	// Integration: the real Windows doctor report must carry the icacls hint
	// when it warns about key permissions.
	dir := initDoctorWorkspace(t)
	code, stdout, stderr := captureRun(t, "doctor", "--workspace", dir, "--json")
	if code != exitOK && code != exitVerify {
		t.Fatalf("doctor exit %d: %s %s", code, stdout, stderr)
	}
	rep := parseDoctorJSON(t, stdout)
	found := false
	for _, c := range rep.Checks {
		if c.Name != "key_permissions" {
			continue
		}
		if c.Status != doctorWarn && c.Status != doctorFail {
			t.Fatalf("windows key_permissions status=%s, want WARN/FAIL: %+v", c.Status, c)
		}
		if !strings.Contains(c.Action, `icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)"`) ||
			!strings.Contains(c.Action, "chmod 600 rail.secret") {
			t.Fatalf("windows doctor action missing icacls/chmod remediation: %q", c.Action)
		}
		found = true
	}
	if !found {
		t.Fatalf("doctor report missing key_permissions check: %s", stdout)
	}
}

func TestDoctorIsReadOnly(t *testing.T) {
	dir := initDoctorWorkspace(t)
	// Create valid durable state files first, then snapshot the tree.
	if code, out, errOut := captureRun(t, "exec", "--config", filepath.Join(dir, "rail.workspace.json"), "--", "echo", "doctor"); code != exitOK {
		t.Fatalf("exec failed: %d %s %s", code, out, errOut)
	}
	before := snapshotTree(t, dir)
	code, stdout, stderr := captureRun(t, "doctor", "--workspace", dir, "--json")
	if code != exitOK {
		t.Fatalf("doctor failed: %d %s %s", code, stdout, stderr)
	}
	after := snapshotTree(t, dir)
	if len(before) != len(after) {
		t.Fatalf("doctor changed file count: before=%d after=%d", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("doctor modified %s: before=%q after=%q", k, v, after[k])
		}
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			out[rel] = "DIR"
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestModelDoctorVerdictStates(t *testing.T) {
	statuses := []string{doctorPass, doctorWarn, doctorFail}
	// Exhaust all 3^4 status combinations for four checks.
	counts := map[string]int{}
	var rec func(prefix []string)
	rec = func(cur []string) {
		if len(cur) == 4 {
			checks := make([]doctorCheck, len(cur))
			hasFail := false
			for i, s := range cur {
				checks[i] = doctorCheck{Name: "c", Status: s}
				if s == doctorFail {
					hasFail = true
				}
			}
			got := doctorHealthy(checks)
			if got == hasFail {
				t.Fatalf("statuses %v: healthy=%v but hasFail=%v", cur, got, hasFail)
			}
			counts[strings.Join(cur, ",")]++
			return
		}
		for _, s := range statuses {
			rec(append(cur, s))
		}
	}
	rec(nil)
	if len(counts) != 81 {
		t.Fatalf("expected 81 states, got %d", len(counts))
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Unknown status must fail closed.
	if doctorHealthy([]doctorCheck{{Name: "x", Status: "BOGUS"}}) {
		t.Fatal("unknown status must be unhealthy")
	}
	if !doctorHealthy(nil) {
		t.Fatal("empty check list must be healthy")
	}
}
