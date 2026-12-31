// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExecChildOutputHelper(t *testing.T) {
	if os.Getenv("RAIL_IPC_SOCKET") == "" {
		t.Skip("helper process only")
	}
	var secretPath string
	big := false
	for _, a := range os.Args[1:] {
		if a == "big" {
			big = true
			continue
		}
		if strings.HasPrefix(a, "-test.") {
			continue
		}
		if fi, err := os.Stat(a); err == nil && fi.Mode().IsRegular() {
			secretPath = a
		}
	}
	if secretPath != "" {
		raw, err := os.ReadFile(secretPath)
		if err == nil {
			fmt.Printf("stdout-secret=%s\n", strings.TrimSpace(string(raw)))
			fmt.Fprintf(os.Stderr, "stderr-secret=%s\n", strings.TrimSpace(string(raw)))
		}
	}
	fmt.Print("stdout-visible\n")
	fmt.Fprint(os.Stderr, "stderr-visible\n")
	// Invalid UTF-8 and an ESC control byte must be sanitized safely.
	_, _ = os.Stdout.Write([]byte{0xff, 0xfe, 0x1b, '[', '3', '1', 'm', 'x', '\n'})
	if big {
		fmt.Print(strings.Repeat("B", maxChildOutputBytes+2048))
		fmt.Fprint(os.Stderr, strings.Repeat("E", maxChildOutputBytes+2048))
	}
}

func TestSanitizeChildOutputRedactsBoundsAndUTF8(t *testing.T) {
	secret := []byte("super-secret-value-0123456789")
	raw := append([]byte("a "+string(secret)+" b\xff\xfe\x1b[31m\x00end\n"), []byte(strings.Repeat("x", maxChildOutputBytes+100))...)
	got := sanitizeChildOutput(raw, [][]byte{secret}, maxChildOutputBytes)
	if strings.Contains(got, string(secret)) {
		t.Fatal("secret not redacted")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("missing redaction marker: %q", got[:80])
	}
	if !utf8.ValidString(got) {
		t.Fatal("output is not valid UTF-8")
	}
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x00) {
		t.Fatal("control bytes not escaped")
	}
	if len(got) > maxChildOutputBytes {
		t.Fatalf("bounded output too large: %d > %d", len(got), maxChildOutputBytes)
	}
	if !strings.HasSuffix(got, "[truncated]") {
		t.Fatalf("missing truncation marker: %q", got[len(got)-40:])
	}
	// Small output is not truncated.
	small := sanitizeChildOutput([]byte("hello "+string(secret)), [][]byte{secret}, maxChildOutputBytes)
	if small != "hello [REDACTED]" {
		t.Fatalf("small sanitize=%q", small)
	}
}

func TestExecJSONCapturesRedactsAndBoundsChildOutput(t *testing.T) {
	dir := checkpoint1Workspace(t)
	secretPath := filepath.Join(dir, "rail.secret")
	secretRaw, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.TrimSpace(string(secretRaw))

	// --external-isolation without --require-i1 keeps the child unconfined by
	// native kernel isolation so this test deterministically exercises secret
	// redaction on hosts where Linux namespaces/Landlock or Seatbelt are active.
	code, stdout, stderr := captureRun(t, "exec", "--workspace", dir, "--external-isolation", "--json", "--idempotency-key",
		strings.Repeat("31", 16), "--", os.Args[0], "-test.run=^TestExecChildOutputHelper$", secretPath)
	if code != exitOK {
		t.Fatalf("exec --json helper exit %d: %s %s", code, stdout, stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out); err != nil {
		t.Fatalf("exec --json invalid JSON: %v (%q)", err, stdout)
	}
	for _, key := range []string{"workload_id", "ipc_socket", "external_isolation", "external_isolation_verified", "sandbox", "sandbox_verified", "i1_self_declared", "i1_enforced", "receipt", "verify_command", "child_stdout", "child_stderr"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("exec --json missing legacy/new field %q: %s", key, stdout)
		}
	}
	childOut, _ := out["child_stdout"].(string)
	childErr, _ := out["child_stderr"].(string)
	if !strings.Contains(childOut, "stdout-visible") || !strings.Contains(childOut, "[REDACTED]") {
		t.Fatalf("child_stdout=%q", childOut)
	}
	if !strings.Contains(childErr, "stderr-visible") || !strings.Contains(childErr, "[REDACTED]") {
		t.Fatalf("child_stderr=%q", childErr)
	}
	if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
		t.Fatal("workspace secret leaked into exec --json output")
	}
	if !utf8.ValidString(childOut) || !utf8.ValidString(childErr) {
		t.Fatal("captured output not valid UTF-8")
	}
	if strings.ContainsRune(childOut, 0x1b) {
		t.Fatal("ESC control byte leaked into child_stdout")
	}
	if !strings.Contains(stderr, "stdout-visible") {
		t.Fatal("child output no longer streams to stderr")
	}

	// Oversized child output is clipped deterministically to 64 KiB.
	code, stdout, stderr = captureRun(t, "exec", "--workspace", dir, "--external-isolation", "--json", "--idempotency-key",
		strings.Repeat("32", 16), "--", os.Args[0], "-test.run=^TestExecChildOutputHelper$", secretPath, "big")
	if code != exitOK {
		t.Fatalf("exec --json big exit %d: %s %s", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out); err != nil {
		t.Fatalf("exec --json big invalid JSON: %v", err)
	}
	bigOut, _ := out["child_stdout"].(string)
	bigErr, _ := out["child_stderr"].(string)
	if len(bigOut) > maxChildOutputBytes || len(bigErr) > maxChildOutputBytes {
		t.Fatalf("unbounded child output: stdout=%d stderr=%d", len(bigOut), len(bigErr))
	}
	if !strings.HasSuffix(bigOut, "[truncated]") || !strings.HasSuffix(bigErr, "[truncated]") {
		t.Fatal("missing truncation marker on oversized child output")
	}
	if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
		t.Fatal("workspace secret leaked into oversized exec --json output")
	}
}
