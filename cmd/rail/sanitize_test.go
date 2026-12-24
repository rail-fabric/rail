// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"rail/core/policyfile"
)

// captureRun redirects os.Stdout and os.Stderr around a run() call and
// returns the exit code plus both captured streams.
func captureRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	type readResult struct{ data []byte }
	outCh := make(chan readResult, 1)
	errCh := make(chan readResult, 1)
	go func() {
		data, _ := io.ReadAll(rOut)
		outCh <- readResult{data}
	}()
	go func() {
		data, _ := io.ReadAll(rErr)
		errCh <- readResult{data}
	}()
	code := run(args)
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outBytes := <-outCh
	errBytes := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return code, string(outBytes.data), string(errBytes.data)
}

func assertPrintableASCII(t *testing.T, label, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			continue
		}
		if s[i] < 0x20 || s[i] > 0x7e {
			t.Fatalf("%s contains non-printable byte 0x%02X at %d: %q", label, s[i], i, s)
		}
	}
}

func TestSanitizeTerminalTable(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"plain ASCII 123 !~", "plain ASCII 123 !~"},
		{"\x1b[31mred\x1b[0m", `\x1B[31mred\x1B[0m`},
		{"\x1b]0;title\x07", `\x1B]0;title\x07`},
		{"line1\nline2\r\t", `line1\x0Aline2\x0D\x09`},
		{"del\x7f", `del\x7F`},
		{"nul\x00", `nul\x00`},
		{"\u00e9", `\xE9`},
		{"\u4e2d", `\u4E2D`},
		{"\U0001F600", `\U0001F600`},
		{"\x9b" + "2J", `\x9B2J`},
		{"\xff\xfe", `\xFF\xFE`},
		{`back\slash`, `back\slash`},
	}
	for _, tc := range cases {
		got := sanitizeTerminal(tc.in)
		if got != tc.want {
			t.Fatalf("sanitizeTerminal(%q) = %q, want %q", tc.in, got, tc.want)
		}
		assertPrintableASCII(t, "sanitized", got)
		if again := sanitizeTerminal(got); again != got {
			t.Fatalf("not idempotent for %q: %q", tc.in, again)
		}
	}
}

func FuzzSanitizeTerminal(f *testing.F) {
	seeds := []string{
		"", "ok", "\x1b[2J\x1b[H", "\x1b]0;x\x07", "\x9b31m", "\xff", "\u4e2d", "\U0001F600",
		"line\nbreak", "tab\there", "del\x7f", "rail: ok",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := sanitizeTerminal(in)
		for i := 0; i < len(out); i++ {
			if out[i] < 0x20 || out[i] > 0x7e {
				t.Fatalf("non-printable byte 0x%02X in output %q for input %q", out[i], out, in)
			}
		}
		if again := sanitizeTerminal(out); again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q", in, out, again)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("output is not valid UTF-8: %q", out)
		}
	})
}

func TestPrettyPrintersSanitizeUntrustedFields(t *testing.T) {
	evil := "\x1b[2J\x1b]0;pwn\x07\u009b31mred"
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr
	doneOut := make(chan []byte, 1)
	doneErr := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(rOut)
		doneOut <- data
	}()
	go func() {
		data, _ := io.ReadAll(rErr)
		doneErr <- data
	}()
	printPrettyReceipt(evil, 7, evil)
	printPrettyEntry(entryResult{OutcomeCode: 3}, evil)
	printVerifyFailure(evil, evil, evil)
	printPrettyConsistency(evil, evil, evil)
	printPrettyCheckpoint(evil, evil)
	printGuidance(guidance{
		title: evil, reasonCode: 1, reason: evil, resourceID: evil,
		policyRule: evil, requestID: evil, leaseID: evil, next: evil,
	})
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outBytes := <-doneOut
	errBytes := <-doneErr
	_ = rOut.Close()
	_ = rErr.Close()
	combined := string(outBytes) + string(errBytes)
	if strings.ContainsAny(combined, "\x1b\x07\u009b") {
		t.Fatalf("escape characters reached output: %q", combined)
	}
	assertPrintableASCII(t, "pretty output", combined)
	if !strings.Contains(combined, `\x1B[2J`) {
		t.Fatalf("expected escaped sequence in output: %q", combined)
	}
}

func TestPolicyExplainPrettySanitizesLabel(t *testing.T) {
	dir := t.TempDir()
	src := `policy_epoch = 1
authority_epoch = 1
default_allowed_ops = ["read", "authorize_mutation"]
[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation"]
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 100
escrow_threshold_minor = 500
label = "evil\u001b[31m\u001b]0;pwn\u0007label"
`
	file := dir + "/evil.toml"
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "policy", "explain", "--file", file, "--resource", "1", "--op", "authorize_mutation", "--amount", "10", "--pretty")
	if code != exitOK {
		t.Fatalf("explain exit %d: %s %s", code, stdout, stderr)
	}
	if strings.ContainsAny(stdout+stderr, "\x1b\x07") {
		t.Fatalf("raw escape leaked in explain --pretty: %q", stdout+stderr)
	}
	assertPrintableASCII(t, "explain pretty", stdout)
	if !strings.Contains(stdout, `\x1B[31m`) {
		t.Fatalf("expected sanitized label in output: %q", stdout)
	}
}

func TestPolicyDiagnosticsSanitizeFilePath(t *testing.T) {
	d := policyfile.Diagnostic{Line: 1, Column: 1, Field: "x", Code: policyfile.CodeUnknownKey, Message: "unknown key"}
	line := formatDiagnostic("evil\x1b[31m.toml", d)
	if strings.ContainsAny(line, "\x1b\x07") {
		t.Fatalf("raw escape in diagnostic: %q", line)
	}
	assertPrintableASCII(t, "diagnostic", line)
}

func TestVerifyRejectsJSONAndPrettyTogether(t *testing.T) {
	code, _, stderr := captureRun(t, "verify", "entry", "--entry", "missing.bin", "--json", "--pretty")
	if code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	code, _, stderr = captureRun(t, "policy", "explain", "--file", "missing.toml", "--json", "--pretty")
	if code != exitUsage {
		t.Fatalf("explain exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
}
