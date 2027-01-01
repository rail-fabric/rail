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
)

func TestWrapChildHelper(t *testing.T) {
	helper := false
	for _, a := range os.Args[1:] {
		if a == "wrap-child" {
			helper = true
		}
	}
	if !helper {
		t.Skip("helper process only")
	}
	fmt.Print("wrap-child-ok\n")
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		fmt.Print(k + "=" + os.Getenv(k) + "\n")
	}
	os.Exit(0)
}

func TestWrapEmptyDirAutoInitializesAndWritesVerifiableReceipt(t *testing.T) {
	isolateOperatorApprovalKey(t)
	dir := t.TempDir()
	code, stdout, stderr := captureRun(t, "wrap", "--workspace", dir, "--",
		os.Args[0], "-test.run=^TestWrapChildHelper$", "wrap-child")
	if code != exitOK {
		t.Fatalf("wrap exit %d, want 0\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "wrap-child-ok") {
		t.Fatalf("wrap child output missing: %q", stdout)
	}
	if !strings.Contains(stdout, "HTTP_PROXY=http://127.0.0.1:") {
		t.Fatalf("wrap child missing HTTP_PROXY: %q", stdout)
	}
	for _, k := range []string{"HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if !strings.Contains(stdout, k+"=http://127.0.0.1:") {
			t.Fatalf("wrap child missing %s: %q", k, stdout)
		}
	}
	for _, rel := range []string{
		"rail.toml", "rail.workspace.json", "rail.secret", ".rail/policy.bin",
		".rail/receipts/receipt.bin", ".rail/receipts/entry.bin",
		".rail/receipts/log.pub", ".rail/receipts/mldsa.pub",
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("missing %s after wrap: %v", rel, err)
		}
	}
	rawToml, err := os.ReadFile(filepath.Join(dir, "rail.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawToml), "max_calls_per_window = 60") || !strings.Contains(string(rawToml), "window_ms = 60000") {
		t.Fatalf("wrap policy missing circuit-breaker defaults:\n%s", rawToml)
	}
	receipts := filepath.Join(dir, ".rail", "receipts")
	vcode, vout, verr := captureRun(t, "verify", "receipt",
		"--receipt", filepath.Join(receipts, "receipt.bin"),
		"--entry", filepath.Join(receipts, "entry.bin"),
		"--pub-file", filepath.Join(receipts, "log.pub"),
		"--mldsa-pub-file", filepath.Join(receipts, "mldsa.pub"),
		"--json")
	if vcode != exitOK {
		t.Fatalf("verify receipt exit %d: %s %s", vcode, vout, verr)
	}
	if !strings.Contains(vout, `"verified":true`) {
		t.Fatalf("verify receipt output: %s", vout)
	}
	pcode, pout, perr := captureRun(t, "policy", "check", "--file", filepath.Join(dir, ".rail", "policy.bin"), "--json")
	if pcode != exitOK {
		t.Fatalf("policy check exit %d: %s %s", pcode, pout, perr)
	}
}

func TestWrapJSONReportsProxyAndReceipt(t *testing.T) {
	isolateOperatorApprovalKey(t)
	dir := t.TempDir()
	code, stdout, stderr := captureRun(t, "wrap", "--workspace", dir, "--json", "--",
		os.Args[0], "-test.run=^TestWrapChildHelper$", "wrap-child")
	if code != exitOK {
		t.Fatalf("wrap --json exit %d: %s %s", code, stdout, stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("wrap --json output not JSON: %v: %q", err, stdout)
	}
	if out["auto_initialized"] != true {
		t.Fatalf("expected auto_initialized=true: %v", out["auto_initialized"])
	}
	proxyURL, _ := out["proxy_url"].(string)
	if !strings.HasPrefix(proxyURL, "http://127.0.0.1:") {
		t.Fatalf("proxy_url = %q", proxyURL)
	}
	if _, ok := out["receipt"]; !ok {
		t.Fatalf("wrap --json missing receipt: %v", out)
	}
	childOut, _ := out["child_stdout"].(string)
	if !strings.Contains(childOut, "wrap-child-ok") {
		t.Fatalf("wrap --json child_stdout missing marker: %q", childOut)
	}
}

func TestWrapRejectsMissingCommand(t *testing.T) {
	code, _, stderr := captureRun(t, "wrap", "--workspace", t.TempDir())
	if code != exitUsage {
		t.Fatalf("wrap without command exit %d, want %d: %s", code, exitUsage, stderr)
	}
}
