// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func TestExecChildPrinter(t *testing.T) {
	if os.Getenv("RAIL_IPC_SOCKET") == "" {
		t.Skip("helper process only")
	}
	fmt.Println("CHILD_STDOUT_MARKER")
}

func checkpoint1Workspace(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "workspace with spaces")
	isolateOperatorApprovalKey(t)
	if code, stdout, stderr := captureRun(t, "init", "--workspace", dir, "--json"); code != exitOK {
		t.Fatalf("init --workspace exit %d: %s %s", code, stdout, stderr)
	}
	return dir
}

func checkpoint1Exec(t *testing.T, dir string, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"exec", "--workspace", dir}, extra...)
	args = append(args, "--")
	args = append(args, childArgs(filepath.Join(dir, "child.envout"))...)
	return captureRun(t, args...)
}

func TestCheckpoint1VerifyReceiptKeyFiles(t *testing.T) {
	dir := checkpoint1Workspace(t)
	code, stdout, stderr := checkpoint1Exec(t, dir)
	if code != exitOK {
		t.Fatalf("exec --workspace exit %d: %s %s", code, stdout, stderr)
	}
	receipts := filepath.Join(dir, ".rail", "receipts")
	receiptFile := filepath.Join(receipts, "receipt.bin")
	entryFile := filepath.Join(receipts, "entry.bin")
	logPub := filepath.Join(receipts, "log.pub")
	mldsaPub := filepath.Join(receipts, "mldsa.pub")
	pubRaw, err := os.ReadFile(logPub)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := strings.TrimSpace(string(pubRaw))
	mlRaw, err := os.ReadFile(mldsaPub)
	if err != nil {
		t.Fatal(err)
	}
	mlHex := strings.TrimSpace(string(mlRaw))

	// Key files are read directly and whitespace/newlines are trimmed.
	paddedPub := filepath.Join(dir, "padded pub.txt")
	paddedML := filepath.Join(dir, "padded mldsa.txt")
	if err := os.WriteFile(paddedPub, []byte("  "+pubHex+"\r\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paddedML, []byte("\t"+mlHex+" \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureRun(t, "verify", "receipt", "--receipt", receiptFile, "--entry", entryFile,
		"--pub-file", paddedPub, "--mldsa-pub-file", paddedML, "--json")
	if code != exitOK || !strings.Contains(stdout, `"verified":true`) {
		t.Fatalf("verify receipt --pub-file/--mldsa-pub-file exit %d: %s %s", code, stdout, stderr)
	}

	// Passing both inline and file forms is a usage error (exit 1).
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"pub conflict", []string{"--pub", pubHex, "--pub-file", logPub}},
		{"mldsa conflict", []string{"--mldsa-pub", mlHex, "--mldsa-pub-file", mldsaPub}},
	} {
		base := []string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile}
		if tc.name == "pub conflict" {
			base = append(base, "--mldsa-pub-file", mldsaPub)
		} else {
			base = append(base, "--pub-file", logPub)
		}
		code, _, stderr := captureRun(t, append(base, tc.args...)...)
		if code != exitUsage || !strings.Contains(stderr, "mutually exclusive") {
			t.Fatalf("%s: exit %d stderr=%q", tc.name, code, stderr)
		}
	}

	// Empty, missing, and directory key files fail with exit 1.
	empty := filepath.Join(dir, "empty.pub")
	if err := os.WriteFile(empty, []byte(" \r\n\t"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"empty", empty, "empty"},
		{"missing", filepath.Join(dir, "does-not-exist.pub"), "cannot read"},
		{"directory", dir, "cannot read"},
	} {
		code, _, stderr := captureRun(t, "verify", "receipt", "--receipt", receiptFile, "--entry", entryFile,
			"--pub-file", tc.path, "--mldsa-pub-file", mldsaPub)
		if code != exitUsage || !strings.Contains(stderr, tc.want) {
			t.Fatalf("pub-file %s: exit %d stderr=%q", tc.name, code, stderr)
		}
		code, _, stderr = captureRun(t, "verify", "receipt", "--receipt", receiptFile, "--entry", entryFile,
			"--pub-file", logPub, "--mldsa-pub-file", tc.path)
		if code != exitUsage || !strings.Contains(stderr, tc.want) {
			t.Fatalf("mldsa-pub-file %s: exit %d stderr=%q", tc.name, code, stderr)
		}
	}

	// Inline form still works.
	code, stdout, stderr = captureRun(t, "verify", "receipt", "--receipt", receiptFile, "--entry", entryFile,
		"--pub", pubHex, "--mldsa-pub", mlHex, "--json")
	if code != exitOK || !strings.Contains(stdout, `"verified":true`) {
		t.Fatalf("verify receipt inline exit %d: %s %s", code, stdout, stderr)
	}
}

func checkpoint1ProofFixtures(t *testing.T) (proofFile, trustFile, pubFile, mlFile string) {
	t.Helper()
	dir, cfg := serveProofWorkspace(t, "127.0.0.1:0")
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, data []byte) (core.UpstreamResponse, *core.Error) {
		return core.UpstreamResponse{Status: 201, Body: []byte("ok")}, nil
	})
	rt, rerr := newServeRuntime(dir, cfg, sender, sender)
	if rerr != nil {
		t.Fatalf("serve runtime: %v", rerr)
	}
	t.Cleanup(rt.Close)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	status, decoded, rawText := serveMCPRequest(t, ts.Client(), ts.URL, `"ck1"`, "echo", `{"query":"proof"}`, "idem-ck1")
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("mcp call: %d %s", status, rawText)
	}
	get := func(path string) []byte {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, rerr := io.ReadAll(resp.Body)
		if rerr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status=%d err=%v", path, resp.StatusCode, rerr)
		}
		return raw
	}
	outDir := filepath.Join(t.TempDir(), "keys with spaces")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	proofFile = filepath.Join(outDir, "proof bundle.json")
	trustFile = filepath.Join(outDir, "trust bundle.json")
	pubFile = filepath.Join(outDir, "log pub.txt")
	mlFile = filepath.Join(outDir, "mldsa pub.txt")
	if err := os.WriteFile(proofFile, get(serveProofPrefix+"1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustFile, get(serveTrustPath), 0o600); err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(rt.log.LogPublicKey())
	mlHex := hex.EncodeToString(rt.mldsaPub)
	if err := os.WriteFile(pubFile, []byte("\n "+pubHex+" \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mlFile, []byte("\r\n"+mlHex+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return proofFile, trustFile, pubFile, mlFile
}

func TestCheckpoint1VerifyBundleAndTrustBundleKeyFiles(t *testing.T) {
	proofFile, trustFile, pubFile, mlFile := checkpoint1ProofFixtures(t)

	code, stdout, stderr := captureRun(t, "verify", "bundle", "--bundle", proofFile,
		"--pub-file", pubFile, "--mldsa-pub-file", mlFile, "--json")
	if code != exitOK || !strings.Contains(stdout, `"verified":true`) {
		t.Fatalf("verify bundle --pub-file/--mldsa-pub-file exit %d: %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = captureRun(t, "verify", "trust-bundle", "--bundle", trustFile,
		"--pub-file", pubFile, "--mldsa-pub-file", mlFile, "--json")
	if code != exitOK || !strings.Contains(stdout, `"verified":true`) {
		t.Fatalf("verify trust-bundle --pub-file/--mldsa-pub-file exit %d: %s %s", code, stdout, stderr)
	}

	empty := filepath.Join(filepath.Dir(pubFile), "empty key.txt")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"bundle", "trust-bundle"} {
		bundle := proofFile
		if sub == "trust-bundle" {
			bundle = trustFile
		}
		code, _, stderr := captureRun(t, "verify", sub, "--bundle", bundle,
			"--pub-file", pubFile, "--pub", "00", "--json")
		if code != exitUsage || !strings.Contains(stderr, "mutually exclusive") {
			t.Fatalf("verify %s pub conflict: exit %d stderr=%q", sub, code, stderr)
		}
		code, _, stderr = captureRun(t, "verify", sub, "--bundle", bundle,
			"--pub-file", pubFile, "--mldsa-pub-file", empty)
		if code != exitUsage || !strings.Contains(stderr, "empty") {
			t.Fatalf("verify %s empty mldsa file: exit %d stderr=%q", sub, code, stderr)
		}
		code, _, stderr = captureRun(t, "verify", sub, "--bundle", bundle,
			"--pub-file", filepath.Join(filepath.Dir(pubFile), "missing.pub"))
		if code != exitUsage || !strings.Contains(stderr, "cannot read") {
			t.Fatalf("verify %s missing pub file: exit %d stderr=%q", sub, code, stderr)
		}
	}
}

func TestCheckpoint1WorkspaceFlagAcrossCommands(t *testing.T) {
	dir := checkpoint1Workspace(t)
	if code, _, stderr := captureRun(t, "init", "--dir", dir, "--workspace", dir); code != exitUsage || !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("init --dir/--workspace conflict exit %d stderr=%q", code, stderr)
	}

	// exec resolves <dir>/rail.workspace.json and <dir>/.rail/policy.bin.
	if code, stdout, stderr := captureRun(t, "policy", "compile", "--file", filepath.Join(dir, "rail.toml"),
		"--out", filepath.Join(dir, ".rail", "policy.bin")); code != exitOK {
		t.Fatalf("policy compile exit %d: %s %s", code, stdout, stderr)
	}
	if err := os.Remove(filepath.Join(dir, "rail.toml")); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := checkpoint1Exec(t, dir)
	if code != exitOK {
		t.Fatalf("exec --workspace with policy.bin exit %d: %s %s", code, stdout, stderr)
	}
	code, _, stderr = captureRun(t, "exec", "--workspace", dir, "--config", filepath.Join(dir, "rail.workspace.json"),
		"--", "true")
	if code != exitUsage || !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("exec --workspace/--config conflict exit %d stderr=%q", code, stderr)
	}

	// doctor, circuit, lease accept the same workspace directory.
	code, stdout, stderr = captureRun(t, "doctor", "--workspace", dir, "--json")
	if code != exitOK && code != exitVerify {
		t.Fatalf("doctor --workspace exit %d: %s %s", code, stdout, stderr)
	}
	var doc doctorReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &doc); err != nil || doc.Workspace != dir {
		t.Fatalf("doctor --workspace report: err=%v report=%+v", err, doc)
	}
	if code, stdout, stderr := captureRun(t, "circuit", "status", "--workspace", dir, "--json"); code != exitOK {
		t.Fatalf("circuit status --workspace exit %d: %s %s", code, stdout, stderr)
	}
	if code, stdout, stderr := captureRun(t, "lease", "list", "--workspace", dir, "--json"); code != exitOK {
		t.Fatalf("lease list --workspace exit %d: %s %s", code, stdout, stderr)
	}
	if code, stdout, stderr := captureRun(t, "lease", "delegate", "--workspace", dir, "--parent", "root",
		"--spend-limit", "1000", "--ttl", "30s", "--scope", "/v1/*", "--json"); code != exitOK {
		t.Fatalf("lease delegate --workspace exit %d: %s %s", code, stdout, stderr)
	}
}

func TestCheckpoint1InitAndExecNextHints(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hint dir")
	isolateOperatorApprovalKey(t)
	code, stdout, stderr := captureRun(t, "init", "--workspace", dir, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	var out struct {
		Next []string `json:"next"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out); err != nil {
		t.Fatalf("init JSON: %v (%s)", err, stdout)
	}
	wantExec := "rail exec -- echo hello"
	wantEscrow := "rail exec --amount 600 -- echo escrow-demo"
	if runtime.GOOS == "windows" {
		wantExec = "rail exec -- cmd /c echo hello"
		wantEscrow = "rail exec --amount 600 -- cmd /c echo escrow-demo"
	}
	sawExec, sawEscrow, sawVerify := false, false, false
	for _, n := range out.Next {
		if strings.Contains(n, "$(cat") {
			t.Fatalf("init next hint uses shell substitution: %q", n)
		}
		if n == wantExec {
			sawExec = true
		}
		if n == wantEscrow {
			sawEscrow = true
		}
		if strings.HasPrefix(n, "rail verify receipt ") &&
			strings.Contains(n, "--pub-file .rail/receipts/log.pub") &&
			strings.Contains(n, "--mldsa-pub-file .rail/receipts/mldsa.pub") {
			sawVerify = true
		}
	}
	if !sawExec || !sawEscrow || !sawVerify {
		t.Fatalf("init next hints: exec=%v escrow=%v verify=%v (%+v)", sawExec, sawEscrow, sawVerify, out.Next)
	}

	// exec --json keeps stdout a single JSON document and emits file-based verify hints.
	code, stdout, stderr = checkpoint1Exec(t, dir, "--json", "--idempotency-key", strings.Repeat("11", 16))
	if code != exitOK {
		t.Fatalf("exec --json exit %d: %s %s", code, stdout, stderr)
	}
	var execOut struct {
		VerifyCommand string `json:"verify_command"`
		Receipt       *struct {
			VerifyCommand string `json:"verify_command"`
			MLDSAPubFile  string `json:"mldsa_pub_file"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &execOut); err != nil {
		t.Fatalf("exec --json stdout is not a single JSON document: %v (%q)", err, stdout)
	}
	if execOut.VerifyCommand == "" || execOut.Receipt == nil || execOut.Receipt.MLDSAPubFile == "" {
		t.Fatalf("exec --json missing receipt metadata: %+v", execOut)
	}
	if !strings.Contains(execOut.VerifyCommand, "--pub-file ") ||
		!strings.Contains(execOut.VerifyCommand, "--mldsa-pub-file ") ||
		strings.Contains(execOut.VerifyCommand, "$(cat") {
		t.Fatalf("exec verify hint not copy-pasteable: %q", execOut.VerifyCommand)
	}
	if !strings.Contains(execOut.VerifyCommand, "hint dir") {
		t.Fatalf("exec verify hint lost workspace path: %q", execOut.VerifyCommand)
	}
	wantQuote := `"`
	if runtime.GOOS != "windows" {
		wantQuote = `'`
	}
	if !strings.Contains(execOut.VerifyCommand, wantQuote) {
		t.Fatalf("exec verify hint did not quote path with spaces for %s: %q", runtime.GOOS, execOut.VerifyCommand)
	}

	// Child output is captured into bounded JSON fields while still streaming
	// to stderr so stdout stays a single parseable JSON document.
	code, stdout, stderr = captureRun(t, "exec", "--workspace", dir, "--json", "--",
		os.Args[0], "-test.run=^TestExecChildPrinter$")
	if code != exitOK {
		t.Fatalf("exec --json child exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "CHILD_STDOUT_MARKER") {
		t.Fatalf("child stdout missing from stderr: %q", stderr)
	}
	var single struct {
		ChildStdout string `json:"child_stdout"`
		ChildStderr string `json:"child_stderr"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &single); err != nil {
		t.Fatalf("exec --json stdout with child output: %v (%q)", err, stdout)
	}
	if !strings.Contains(single.ChildStdout, "CHILD_STDOUT_MARKER") {
		t.Fatalf("exec --json child_stdout missing marker: %q", single.ChildStdout)
	}
}

func TestCheckpoint1ServeWorkspaceEphemeralPortAndShutdown(t *testing.T) {
	dir := checkpoint1Workspace(t)
	if code, _, stderr := captureRun(t, "serve", "--workspace", dir, "--config", filepath.Join(dir, "rail.workspace.json")); code != exitUsage || !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("serve --workspace/--config conflict exit %d stderr=%q", code, stderr)
	}

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	ctx, cancel := context.WithCancel(context.Background())
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- serve(ctx, []string{"--workspace", dir, "--listen", "127.0.0.1:0", "--json"})
	}()
	lineCh := make(chan string, 1)
	go func() {
		br := bufio.NewReader(r)
		line, _ := br.ReadString('\n')
		lineCh <- line
	}()
	var line string
	select {
	case line = <-lineCh:
	case <-time.After(10 * time.Second):
		cancel()
		os.Stdout = oldStdout
		t.Fatal("serve did not report startup diagnostics")
	}
	var diag serveDiagnostics
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(line)), &diag); jerr != nil {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("serve diagnostics JSON: %v (%q)", jerr, line)
	}
	if !strings.HasPrefix(diag.Listening, "127.0.0.1:") || strings.HasSuffix(diag.Listening, ":0") {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("serve reported unresolved ephemeral port: %q", diag.Listening)
	}
	if diag.MCPEndpoint != "http://"+diag.Listening+"/mcp" || diag.DiscoveryURL != "http://"+diag.Listening+serveDiscoveryPath {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("serve diagnostics did not use actual port: %+v", diag)
	}
	resp, gerr := http.Get("http://" + diag.Listening + "/healthz")
	if gerr != nil {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("serve not reachable on reported port: %v", gerr)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("healthz status %d", resp.StatusCode)
	}
	cancel()
	select {
	case code := <-codeCh:
		if code != exitOK {
			os.Stdout = oldStdout
			t.Fatalf("serve shutdown exit %d", code)
		}
	case <-time.After(10 * time.Second):
		os.Stdout = oldStdout
		t.Fatal("serve did not shut down")
	}
	_ = w.Close()
	os.Stdout = oldStdout
	rest, _ := io.ReadAll(r)
	_ = r.Close()
	if bytes.Contains(rest, []byte(`"listening":"127.0.0.1:0"`)) {
		t.Fatalf("serve emitted unresolved :0 port: %q", rest)
	}
}

func TestCheckpoint1RejectsStrayPositionalArgs(t *testing.T) {
	dir := checkpoint1Workspace(t)
	receipts := filepath.Join(dir, ".rail", "receipts")
	for _, args := range [][]string{
		{"verify", "receipt", "extra", "--receipt", filepath.Join(receipts, "receipt.bin")},
		{"verify", "entry", "--entry", filepath.Join(receipts, "entry.bin"), "extra"},
		{"doctor", "--workspace", dir, "extra"},
		{"circuit", "status", "--workspace", dir, "extra"},
		{"lease", "list", "--workspace", dir, "extra"},
		{"init", "--workspace", dir, "extra"},
	} {
		if code, _, _ := captureRun(t, args...); code != exitUsage {
			t.Fatalf("args %v exit %d, want %d", args, code, exitUsage)
		}
	}
}
