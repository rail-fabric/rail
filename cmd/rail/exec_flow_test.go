// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func childArgs(outPath string) []string {
	return []string{os.Args[0], "-test.run=^TestExecChildHelper$", outPath}
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return m
}

func TestExecQuickstartReceiptFlow(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, stdout, stderr := captureRun(t, "init", "--dir", dir); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	outPath := filepath.Join(dir, "child.envout")
	args := append([]string{"exec", "--config", cfgPath, "--"}, childArgs(outPath)...)
	code, stdout, stderr := captureRun(t, args...)
	if code != exitOK {
		t.Fatalf("exec exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "launch receipt written") || !strings.Contains(stderr, "rail: verify:") {
		t.Fatalf("missing receipt guidance: %q", stderr)
	}
	envRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("child did not run: %v", err)
	}
	childEnv := string(envRaw)
	if !strings.Contains(childEnv, "RAIL_IPC_SOCKET=") || !strings.Contains(childEnv, "RAIL_WORKLOAD_ID=") {
		t.Fatalf("child missing IPC vars: %q", childEnv)
	}
	secretRaw, _ := os.ReadFile(filepath.Join(dir, "rail.secret"))
	secretHex := strings.TrimSpace(string(secretRaw))
	if secretHex != "" && strings.Contains(childEnv, secretHex) {
		t.Fatalf("child environment contains raw secret material")
	}
	receipts := filepath.Join(dir, ".rail", "receipts")
	receiptFile := filepath.Join(receipts, "receipt.bin")
	entryFile := filepath.Join(receipts, "entry.bin")
	pubRaw, err := os.ReadFile(filepath.Join(receipts, "log.pub"))
	if err != nil {
		t.Fatalf("missing log.pub: %v", err)
	}
	pubHex := strings.TrimSpace(string(pubRaw))
	verifyExtra := []string{}
	if mlRaw, merr := os.ReadFile(filepath.Join(receipts, "mldsa.pub")); merr == nil {
		verifyExtra = []string{"--mldsa-pub", strings.TrimSpace(string(mlRaw))}
	}
	meta := readJSONFile(t, filepath.Join(receipts, "meta.json"))
	if meta["action"] != "exec_launch" || meta["workload_id"] == "" || meta["policy_hash"] == "" {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if seq, ok := meta["sequence"].(float64); !ok || seq != 1 {
		t.Fatalf("unexpected sequence in meta: %+v", meta)
	}
	verifyArgs := append([]string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--pretty"}, verifyExtra...)
	code, stdout, stderr = captureRun(t, verifyArgs...)
	if code != exitOK {
		t.Fatalf("verify receipt --pretty exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "RAIL RECEIPT VERIFIED") || !strings.Contains(stdout, "sequence") {
		t.Fatalf("unexpected pretty receipt output: %q", stdout)
	}
	assertPrintableASCII(t, "verify pretty", stdout)
	code, stdout, stderr = captureRun(t, "verify", "entry", "--entry", entryFile, "--pretty")
	if code != exitOK {
		t.Fatalf("verify entry --pretty exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "RAIL ENTRY VALID") || !strings.Contains(stdout, "COMMITTED") {
		t.Fatalf("unexpected pretty entry output: %q", stdout)
	}
	assertPrintableASCII(t, "entry pretty", stdout)
	verifyJSONArgs := append([]string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--json"}, verifyExtra...)
	code, stdout, _ = captureRun(t, verifyJSONArgs...)
	if code != exitOK || !strings.Contains(stdout, `"verified":true`) {
		t.Fatalf("verify receipt --json exit %d: %s", code, stdout)
	}

	// Tampered receipt fails closed with a sanitized pretty failure.
	tampered := append([]byte(nil), mustRead(t, receiptFile)...)
	tampered[len(tampered)-1] ^= 0xff
	badReceipt := filepath.Join(dir, "tampered-receipt.bin")
	if err := os.WriteFile(badReceipt, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	badArgs := append([]string{"verify", "receipt", "--receipt", badReceipt, "--entry", entryFile, "--pub", pubHex, "--pretty"}, verifyExtra...)
	code, stdout, _ = captureRun(t, badArgs...)
	if code != exitVerify {
		t.Fatalf("tampered receipt exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stdout, "RAIL VERIFY FAILED") || !strings.Contains(stdout, "receipt") {
		t.Fatalf("unexpected failure output: %q", stdout)
	}
	assertPrintableASCII(t, "failure pretty", stdout)

	// Tampered entry fails closed.
	badEntry := filepath.Join(dir, "tampered-entry.bin")
	badEntryBytes := append([]byte(nil), mustRead(t, entryFile)...)
	badEntryBytes[0] ^= 0xff
	if err := os.WriteFile(badEntry, badEntryBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = captureRun(t, "verify", "entry", "--entry", badEntry, "--pretty")
	if code != exitVerify {
		t.Fatalf("tampered entry exit %d, want %d", code, exitVerify)
	}
}

func TestExecDenialGuidance(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, _, stderr := captureRun(t, "init", "--dir", dir); code != exitOK {
		t.Fatalf("init failed: %s", stderr)
	}
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	outPath := filepath.Join(dir, "denied.envout")
	args := append([]string{"exec", "--config", cfgPath, "--resource", "9", "--"}, childArgs(outPath)...)
	code, stdout, stderr := captureRun(t, args...)
	if code != exitVerify {
		t.Fatalf("denied exec exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("child started despite denial")
	}
	for _, want := range []string{
		"rail: action denied", "reason_code: 113", "reason: RESOURCE_NOT_ALLOWED",
		"resource_id: 9", "policy_rule: no rule for resource_id=9",
		"request_id: -", "lease_id: -", "next: rail policy explain",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("guidance missing %q:\n%s", want, stderr)
		}
	}
	assertPrintableASCII(t, "denial guidance", stderr)
}

func TestExecEscrowAndApprove(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, _, stderr := captureRun(t, "init", "--dir", dir); code != exitOK {
		t.Fatalf("init failed: %s", stderr)
	}
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil {
		t.Fatal(cerr)
	}
	outPath := filepath.Join(dir, "escrow.envout")
	args := append([]string{"exec", "--config", cfgPath, "--amount", "600", "--"}, childArgs(outPath)...)
	code, stdout, stderr := captureRun(t, args...)
	if code != exitVerify {
		t.Fatalf("escrow exec exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("child ran while action was held in escrow")
	}
	for _, want := range []string{
		"rail: action held in escrow", "reason_code: 1", "reason: ESCROW_REQUIRED",
		"resource_id: 1", "lease_id: -", "next: rail approve --workspace",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("escrow guidance missing %q:\n%s", want, stderr)
		}
	}
	wlBytes, err := hex.DecodeString(cfg.WorkloadID)
	if err != nil || len(wlBytes) != 16 {
		t.Fatalf("workload id: %v", err)
	}
	var wl [16]byte
	copy(wl[:], wlBytes)
	idem := deriveLaunchIdempotency(wl, 1, 600)
	wantID := hex.EncodeToString(idem[:])
	if !strings.Contains(stderr, "request_id: "+wantID) || !strings.Contains(stderr, "--escrow-id "+wantID) {
		t.Fatalf("escrow id mismatch, want %s:\n%s", wantID, stderr)
	}
	pending := filepath.Join(dir, ".rail", "pending")
	envFile := filepath.Join(pending, wantID+".env")
	jsonFile := filepath.Join(pending, wantID+".json")
	if _, err := os.Stat(envFile); err != nil {
		t.Fatalf("missing pending envelope: %v", err)
	}
	meta := readJSONFile(t, jsonFile)
	if meta["escrow_id"] != wantID || meta["amount_minor"].(float64) != 600 || meta["resource_id"].(float64) != 1 {
		t.Fatalf("unexpected pending meta: %+v", meta)
	}
	if _, err := hex.DecodeString(strings.TrimSpace(string(mustRead(t, envFile)))); err != nil {
		t.Fatalf("pending envelope not hex: %v", err)
	}

	// Approve the single pending escrow.
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir, "--json")
	if code != exitOK {
		t.Fatalf("approve exit %d: %s %s", code, stdout, stderr)
	}
	var approved struct {
		Approved bool   `json:"approved"`
		Decision string `json:"decision"`
		EscrowID string `json:"escrow_id"`
		Sequence uint64 `json:"sequence"`
	}
	if err := json.Unmarshal([]byte(stdout), &approved); err != nil {
		t.Fatalf("approve json: %v: %q", err, stdout)
	}
	if !approved.Approved || approved.Decision != "ALLOW" || approved.EscrowID != wantID || approved.Sequence == 0 {
		t.Fatalf("unexpected approve output: %+v", approved)
	}
	entries, _ := os.ReadDir(pending)
	if len(entries) != 0 {
		t.Fatalf("pending files not removed after approval: %v", entries)
	}
	receipts := filepath.Join(dir, ".rail", "receipts")
	receiptFile := filepath.Join(receipts, "receipt.bin")
	entryFile := filepath.Join(receipts, "entry.bin")
	pubHex := strings.TrimSpace(string(mustRead(t, filepath.Join(receipts, "log.pub"))))
	escrowExtra := []string{}
	if mlRaw, merr := os.ReadFile(filepath.Join(receipts, "mldsa.pub")); merr == nil {
		escrowExtra = []string{"--mldsa-pub", strings.TrimSpace(string(mlRaw))}
	}
	escrowVerifyArgs := append([]string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--pretty"}, escrowExtra...)
	code, stdout, stderr = captureRun(t, escrowVerifyArgs...)
	if code != exitOK {
		t.Fatalf("verify approved receipt exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "RAIL RECEIPT VERIFIED") {
		t.Fatalf("unexpected verify output: %q", stdout)
	}

	// No pending escrow remains.
	code, _, stderr = captureRun(t, "approve", "--workspace", dir)
	if code != exitVerify {
		t.Fatalf("second approve exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stderr, "FILE_NOT_FOUND") {
		t.Fatalf("second approve stderr: %q", stderr)
	}
	code, _, stderr = captureRun(t, "approve", "--workspace", dir, "--escrow-id", "00000000000000000000000000000000")
	if code != exitVerify {
		t.Fatalf("unknown escrow approve exit %d, want %d", code, exitVerify)
	}
	if !strings.Contains(stderr, "FILE_NOT_FOUND") {
		t.Fatalf("unknown escrow stderr: %q", stderr)
	}
}

func TestExecSecretNeverLeaksToOutput(t *testing.T) {
	dir := t.TempDir()
	sentinel := "rail-secret-sentinel-do-not-print"
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte(sentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Header name rejected by the custodian: error must stay static.
	cfg := `{"secret_file":"secret.txt","header_name":"Bad Header","prefix":"Bearer ","hosts":["api.example.test"]}`
	if err := os.WriteFile(filepath.Join(dir, "ws.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "exec", "--config", filepath.Join(dir, "ws.json"), "--workload-id", "11111111111111111111111111111111", "--no-policy", "--", "true")
	if code != exitUsage {
		t.Fatalf("invalid header exec exit %d, want %d: %s %s", code, exitUsage, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, sentinel) {
		t.Fatalf("secret sentinel leaked into output: %q %q", stdout, stderr)
	}
	if !strings.Contains(stderr, "CUSTODIAN_DENIED") {
		t.Fatalf("expected custodian denial: %q", stderr)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
