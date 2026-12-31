// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const audit0019Policy = `policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
spend_limit_minor = 150
rate_limit = 100
escrow_threshold_minor = 500
require_escrow = false
label = "audit"
`

func initAuditWorkspace(t *testing.T, toml string) string {
	t.Helper()
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, stdout, stderr := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	if toml != "" {
		if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte(toml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestAudit0019DurableSpendLimitAndReplayAcrossInvocations(t *testing.T) {
	dir := initAuditWorkspace(t, audit0019Policy)
	cfgPath := filepath.Join(dir, "rail.workspace.json")

	// First launch of 100 succeeds and persists state in .rail/cli.wal.
	code, stdout, stderr := captureRun(t, "exec", "--config", cfgPath, "--amount", "100", "--", "echo", "FIRST_CHILD")
	if code != exitOK || !strings.Contains(stdout, "FIRST_CHILD") {
		t.Fatalf("first exec exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	walPath := filepath.Join(dir, ".rail", "cli.wal")
	if fi, err := os.Stat(walPath); err != nil || fi.Size() == 0 {
		t.Fatalf("cli.wal missing or empty: %v", err)
	}

	// Replaying the identical launch is refused before the child starts.
	code, stdout, stderr = captureRun(t, "exec", "--config", cfgPath, "--amount", "100", "--", "echo", "REPLAY_CHILD")
	if code != exitVerify {
		t.Fatalf("replay exec exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	if strings.Contains(stdout, "REPLAY_CHILD") || !strings.Contains(stderr, "REPLAY_DETECTED") {
		t.Fatalf("replay was not refused: stdout=%q stderr=%q", stdout, stderr)
	}

	// A new idempotency key with amount 100 exceeds spend_limit_minor 150
	// cumulatively across processes, so it is denied and the child never runs.
	key2 := strings.Repeat("ab", 16)
	code, stdout, stderr = captureRun(t, "exec", "--config", cfgPath, "--amount", "100", "--idempotency-key", key2, "--", "echo", "OVER_LIMIT")
	if code != exitVerify {
		t.Fatalf("over-limit exec exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	if strings.Contains(stdout, "OVER_LIMIT") {
		t.Fatalf("child ran despite spend limit: %q", stdout)
	}
}

func TestAudit0019EscrowApproveExecutesHeldChildOnce(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	cfgPath := filepath.Join(dir, "rail.workspace.json")

	code, stdout, stderr := captureRun(t, "exec", "--config", cfgPath, "--amount", "600", "--", "echo", "HELD_CHILD_RAN")
	if code != exitVerify {
		t.Fatalf("escrow hold exit %d, want %d: %s %s", code, exitVerify, stdout, stderr)
	}
	if strings.Contains(stdout, "HELD_CHILD_RAN") {
		t.Fatalf("escrow child ran before approval: %q", stdout)
	}
	pending, err := os.ReadDir(filepath.Join(dir, ".rail", "pending"))
	if err != nil {
		t.Fatal(err)
	}
	var escrowID string
	for _, e := range pending {
		if strings.HasSuffix(e.Name(), ".json") {
			escrowID = strings.TrimSuffix(e.Name(), ".json")
			raw, rerr := os.ReadFile(filepath.Join(dir, ".rail", "pending", e.Name()))
			if rerr != nil {
				t.Fatal(rerr)
			}
			var meta struct {
				Command []string `json:"command"`
			}
			if jerr := json.Unmarshal(raw, &meta); jerr != nil {
				t.Fatalf("pending meta: %v", jerr)
			}
			if len(meta.Command) != 2 || meta.Command[0] != "echo" || meta.Command[1] != "HELD_CHILD_RAN" {
				t.Fatalf("held command not persisted: %+v", meta.Command)
			}
		}
	}
	if escrowID == "" {
		t.Fatal("no pending escrow metadata written")
	}

	// Approval releases the escrow and executes the held child exactly once.
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir)
	if code != exitOK || !strings.Contains(stdout, "HELD_CHILD_RAN") {
		t.Fatalf("approve exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Second approval fails closed; the held child does not run again.
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir, "--escrow-id", escrowID)
	if code != exitVerify || strings.Contains(stdout, "HELD_CHILD_RAN") {
		t.Fatalf("second approve exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Replaying the original escrow launch after release is refused.
	code, stdout, stderr = captureRun(t, "exec", "--config", cfgPath, "--amount", "600", "--", "echo", "HELD_CHILD_RAN")
	if code != exitVerify || strings.Contains(stdout, "HELD_CHILD_RAN") || !strings.Contains(stderr, "REPLAY_DETECTED") {
		t.Fatalf("post-release replay exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// A second escrow approved with --no-exec writes a receipt but never runs
	// the held command.
	key3 := strings.Repeat("cd", 16)
	code, _, stderr = captureRun(t, "exec", "--config", cfgPath, "--amount", "600", "--idempotency-key", key3, "--", "echo", "NO_EXEC_CHILD")
	if code != exitVerify {
		t.Fatalf("second escrow hold exit %d: %s", code, stderr)
	}
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir, "--escrow-id", key3, "--no-exec", "--json")
	if code != exitOK || strings.Contains(stdout, "NO_EXEC_CHILD") || strings.Contains(stdout, `"executed":true`) {
		t.Fatalf("approve --no-exec exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestAudit0019Policy2CompileCheckExplain(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	var b strings.Builder
	b.WriteString("policy_epoch = 1\nauthority_epoch = 1\nmin_policy_epoch = 1\n")
	b.WriteString("lease_ttl = 5000\nmax_escrow_ticks = 900000\n")
	b.WriteString("default_allowed_ops = [\"read\", \"authorize_mutation\", \"escrow_release\"]\n\n")
	for i := 1; i <= 65; i++ {
		fmt.Fprintf(&b, "[[rules]]\nresource_id = %d\n", i)
		b.WriteString("ops = [\"read\", \"authorize_mutation\", \"escrow_release\"]\n")
		fmt.Fprintf(&b, "max_amount_minor = %d\nspend_limit_minor = 100000\nrate_limit = 100\n", 1000+i)
		b.WriteString("escrow_threshold_minor = 500\nrequire_escrow = false\n")
		fmt.Fprintf(&b, "label = \"r%d\"\n\n", i)
	}
	tomlPath := filepath.Join(dir, "rail.toml")
	if err := os.WriteFile(tomlPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "policy.bin")
	code, stdout, stderr := captureRun(t, "policy", "compile", "--file", tomlPath, "--out", binPath)
	if code != exitOK {
		t.Fatalf("compile exit %d: %s %s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 8 || string(raw[:8]) != "RAILPOL2" {
		t.Fatalf("compiled policy is not RAILPOL2: % x", raw[:8])
	}
	code, stdout, stderr = captureRun(t, "policy", "check", "--file", binPath, "--json")
	if code != exitOK || !strings.Contains(stdout, `"rule_count":65`) || !strings.Contains(stdout, `"source_kind":"binary"`) {
		t.Fatalf("policy check exit %d: %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = captureRun(t, "policy", "explain", "--file", binPath, "--resource", "65", "--op", "authorize_mutation", "--amount", "100", "--json")
	if code != exitOK || !strings.Contains(stdout, `"resource_id":65`) || !strings.Contains(stdout, `"max_amount_minor":1065`) {
		t.Fatalf("policy explain RAILPOL2 exit %d: %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = captureRun(t, "policy", "explain", "--file", tomlPath, "--pretty")
	if code != exitOK || !strings.Contains(stdout, "rule_count       65") || !strings.Contains(stdout, "label=r65") {
		t.Fatalf("policy explain source 65 rules exit %d: %s %s", code, stdout, stderr)
	}
}

func TestAudit0019ExternalIsolationIsHonest(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	cfgPath := filepath.Join(dir, "rail.workspace.json")

	code, stdout, stderr := captureRun(t, "selftest", "--external-isolation", "--require-i1", "--json")
	if code != exitUnsupported {
		t.Fatalf("selftest --require-i1 exit %d, want %d: %s %s", code, exitUnsupported, stdout, stderr)
	}
	var out selftestOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("selftest json: %v: %q", err, stdout)
	}
	if out.I1Enforced || out.ExternalIsolationVerified || !out.I1SelfDeclared || out.Passed {
		t.Fatalf("self-declared isolation reported as enforced: %+v", out)
	}

	code, stdout, stderr = captureRun(t, "selftest", "--external-isolation", "--json")
	if code != exitOK {
		t.Fatalf("selftest without require-i1 exit %d: %s %s", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("selftest json: %v: %q", err, stdout)
	}
	if out.I1Enforced || out.ExternalIsolationVerified || !out.I1SelfDeclared {
		t.Fatalf("self-declared isolation not flagged: %+v", out)
	}

	code, stdout, stderr = captureRun(t, "exec", "--config", cfgPath, "--external-isolation", "--require-i1", "--", "echo", "MUST_NOT_RUN")
	if code != exitUnsupported || strings.Contains(stdout, "MUST_NOT_RUN") {
		t.Fatalf("exec --require-i1 exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Starter workspace receipt still verifies offline after durable CLI state.
	code, stdout, stderr = captureRun(t, "exec", "--config", cfgPath, "--", "echo", "I1_CHILD")
	if code != exitOK || !strings.Contains(stdout, "I1_CHILD") {
		t.Fatalf("exec exit %d: %s %s", code, stdout, stderr)
	}
	pub, err := os.ReadFile(filepath.Join(dir, ".rail", "receipts", "log.pub"))
	if err != nil {
		t.Fatal(err)
	}
	mpub, err := os.ReadFile(filepath.Join(dir, ".rail", "receipts", "mldsa.pub"))
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureRun(t, "verify", "receipt",
		"--receipt", filepath.Join(dir, ".rail", "receipts", "receipt.bin"),
		"--entry", filepath.Join(dir, ".rail", "receipts", "entry.bin"),
		"--pub", strings.TrimSpace(string(pub)),
		"--mldsa-pub", strings.TrimSpace(string(mpub)), "--json")
	if code != exitOK {
		t.Fatalf("verify receipt exit %d: %s %s", code, stdout, stderr)
	}
}

func TestAudit0019EscrowKeyHexIsStable(t *testing.T) {
	// Guard that the default launch idempotency key is derived deterministically
	// from workload/resource/amount so replay detection is stable across builds.
	var wl [16]byte
	for i := range wl {
		wl[i] = byte(i + 1)
	}
	k1 := deriveLaunchIdempotency(wl, 1, 100)
	k2 := deriveLaunchIdempotency(wl, 1, 100)
	k3 := deriveLaunchIdempotency(wl, 1, 101)
	if k1 != k2 || k1 == k3 {
		t.Fatalf("idempotency derivation not stable: %s %s %s", hex.EncodeToString(k1[:]), hex.EncodeToString(k2[:]), hex.EncodeToString(k3[:]))
	}
}
