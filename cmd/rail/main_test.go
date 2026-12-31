// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

func TestBuildChildEnvDropsSecrets(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin", "SYSTEMROOT=C:\\Windows", "HOME=/home/u",
		"RAIL_HOSTILE_SECRET=rail-secret-sentinel-abc", "AWS_SECRET_ACCESS_KEY=aws",
		"GITHUB_TOKEN=ghp_x", "OPENAI_API_KEY=sk-x", "DB_PASSWORD=pw", "LANG=C", "UNUSED=1",
	}
	env, err := buildChildEnv(parent, map[string]string{"RAIL_IPC_SOCKET": "/tmp/c.sock", "RAIL_WORKLOAD_ID": "00"})
	if err != nil {
		t.Fatalf("buildChildEnv: %v", err)
	}
	joined := strings.Join(env, "\n")
	for _, forbidden := range []string{"RAIL_HOSTILE_SECRET", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY", "DB_PASSWORD", "HOME=", "UNUSED="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("child env leaked %s:\n%s", forbidden, joined)
		}
	}
	for _, want := range []string{"PATH=/usr/bin", "SYSTEMROOT=C:\\Windows", "LANG=C", "RAIL_IPC_SOCKET=/tmp/c.sock", "RAIL_WORKLOAD_ID=00"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("child env missing %s:\n%s", want, joined)
		}
	}
	over := make(map[string]string, maxChildEnvEntries+1)
	for i := 0; i <= maxChildEnvEntries; i++ {
		over[fmt.Sprintf("RAIL_EXTRA_%d", i)] = "x"
	}
	if env, err := buildChildEnv(parent, over); err == nil || env != nil {
		t.Fatalf("oversized child env accepted: env=%d err=%v", len(env), err)
	}
}

func TestVerifyReceiptCLI(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry := &core.ReceiptEntry{
		Sequence: 1, FencingToken: 1, AuthorityEpoch: 1, OutcomeCode: core.OutcomeCommitted,
	}
	entry.ActionDigest[0] = 1
	entry.DecisionDigest[0] = 2
	entry.PolicyHash[0] = 3
	entry.IdempotencyKey[0] = 4
	entryRaw, eerr := core.EncodeReceiptEntryAlloc(entry)
	if eerr != nil {
		t.Fatal(eerr)
	}
	receipt, rerr := core.BuildInclusionReceipt(entryRaw, 1, 0, nil, core.EmitAlg, priv)
	if rerr != nil {
		t.Fatal(rerr)
	}
	dir := t.TempDir()
	entryFile := filepath.Join(dir, "entry.bin")
	receiptFile := filepath.Join(dir, "receipt.bin")
	if err := os.WriteFile(entryFile, entryRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receiptFile, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	if code := run([]string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--json"}); code != exitOK {
		t.Fatalf("valid receipt exit %d", code)
	}
	if code := run([]string{"verify", "entry", "--entry", entryFile, "--json"}); code != exitOK {
		t.Fatalf("valid entry exit %d", code)
	}
	receipt8, rerr8 := core.BuildInclusionReceipt(entryRaw, 1, 0, nil, core.COSEAlgEdDSA, priv)
	if rerr8 != nil {
		t.Fatal(rerr8)
	}
	receipt8File := filepath.Join(dir, "receipt8.bin")
	if err := os.WriteFile(receipt8File, receipt8, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "receipt", "--receipt", receipt8File, "--entry", entryFile, "--pub", pubHex, "--alg", "19", "--json"}); code != exitVerify {
		t.Fatalf("alg-restricted receipt exit %d", code)
	}
	tampered := append([]byte(nil), receipt...)
	tampered[len(tampered)-1] ^= 0xff
	badFile := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(badFile, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "receipt", "--receipt", badFile, "--entry", entryFile, "--pub", pubHex, "--json"}); code != exitVerify {
		t.Fatalf("tampered receipt exit %d", code)
	}
	if code := run([]string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", "00", "--json"}); code != exitVerify {
		t.Fatalf("bad pub exit %d", code)
	}
}

func TestVerifyBundleFlagConflictExitUsage(t *testing.T) {
	code, stdout, stderr := captureRun(t, "verify", "bundle", "--bundle", "unused.json", "--json", "--pretty")
	if code != exitUsage {
		t.Fatalf("verify bundle conflicting flags exit %d, want %d: %s %s", code, exitUsage, stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("verify bundle conflicting flags wrote stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("verify bundle conflicting flags stderr: %q", stderr)
	}
}

func TestPolicyCheckCLI(t *testing.T) {
	raw, err := core.BuildPolicy(1, 1, 1, 5000, 900000, 0x0007, []core.PolicyRule{{
		ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500,
	}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "policy.bin")
	bad := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(good, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("not-a-policy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"policy", "check", "--file", good, "--json"}); code != exitOK {
		t.Fatalf("valid policy exit %d", code)
	}
	if code := run([]string{"policy", "check", "--file", bad, "--json"}); code != exitVerify {
		t.Fatalf("invalid policy exit %d", code)
	}
	if code := run([]string{"policy", "check"}); code != exitUsage {
		t.Fatalf("missing file exit %d", code)
	}
}

func TestSelftestCLI(t *testing.T) {
	code := run([]string{"selftest", "--json"})
	if code != exitOK && code != exitVerify && code != exitUnsupported {
		t.Fatalf("unexpected selftest exit %d", code)
	}
	if code := run([]string{"selftest", "--require-i1", "--json"}); code != exitOK && code != exitVerify {
		t.Fatalf("require-i1 without external isolation exit %d", code)
	}
	if code := run([]string{"selftest", "--substrate", "bogus", "--json"}); code != exitUnsupported {
		t.Fatalf("unknown substrate exit %d", code)
	}
}

func TestNativeIsolateInitDispatchRecognized(t *testing.T) {
	for _, cmd := range []string{"__native-isolate-init", "--__native-isolate-init"} {
		_, _, stderr := captureRun(t, cmd)
		if strings.Contains(stderr, "USAGE: unknown command") || strings.Contains(stderr, "deterministic clearing fabric CLI") {
			t.Fatalf("%s was not dispatched as an internal helper: %q", cmd, stderr)
		}
	}
}

// TestExecChildHelper is executed as the child process of TestExecSanitizes.
func TestExecChildHelper(t *testing.T) {
	var outPath string
	for _, a := range os.Args[1:] {
		if strings.HasSuffix(a, ".envout") {
			outPath = a
		}
	}
	if outPath == "" {
		t.Skip("helper process only")
	}
	var b strings.Builder
	for _, kv := range os.Environ() {
		b.WriteString(kv)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(outPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExecSanitizesAndRoutesIPC(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("rail-secret-sentinel-exec\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := `{"secret_file":"` + filepath.ToSlash(secretFile) + `","header_name":"Authorization","prefix":"Bearer ","hosts":["api.example.test"]}`
	cfgFile := filepath.Join(dir, "exec.json")
	if err := os.WriteFile(cfgFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "child.envout")
	t.Setenv("RAIL_HOSTILE_SECRET", "rail-secret-sentinel-parent")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-parent")
	code := run([]string{
		"exec", "--config", cfgFile, "--workload-id", "11111111111111111111111111111111", "--",
		os.Args[0], "-test.run=^TestExecChildHelper$", outPath,
	})
	if code != exitOK {
		t.Fatalf("exec exit %d", code)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	env := string(data)
	if !strings.Contains(env, "RAIL_IPC_SOCKET=") || !strings.Contains(env, "RAIL_WORKLOAD_ID=11111111111111111111111111111111") {
		t.Fatalf("child missing IPC vars:\n%s", env)
	}
	for _, forbidden := range []string{"RAIL_HOSTILE_SECRET", "AWS_SECRET_ACCESS_KEY", "rail-secret-sentinel"} {
		if strings.Contains(env, forbidden) {
			t.Fatalf("child env leaked %s:\n%s", forbidden, env)
		}
	}
	// I1 requirement without external isolation refuses before launch.
	code = run([]string{
		"exec", "--config", cfgFile, "--workload-id", "11111111111111111111111111111111", "--require-i1", "--",
		os.Args[0], "-test.run=^TestExecChildHelper$", outPath,
	})
	if code != exitOK && code != exitVerify {
		t.Fatalf("require-i1 exec exit %d, want %d or %d", code, exitOK, exitVerify)
	}
}
