// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/core"
)

func mvpPolicy(maxAmount, spend, rate, escrow int64) string {
	return `policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
` + "max_amount_minor = " + itoa64(maxAmount) + `
` + "spend_limit_minor = " + itoa64(spend) + `
` + "rate_limit = " + itoa64(rate) + `
` + "escrow_threshold_minor = " + itoa64(escrow) + `
require_escrow = false
label = "mvp"
`
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func mvpWorkspaceWithTool(t *testing.T, toml string, tool serveToolConfig) (string, *workspaceConfig) {
	t.Helper()
	dir := initAuditWorkspace(t, toml)
	cfg, cerr := loadWorkspaceConfig(filepath.Join(dir, "rail.workspace.json"))
	if cerr != nil {
		t.Fatal(cerr)
	}
	cfg.Hosts = []string{"api.example.test"}
	cfg.ServeTools = []serveToolConfig{tool}
	return dir, cfg
}

func mvpMCPServer(t *testing.T, dir string, cfg *workspaceConfig) (*httptest.Server, *core.MemoryStreamingSender) {
	t.Helper()
	rt, sender, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts, sender
}

func mvpMCPCall(t *testing.T, ts *httptest.Server, id, args, idem string) (string, bool) {
	t.Helper()
	status, decoded, raw := serveMCPRequest(t, ts.Client(), ts.URL, id, "echo", args, idem)
	if status != http.StatusOK || decoded == nil {
		return "", false
	}
	if _, ok := decoded["result"]; ok {
		return "", true
	}
	errObj, _ := decoded["error"].(map[string]any)
	data, _ := errObj["data"].(string)
	if data == "" {
		t.Fatalf("MCP call %s failed without data: %s", id, raw)
	}
	return data, false
}

func TestMVP0023MCPAmountSpendRateAndEscrowEnforcement(t *testing.T) {
	t.Run("missing and invalid amounts fail closed under limits", func(t *testing.T) {
		dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(1000, 150, 100, 500), serveToolConfig{
			Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
		})
		ts, sender := mvpMCPServer(t, dir, cfg)
		if code, ok := mvpMCPCall(t, ts, `"m1"`, `{"query":"hello"}`, "idem-missing"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("missing amount: ok=%v code=%s", ok, code)
		}
		if code, ok := mvpMCPCall(t, ts, `"m2"`, `{"amount":1001}`, "idem-max"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("over max amount: ok=%v code=%s", ok, code)
		}
		if code, ok := mvpMCPCall(t, ts, `"m3"`, `{"amount":"100"}`, "idem-str"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("string amount: ok=%v code=%s", ok, code)
		}
		if code, ok := mvpMCPCall(t, ts, `"m4"`, `{"amount":10,"amount_minor":11}`, "idem-disagree"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("disagreeing amounts: ok=%v code=%s", ok, code)
		}
		if _, ok := mvpMCPCall(t, ts, `"m5"`, `{"amount_minor":100}`, "idem-ok"); !ok {
			t.Fatal("valid amount_minor should be allowed")
		}
		if code, ok := mvpMCPCall(t, ts, `"m6"`, `{"amount":60}`, "idem-spend"); ok || code != core.ErrSpendLimitExceeded {
			t.Fatalf("cumulative spend: ok=%v code=%s", ok, code)
		}
		if sender.Calls() != 1 {
			t.Fatalf("denied calls reached upstream: %d", sender.Calls())
		}
	})
	t.Run("rate limit is enforced across MCP calls", func(t *testing.T) {
		dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(100000, 100000, 2, 500), serveToolConfig{
			Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
		})
		ts, sender := mvpMCPServer(t, dir, cfg)
		for i, id := range []string{`"r1"`, `"r2"`} {
			if code, ok := mvpMCPCall(t, ts, id, `{"amount":10}`, "idem-rate-"+itoa64(int64(i))); !ok {
				t.Fatalf("rate call %d denied: %s", i, code)
			}
		}
		if code, ok := mvpMCPCall(t, ts, `"r3"`, `{"amount":10}`, "idem-rate-2"); ok || code != core.ErrRateLimitExceeded {
			t.Fatalf("third rate call: ok=%v code=%s", ok, code)
		}
		if sender.Calls() != 2 {
			t.Fatalf("rate denied call reached upstream: %d", sender.Calls())
		}
	})
	t.Run("escrow threshold denies without approval", func(t *testing.T) {
		dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(1000, 100000, 100, 500), serveToolConfig{
			Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
		})
		ts, sender := mvpMCPServer(t, dir, cfg)
		if code, ok := mvpMCPCall(t, ts, `"e1"`, `{"amount":600}`, "idem-escrow"); ok || code != core.ErrEscrowRequired {
			t.Fatalf("escrow threshold: ok=%v code=%s", ok, code)
		}
		if _, ok := mvpMCPCall(t, ts, `"e2"`, `{"amount":499}`, "idem-under"); !ok {
			t.Fatal("amount below threshold should be allowed")
		}
		if sender.Calls() != 1 {
			t.Fatalf("escrow-denied call reached upstream: %d", sender.Calls())
		}
	})
	t.Run("explicit amount_field binding", func(t *testing.T) {
		dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(100000, 10000, 100, 500), serveToolConfig{
			Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
			AmountField: "cost",
		})
		ts, _ := mvpMCPServer(t, dir, cfg)
		if code, ok := mvpMCPCall(t, ts, `"f1"`, `{"query":"x"}`, "idem-field-missing"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("missing amount_field: ok=%v code=%s", ok, code)
		}
		if code, ok := mvpMCPCall(t, ts, `"f2"`, `{"cost":1.5}`, "idem-field-float"); ok || code != core.ErrAmountInvalid {
			t.Fatalf("float amount_field: ok=%v code=%s", ok, code)
		}
		if _, ok := mvpMCPCall(t, ts, `"f3"`, `{"cost":10}`, "idem-field-ok"); !ok {
			t.Fatal("valid amount_field should be allowed")
		}
	})
}

func TestMVP0023ProxyAmountEscrowEnforcement(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(1000, 100000, 100, 500), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	rt, sender, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustParseURL(t, ts.URL))}}
	do := func(body string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	if status, body := do(`{"amount":1001}`); status != http.StatusForbidden || !strings.Contains(body, core.ErrAmountInvalid) {
		t.Fatalf("proxy over max: %d %s", status, body)
	}
	if status, body := do(`{"amount":600}`); status != http.StatusForbidden || !strings.Contains(body, core.ErrEscrowRequired) {
		t.Fatalf("proxy escrow: %d %s", status, body)
	}
	if status, body := do(`{"amount":10}`); status != http.StatusCreated {
		t.Fatalf("proxy allowed amount: %d %s", status, body)
	}
	if sender.Calls() != 1 {
		t.Fatalf("denied proxy calls reached upstream: %d", sender.Calls())
	}
}

func TestMVP0023SignedPendingEscrowTamperRejected(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	code, stdout, stderr := captureRun(t, "exec", "--config", cfgPath, "--amount", "600", "--", "echo", "HELD_TAMPER")
	if code != exitVerify || strings.Contains(stdout, "HELD_TAMPER") {
		t.Fatalf("escrow hold exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	pendingDir := filepath.Join(dir, ".rail", "pending")
	entries, err := os.ReadDir(pendingDir)
	if err != nil {
		t.Fatal(err)
	}
	var metaFile string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			metaFile = filepath.Join(pendingDir, e.Name())
		}
	}
	if metaFile == "" {
		t.Fatal("pending metadata missing")
	}
	raw, err := os.ReadFile(metaFile)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta["signature"] == "" || meta["signer"] == "" || meta["working_dir_sha256"] == "" || meta["working_dir"] == "" {
		t.Fatalf("pending metadata not signed/bound: %+v", meta)
	}
	cmd, _ := meta["command"].([]any)
	if len(cmd) != 2 {
		t.Fatalf("pending command: %+v", meta["command"])
	}
	cmd[1] = "EVIL_TAMPER"
	meta["command"] = cmd
	tampered, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(metaFile, append(tampered, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureRun(t, "approve", "--workspace", dir, "--json")
	if code != exitVerify || !strings.Contains(stderr, core.ErrEscrowInvalid) || strings.Contains(stdout, "EVIL_TAMPER") {
		t.Fatalf("tampered approve exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestMVP0023LoopbackProofBundleVerification(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	cfg.AllowPrivateHosts = true
	cfg.Hosts = []string{"127.0.0.1"}
	cfg.ServeTools = []serveToolConfig{{
		Name: "echo", ResourceID: 1, Host: "127.0.0.1", Port: 8080, Method: "POST", Path: "/v1/echo", Amount: int64Ptr(0),
	}}
	rt, _, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	if code, ok := mvpMCPCall(t, ts, `"lp1"`, `{"query":"local"}`, "idem-loopback"); !ok {
		t.Fatalf("loopback MCP call denied: %s", code)
	}
	proofRaw, perr := rt.exportProof(1)
	if perr != nil {
		t.Fatal(perr)
	}
	var doc map[string]any
	if err := json.Unmarshal(proofRaw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["allow_private_hosts"] != true {
		t.Fatalf("proof bundle missing allow_private_hosts: %s", proofRaw[:min(len(proofRaw), 300)])
	}
	pub := rt.log.LogPublicKey()
	if _, err := core.VerifyProofBundle(proofRaw, core.ProofBundleVerifyOptions{PinnedLogPub: pub}); err == nil {
		t.Fatal("loopback proof accepted without verifier opt-in")
	}
	if res, err := core.VerifyProofBundle(proofRaw, core.ProofBundleVerifyOptions{PinnedLogPub: pub, AllowPrivateHosts: true}); err != nil || !res.Verified {
		t.Fatalf("loopback proof with opt-in: %+v %v", res, err)
	}
	proofFile := filepath.Join(t.TempDir(), "loopback-proof.json")
	if err := os.WriteFile(proofFile, proofRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	if code, _, _ := captureRun(t, "verify", "bundle", "--bundle", proofFile, "--pub", pubHex, "--json"); code != exitVerify {
		t.Fatalf("verify bundle without --allow-private-hosts exit %d", code)
	}
	if code, stdout, stderr := captureRun(t, "verify", "bundle", "--bundle", proofFile, "--pub", pubHex, "--allow-private-hosts", "--json"); code != exitOK {
		t.Fatalf("verify bundle with --allow-private-hosts exit %d: %s %s", code, stdout, stderr)
	}
}

func TestMVP0023PolicyHashCompileServeParity(t *testing.T) {
	cases := []struct {
		name string
		toml string
	}{
		{"single-rule", initStarterTOML},
		{"multi-rule", `policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 100
escrow_threshold_minor = 500
require_escrow = false
label = "one"

[[rules]]
resource_id = 2
ops = ["read", "authorize_mutation"]
max_amount_minor = 2000
spend_limit_minor = 9000
rate_limit = 50
escrow_threshold_minor = 1000
require_escrow = false
label = "two"
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := initAuditWorkspace(t, tc.toml)
			tomlPath := filepath.Join(dir, "rail.toml")
			binPath := filepath.Join(dir, "policy.bin")
			code, stdout, stderr := captureRun(t, "policy", "compile", "--file", tomlPath, "--out", binPath, "--json")
			if code != exitOK {
				t.Fatalf("compile exit %d: %s %s", code, stdout, stderr)
			}
			var compiled struct {
				PolicyHash string `json:"policy_hash"`
				RuleCount  int    `json:"rule_count"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &compiled); err != nil {
				t.Fatalf("compile JSON: %v (%s)", err, stdout)
			}
			raw, err := os.ReadFile(binPath)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) < 8 || string(raw[:8]) != "RAILPOL2" {
				t.Fatalf("compiled policy is not RAILPOL2: %x", raw[:8])
			}
			cfg, cerr := loadWorkspaceConfig(filepath.Join(dir, "rail.workspace.json"))
			if cerr != nil {
				t.Fatal(cerr)
			}
			rt, rerr := newServeRuntime(dir, cfg, core.NewMemoryStreamingSender(nil), nil)
			if rerr != nil {
				t.Fatalf("serve runtime: %v", rerr)
			}
			defer rt.Close()
			if got := hex.EncodeToString(rt.policyHash[:]); got != compiled.PolicyHash {
				t.Fatalf("serve policy hash %s != compile policy hash %s", got, compiled.PolicyHash)
			}
		})
	}
}

func TestMVP0023VerifyEntryIsStructuralOnly(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	if code, _, stderr := captureRun(t, "exec", "--config", cfgPath, "--", "echo", "ENTRY_STRUCTURAL"); code != exitOK {
		t.Fatalf("exec failed: %s", stderr)
	}
	entryFile := filepath.Join(dir, ".rail", "receipts", "entry.bin")
	code, stdout, stderr := captureRun(t, "verify", "entry", "--entry", entryFile)
	if code != exitOK || !strings.Contains(stdout, "structural canonical-CBOR decode only") || !strings.Contains(stdout, "no signature verification") {
		t.Fatalf("verify entry exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestMVP0023ConcurrentMCPEnforcement(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, mvpPolicy(100000, 100, 100, 500), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	ts, sender := mvpMCPServer(t, dir, cfg)
	const workers = 20
	type result struct {
		ok   bool
		code string
	}
	results := make(chan result, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			body := `{"jsonrpc":"2.0","id":"c` + itoa64(int64(i)) + `","method":"tools/call","params":{"name":"echo","arguments":{"amount":10}}}`
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
			if err != nil {
				results <- result{}
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "echo")
			req.Header.Set("MCP-Protocol-Version", core.MCPProtocolVersion)
			req.Header.Set("Idempotency-Key", "concurrent-"+itoa64(int64(i)))
			resp, err := ts.Client().Do(req)
			if err != nil {
				results <- result{}
				return
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			var decoded map[string]any
			_ = json.Unmarshal(raw, &decoded)
			if _, ok := decoded["result"]; ok {
				results <- result{ok: true}
				return
			}
			code := ""
			if e, ok := decoded["error"].(map[string]any); ok {
				code, _ = e["data"].(string)
			}
			results <- result{code: code}
		}(i)
	}
	allowed, spendDenied := 0, 0
	for i := 0; i < workers; i++ {
		r := <-results
		if r.ok {
			allowed++
		} else if r.code == core.ErrSpendLimitExceeded {
			spendDenied++
		} else {
			t.Fatalf("unexpected concurrent result: %+v", r)
		}
	}
	if allowed != 10 || spendDenied != 10 || sender.Calls() != 10 {
		t.Fatalf("concurrent spend enforcement allowed=%d denied=%d upstream=%d", allowed, spendDenied, sender.Calls())
	}
}
