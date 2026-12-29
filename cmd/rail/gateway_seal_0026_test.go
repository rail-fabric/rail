// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"rail/core"
)

func leasePolicy(leaseTTL int64, spend int64) string {
	return `policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
` + "lease_ttl = " + itoa64(leaseTTL) + `
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
` + "spend_limit_minor = " + itoa64(spend) + `
rate_limit = 100
escrow_threshold_minor = 500
require_escrow = false
label = "lease"
`
}

func writeWorkspaceConfigFile(t *testing.T, dir string, cfg *workspaceConfig) string {
	t.Helper()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rail.workspace.json")
	if werr := os.WriteFile(path, append(raw, '\n'), 0o644); werr != nil {
		t.Fatal(werr)
	}
	return path
}

func startServeRuntimeForTest(t *testing.T, dir string, cfg *workspaceConfig) (*httptest.Server, *serveRuntime, *core.MemoryStreamingSender) {
	t.Helper()
	rt, sender, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts, rt, sender
}

func healthStatus(t *testing.T, ts *httptest.Server) int {
	t.Helper()
	resp, err := ts.Client().Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

func TestServeLeaseInjectedClockHealthAndRecovery(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	var now atomic.Uint64
	now.Store(1000)
	oldClock := serveTickSource
	serveTickSource = core.FuncTick(func() uint64 { return now.Load() })
	defer func() { serveTickSource = oldClock }()

	ts, rt, sender := startServeRuntimeForTest(t, dir, cfg)
	if code := healthStatus(t, ts); code != http.StatusOK {
		t.Fatalf("initial health %d", code)
	}
	if code, ok := mvpMCPCall(t, ts, `"l1"`, `{"amount":60}`, "lease-1"); !ok {
		t.Fatalf("first call denied: %s", code)
	}
	if sender.Calls() != 1 {
		t.Fatalf("first call upstream %d", sender.Calls())
	}
	// Clock jump past lease_ttl: authority cannot authorize, readiness must be
	// non-200 while /healthz (process alive) stays 200.
	now.Store(1000 + 60001)
	if code := healthStatus(t, ts); code != http.StatusServiceUnavailable {
		t.Fatalf("lapsed readiness %d, want 503", code)
	}
	if resp, herr := ts.Client().Get(ts.URL + "/healthz"); herr != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("lapsed healthz %v %v", resp, herr)
	} else {
		resp.Body.Close()
	}
	if code, ok := mvpMCPCall(t, ts, `"l2"`, `{"amount":10}`, "lease-2"); ok || code != core.ErrLeaseExpired {
		t.Fatalf("lapsed MCP call: ok=%v code=%s", ok, code)
	}
	if sender.Calls() != 1 {
		t.Fatalf("lapsed call reached upstream: %d", sender.Calls())
	}
	// Recover the lapsed lease without restarting; spend/rate/fencing persist.
	if err := rt.renewLeaseOnce(); err != nil {
		t.Fatalf("recover lease: %v", err)
	}
	if code := healthStatus(t, ts); code != http.StatusOK {
		t.Fatalf("recovered health %d", code)
	}
	if code, ok := mvpMCPCall(t, ts, `"l3"`, `{"amount":50}`, "lease-3"); ok || code != core.ErrSpendLimitExceeded {
		t.Fatalf("spend after recovery: ok=%v code=%s", ok, code)
	}
	if code, ok := mvpMCPCall(t, ts, `"l4"`, `{"amount":40}`, "lease-4"); !ok {
		t.Fatalf("post-recovery allowed call denied: %s", code)
	}
	if sender.Calls() != 2 {
		t.Fatalf("post-recovery upstream calls %d", sender.Calls())
	}
	// Second lapse/recovery cycle.
	now.Store(now.Load() + 60001)
	if code := healthStatus(t, ts); code != http.StatusServiceUnavailable {
		t.Fatalf("second lapse health %d", code)
	}
	if err := rt.renewLeaseOnce(); err != nil {
		t.Fatalf("second recover: %v", err)
	}
	if code := healthStatus(t, ts); code != http.StatusOK {
		t.Fatalf("second recovered health %d", code)
	}
}

func TestServeLeaseConcurrentRequestsWithRenewal(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	var now atomic.Uint64
	now.Store(1000)
	oldClock := serveTickSource
	serveTickSource = core.FuncTick(func() uint64 { return now.Load() })
	defer func() { serveTickSource = oldClock }()

	ts, rt, sender := startServeRuntimeForTest(t, dir, cfg)
	stopRenew := make(chan struct{})
	var renewWG sync.WaitGroup
	renewWG.Add(1)
	go func() {
		defer renewWG.Done()
		for {
			select {
			case <-stopRenew:
				return
			default:
				_ = rt.renewLeaseOnce()
				time.Sleep(time.Millisecond)
			}
		}
	}()
	const workers = 20
	type res struct {
		ok   bool
		code string
	}
	out := make(chan res, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			body := `{"jsonrpc":"2.0","id":"lc` + itoa64(int64(i)) + `","method":"tools/call","params":{"name":"echo","arguments":{"amount":10}}}`
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
			if err != nil {
				out <- res{}
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "echo")
			req.Header.Set("MCP-Protocol-Version", core.MCPProtocolVersion)
			req.Header.Set("Idempotency-Key", "lease-concurrent-"+itoa64(int64(i)))
			resp, err := ts.Client().Do(req)
			if err != nil {
				out <- res{}
				return
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			var decoded map[string]any
			_ = json.Unmarshal(raw, &decoded)
			if _, ok := decoded["result"]; ok {
				out <- res{ok: true}
				return
			}
			code := ""
			if e, ok := decoded["error"].(map[string]any); ok {
				code, _ = e["data"].(string)
			}
			out <- res{code: code}
		}(i)
	}
	allowed, denied := 0, 0
	for i := 0; i < workers; i++ {
		r := <-out
		if r.ok {
			allowed++
		} else if r.code == core.ErrSpendLimitExceeded {
			denied++
		} else {
			t.Fatalf("unexpected concurrent lease result: %+v", r)
		}
	}
	close(stopRenew)
	renewWG.Wait()
	if allowed != 10 || denied != 10 || sender.Calls() != 10 {
		t.Fatalf("concurrent lease enforcement allowed=%d denied=%d upstream=%d", allowed, denied, sender.Calls())
	}
}

func TestServeLeaseRealTime65s(t *testing.T) {
	if testing.Short() {
		t.Skip("real-time 65s lease renewal test skipped in -short mode")
	}
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(5000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
		Amount: int64Ptr(0),
	})
	oldClock := serveTickSource
	serveTickSource = core.BootClock{}
	defer func() { serveTickSource = oldClock }()
	ts, _, sender := startServeRuntimeForTest(t, dir, cfg)
	time.Sleep(66 * time.Second)
	if code := healthStatus(t, ts); code != http.StatusOK {
		t.Fatalf("health after 66s renewal %d", code)
	}
	if code, ok := mvpMCPCall(t, ts, `"rt1"`, `{}`, "realtime-1"); !ok {
		t.Fatalf("MCP call after 66s denied: %s", code)
	}
	if sender.Calls() != 1 {
		t.Fatalf("real-time upstream calls %d", sender.Calls())
	}
}

func TestServeAuthorityRestartSpendPersistence(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	writeWorkspaceConfigFile(t, dir, cfg)
	oldClock := serveTickSource
	serveTickSource = core.BootClock{}
	defer func() { serveTickSource = oldClock }()

	ts1, rt1, _ := startServeRuntimeForTest(t, dir, cfg)
	if code, ok := mvpMCPCall(t, ts1, `"r1"`, `{"amount":60}`, "restart-1"); !ok {
		t.Fatalf("first runtime call denied: %s", code)
	}
	rt1.Close()
	ts1.Close()

	ts2, _, _ := startServeRuntimeForTest(t, dir, cfg)
	if code, ok := mvpMCPCall(t, ts2, `"r2"`, `{"amount":50}`, "restart-2"); ok || code != core.ErrSpendLimitExceeded {
		t.Fatalf("spend after restart: ok=%v code=%s", ok, code)
	}
	if code, ok := mvpMCPCall(t, ts2, `"r3"`, `{"amount":40}`, "restart-3"); !ok {
		t.Fatalf("remaining spend after restart denied: %s", code)
	}
}

func TestServeAuthorityCorruptStateFailsClosed(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	cfgPath := writeWorkspaceConfigFile(t, dir, cfg)
	receipts := filepath.Join(dir, ".rail", "receipts")
	if err := os.MkdirAll(receipts, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(receipts, "serve-auth.state")
	if err := os.WriteFile(statePath, []byte("corrupt-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServeRuntime(dir, cfg, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrAuthorityStateCorrupt {
		t.Fatalf("corrupt state runtime error: %v", err)
	}
	code := serve(context.Background(), []string{"--config", cfgPath})
	if code == exitOK {
		t.Fatal("serve exited 0 with corrupt authority state")
	}
	// Truncated state also fails closed.
	if err := os.WriteFile(statePath, []byte("RAILAST1\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServeRuntime(dir, cfg, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrAuthorityStateCorrupt {
		t.Fatalf("truncated state runtime error: %v", err)
	}
}

func TestServeAuthoritySubFloorLeaseTTLRejected(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(1000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	cfgPath := writeWorkspaceConfigFile(t, dir, cfg)
	if _, err := newServeRuntime(dir, cfg, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("sub-floor lease_ttl error: %v", err)
	}
	if code := serve(context.Background(), []string{"--config", cfgPath}); code == exitOK {
		t.Fatal("serve accepted sub-floor lease_ttl")
	}
}

func TestServeAuthorityKill9Helper(t *testing.T) {
	if os.Getenv("RAIL_KILL9_HELPER") != "1" {
		t.Skip("helper process only")
	}
	cfgPath := os.Getenv("RAIL_KILL9_CONFIG")
	addr := os.Getenv("RAIL_KILL9_LISTEN")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil {
		t.Fatal(cerr)
	}
	dir := filepath.Dir(cfgPath)
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, _ []byte) (core.UpstreamResponse, *core.Error) {
		return core.UpstreamResponse{Status: 201, Headers: []core.EgressHeader{{Name: "content-type", Value: "application/json"}}, Body: []byte(`{"ok":true}`)}, nil
	})
	rt, rerr := newServeRuntime(dir, cfg, sender, sender)
	if rerr != nil {
		t.Fatal(rerr)
	}
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, addr), rt: rt}
	ln, lerr := net.Listen("tcp", addr)
	if lerr != nil {
		t.Fatal(lerr)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	select {}
}

func TestServeAuthorityKill9Persistence(t *testing.T) {
	if os.Getenv("RAIL_KILL9_HELPER") == "1" {
		t.Skip("parent only")
	}
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	cfgPath := writeWorkspaceConfigFile(t, dir, cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeAuthorityKill9Helper$")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Env = append(os.Environ(), "RAIL_KILL9_HELPER=1", "RAIL_KILL9_CONFIG="+cfgPath, "RAIL_KILL9_LISTEN="+addr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	client := &http.Client{Timeout: 2 * time.Second}
	ready := false
	for i := 0; i < 200; i++ {
		resp, gerr := client.Get("http://" + addr + "/healthz")
		if gerr == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		t.Fatalf("kill9 helper not ready: %s", out.String())
	}
	status, decoded, raw := serveMCPRequest(t, client, "http://"+addr, `"k1"`, "echo", `{"amount":60}`, "kill9-1")
	if status != http.StatusOK || decoded == nil {
		_ = cmd.Process.Kill()
		t.Fatalf("kill9 pre-kill MCP call: %d %s", status, raw)
	}
	if _, ok := decoded["result"]; !ok {
		_ = cmd.Process.Kill()
		t.Fatalf("kill9 pre-kill call denied: %s", raw)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill -9 helper: %v", err)
	}
	_ = cmd.Wait()

	oldClock := serveTickSource
	serveTickSource = core.BootClock{}
	defer func() { serveTickSource = oldClock }()
	ts, _, _ := startServeRuntimeForTest(t, dir, cfg)
	if code, ok := mvpMCPCall(t, ts, `"k2"`, `{"amount":50}`, "kill9-2"); ok || code != core.ErrSpendLimitExceeded {
		t.Fatalf("spend after kill -9: ok=%v code=%s", ok, code)
	}
	if code, ok := mvpMCPCall(t, ts, `"k3"`, `{"amount":40}`, "kill9-3"); !ok {
		t.Fatalf("remaining spend after kill -9 denied: %s", code)
	}
}

func TestServeProxyExplicitIdempotencyAndSpendCharging(t *testing.T) {
	dir, cfg := mvpWorkspaceWithTool(t, leasePolicy(60000, 100), serveToolConfig{
		Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/echo",
	})
	oldClock := serveTickSource
	serveTickSource = core.BootClock{}
	defer func() { serveTickSource = oldClock }()
	ts, _, sender := startServeRuntimeForTest(t, dir, cfg)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustParseURL(t, ts.URL))}}
	do := func(body, idem string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	// No Idempotency-Key: every call executes and charges spend.
	if status, body := do(`{"amount":60}`, ""); status != http.StatusCreated {
		t.Fatalf("no-key first: %d %s", status, body)
	}
	if status, body := do(`{"amount":60}`, ""); status != http.StatusForbidden || !strings.Contains(body, core.ErrSpendLimitExceeded) {
		t.Fatalf("no-key second should charge spend again: %d %s", status, body)
	}
	// Explicit key deduplicates the same body and conflicts on body mismatch.
	if status, body := do(`{"amount":20}`, "proxy-explicit-1"); status != http.StatusCreated {
		t.Fatalf("key first: %d %s", status, body)
	}
	if status, body := do(`{"amount":20}`, "proxy-explicit-1"); status != http.StatusCreated {
		t.Fatalf("key replay: %d %s", status, body)
	}
	if status, body := do(`{"amount":30}`, "proxy-explicit-1"); status != http.StatusForbidden || !strings.Contains(body, core.ErrIdempotencyConflict) {
		t.Fatalf("key conflict: %d %s", status, body)
	}
	if status, body := do(`{"amount":10}`, "proxy-explicit-2"); status != http.StatusCreated {
		t.Fatalf("remaining spend: %d %s", status, body)
	}
	if status, body := do(`{"amount":20}`, "proxy-explicit-3"); status != http.StatusForbidden || !strings.Contains(body, core.ErrSpendLimitExceeded) {
		t.Fatalf("spend limit after explicit keys: %d %s", status, body)
	}
	if sender.Calls() != 3 {
		t.Fatalf("upstream calls = %d, want 3", sender.Calls())
	}
}

func TestExecVerifyHintUsesMldsaPubFile(t *testing.T) {
	dir := initAuditWorkspace(t, "")
	cfgPath := filepath.Join(dir, "rail.workspace.json")
	code, stdout, stderr := captureRun(t, "exec", "--config", cfgPath, "--", "echo", "HINT_CHILD")
	if code != exitOK || !strings.Contains(stdout, "HINT_CHILD") {
		t.Fatalf("exec exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "--mldsa-pub-file ") || !strings.Contains(stderr, "mldsa.pub") || strings.Contains(stderr, "$(cat") {
		t.Fatalf("verify hint does not use --mldsa-pub-file: %q", stderr)
	}
	if !strings.Contains(stderr, "--pub-file ") || !strings.Contains(stderr, "log.pub") {
		t.Fatalf("verify hint does not use --pub-file: %q", stderr)
	}
}
