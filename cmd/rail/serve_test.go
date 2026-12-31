// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func serveTestWorkspace(t testing.TB, addr string) (string, *workspaceConfig) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte(initStarterTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rail.secret"), []byte("rail-serve-secret-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wl [16]byte
	for i := range wl {
		wl[i] = byte(0x41 + i)
	}
	cfg := &workspaceConfig{
		Version: 1, WorkloadID: hex.EncodeToString(wl[:]),
		Policy: "rail.toml", SecretFile: "rail.secret",
		HeaderName: "Authorization", Prefix: "Bearer ",
		Hosts:      []string{"api.example.test"},
		ResourceID: 1, ServeAddr: addr,
		ServeTools: []serveToolConfig{{
			Name: "echo", ResourceID: 1, Host: "api.example.test", Port: 443,
			Method: "POST", Path: "/v1/echo", Amount: int64Ptr(0),
		}},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rail.workspace.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, cfg
}

func serveTestRuntime(t testing.TB, cfg *workspaceConfig, dir string) (*serveRuntime, *core.MemoryStreamingSender, *int) {
	t.Helper()
	streamLen := new(int)
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, data []byte) (core.UpstreamResponse, *core.Error) {
		*streamLen = len(data)
		var cred []byte
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				cred = h.Value
			}
		}
		return core.UpstreamResponse{
			Status: 201,
			Headers: []core.EgressHeader{
				{Name: "content-type", Value: "application/json"},
				{Name: "set-cookie", Value: "session=leak"},
				{Name: "x-echo", Value: string(cred)},
			},
			Body: []byte("echo:" + string(cred)),
		}, nil
	})
	rt, err := newServeRuntime(dir, cfg, sender, sender)
	if err != nil {
		t.Fatalf("serve runtime: %v", err)
	}
	t.Cleanup(rt.Close)
	return rt, sender, streamLen
}

func serveMCPRequest(t *testing.T, client *http.Client, base, id, tool, args, idem string) (int, map[string]any, string) {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"%s","arguments":%s}}`, id, tool, args)
	req, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	req.Header.Set("MCP-Protocol-Version", core.MCPProtocolVersion)
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return resp.StatusCode, nil, string(raw)
	}
	return resp.StatusCode, decoded, string(raw)
}

func TestServeHandlerMCPProxyAndDiscovery(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	rt, sender, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787")}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()

	// Discovery metadata follows Agent Plugins 1.0 conventions.
	resp, err := client.Get(ts.URL + "/.well-known/agent-plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("discovery response: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("discovery JSON: %v", err)
	}
	if doc["$schema"] != "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json" || doc["name"] != "rail-gateway" {
		t.Fatalf("discovery manifest: %s", raw)
	}
	ext, ok := doc["extensions"].(map[string]any)["org.rail"].(map[string]any)
	if !ok || ext["mcp_endpoint"] != "http://127.0.0.1:8787/mcp" || ext["protocol_version"] != core.MCPProtocolVersion {
		t.Fatalf("discovery extension: %s", raw)
	}
	if tools, ok := ext["tools"].([]any); !ok || len(tools) != 1 {
		t.Fatalf("discovery tools: %s", raw)
	}
	// Discovery is GET/HEAD only; unknown paths are JSON 404; health is 200.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/.well-known/agent-plugin.json", nil)
	if r, err := client.Do(req); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("discovery POST: %v %v", r, err)
	} else {
		r.Body.Close()
	}
	if r, err := client.Get(ts.URL + "/healthz"); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("health: %v %v", r, err)
	} else {
		r.Body.Close()
	}
	if r, err := client.Get(ts.URL + "/missing"); err != nil || r.StatusCode != http.StatusNotFound {
		t.Fatalf("missing route: %v %v", r, err)
	} else {
		r.Body.Close()
	}

	// End-to-end MCP tool call: policy, lease, JIT injection, redaction.
	status, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"r1"`, "echo", `{"query":"hello"}`, "idem-1")
	if status != http.StatusOK {
		t.Fatalf("mcp status %d: %s", status, rawText)
	}
	result, ok := decoded["result"].(map[string]any)
	if !ok {
		t.Fatalf("mcp result missing: %s", rawText)
	}
	content := result["content"].([]any)[0].(map[string]any)["text"].(string)
	if content != "echo:[REDACTED]" {
		t.Fatalf("mcp content: %q", content)
	}
	if strings.Contains(rawText, "rail-serve-secret") {
		t.Fatalf("secret leaked in MCP response: %s", rawText)
	}
	calls := sender.Calls()
	if calls != 1 {
		t.Fatalf("sender calls %d", calls)
	}
	// Idempotency-Key replay returns the stored result without a second effect.
	status2, _, raw2 := serveMCPRequest(t, client, ts.URL, `"r2"`, "echo", `{"query":"hello"}`, "idem-1")
	if status2 != http.StatusOK || !strings.Contains(raw2, "echo:[REDACTED]") {
		t.Fatalf("replay: %d %s", status2, raw2)
	}
	if sender.Calls() != 1 {
		t.Fatalf("replay caused second upstream call: %d", sender.Calls())
	}
	// Large payload (>64 KiB) routes through the streaming path.
	big := `{"query":"` + strings.Repeat("a", 100*1024) + `"}`
	status3, decoded3, raw3 := serveMCPRequest(t, client, ts.URL, `"r3"`, "echo", big, "idem-big")
	if status3 != http.StatusOK {
		t.Fatalf("large mcp: %d %s", status3, raw3)
	}
	if _, ok := decoded3["result"]; !ok {
		t.Fatalf("large mcp result: %s", raw3)
	}
	if sender.Calls() != 2 {
		t.Fatalf("large payload sender calls: %d", sender.Calls())
	}

	// Plain HTTP proxy request with absolute-form URI through the proxy.
	proxyURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	preq, err := http.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", strings.NewReader(`{"amount":0,"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	preq.Header.Set("Content-Type", "application/json")
	preq.Header.Set("Cookie", "session=attacker")
	presp, err := proxyClient.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	pbody, _ := io.ReadAll(presp.Body)
	presp.Body.Close()
	if presp.StatusCode != http.StatusCreated || string(pbody) != "echo:[REDACTED]" {
		t.Fatalf("proxy response: %d %q", presp.StatusCode, pbody)
	}
	if presp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("proxy leaked set-cookie: %q", presp.Header.Get("Set-Cookie"))
	}
	if presp.Header.Get("X-Echo") != "[REDACTED]" {
		t.Fatalf("proxy echo header: %q", presp.Header.Get("X-Echo"))
	}
	// CONNECT without TLS termination fails closed with 501.
	creq := httptest.NewRequest(http.MethodConnect, "http://api.example.test:443", nil)
	creq.Host = "api.example.test:443"
	crec := httptest.NewRecorder()
	handler.ServeHTTP(crec, creq)
	if crec.Code != http.StatusNotImplemented {
		t.Fatalf("connect without tls: %d", crec.Code)
	}
}

func TestServeConfigRejections(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	bad := *cfg
	bad.RequireHardwareAttestation = true
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrAttestationRequired {
		t.Fatalf("hardware require: %v", err)
	}
	bad = *cfg
	bad.ServeTools = nil
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("no tools: %v", err)
	}
	bad = *cfg
	bad.Policy = ""
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("no policy: %v", err)
	}
	bad = *cfg
	bad.ServeTools = []serveToolConfig{{Name: "bad", ResourceID: 999, Host: "api.example.test", Method: "POST", Path: "/v1/echo"}}
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrCapabilityDenied {
		t.Fatalf("policy resource: %v", err)
	}
	bad = *cfg
	bad.ServeTools = []serveToolConfig{{Name: "bad", ResourceID: 1, Host: "127.0.0.1", Method: "POST", Path: "/v1/echo"}}
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("tool host: %v", err)
	}
	bad = *cfg
	bad.VerifierPubHex = strings.Repeat("00", 32)
	if _, err := newServeRuntime(dir, &bad, core.NewMemoryStreamingSender(nil), nil); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("verifier pub mismatch: %v", err)
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestServeCommandGracefulShutdown(t *testing.T) {
	addr := freeLoopbackAddr(t)
	dir, _ := serveTestWorkspace(t, addr)
	cfgPath := filepath.Join(dir, "rail.workspace.json")

	// Capture stdout diagnostics while serve runs in the background.
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	ctx, cancel := context.WithCancel(context.Background())
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- serve(ctx, []string{"--config", cfgPath, "--json"})
	}()
	// Poll the discovery endpoint until the listener is ready.
	deadline := time.Now().Add(10 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		resp, rerr := http.Get("http://" + addr + "/.well-known/agent-plugin.json")
		if rerr == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancel()
		os.Stdout = oldStdout
		t.Fatal("serve listener did not become ready")
	}
	// Exercise one tool call against the live server.
	status, decoded, raw := serveMCPRequest(t, http.DefaultClient, "http://"+addr, `"live-1"`, "echo", `{"query":"ok"}`, "")
	if status != http.StatusOK || decoded == nil {
		cancel()
		os.Stdout = oldStdout
		t.Fatalf("live mcp call: %d %s", status, raw)
	}
	cancel()
	select {
	case code := <-codeCh:
		if code != exitOK {
			os.Stdout = oldStdout
			t.Fatalf("serve exit code %d", code)
		}
	case <-time.After(10 * time.Second):
		os.Stdout = oldStdout
		t.Fatal("serve did not shut down")
	}
	_ = w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)
	_ = r.Close()
	var diag serveDiagnostics
	if err := json.Unmarshal(bytes.TrimSpace(out), &diag); err != nil {
		t.Fatalf("serve diagnostics JSON: %v (%q)", err, out)
	}
	if diag.Listening != addr || diag.MCPEndpoint != "http://"+addr+"/mcp" || diag.Tools != 1 {
		t.Fatalf("serve diagnostics: %+v", diag)
	}
	if diag.ProtocolVersion != core.MCPProtocolVersion || len(diag.PolicyHash) != 64 {
		t.Fatalf("serve diagnostics fields: %+v", diag)
	}
}

func TestServeStreamingSenderAdapter(t *testing.T) {
	var got []byte
	inner := core.NewMemorySender(func(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
		got = append([]byte(nil), req.Body...)
		return core.UpstreamResponse{Status: 200}, nil
	})
	adapter := serveStreamingSender{s: inner}
	body := []byte("stream-payload")
	if _, err := adapter.SendStream(core.UpstreamRequest{Host: "api.example.test"}, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("stream body: %q", got)
	}
	if _, err := adapter.SendStream(core.UpstreamRequest{}, bytes.NewReader(body), -1); err == nil || err.Code != core.ErrEgressRequestInvalid {
		t.Fatalf("negative length: %v", err)
	}
	if _, err := adapter.SendStream(core.UpstreamRequest{}, bytes.NewReader(body), int64(len(body))+1); err == nil || err.Code != core.ErrEgressFailed {
		t.Fatalf("short body: %v", err)
	}
}

func TestServeUsageErrors(t *testing.T) {
	if code := serve(context.Background(), []string{"--config", filepath.Join(t.TempDir(), "missing.json")}); code != exitUsage {
		t.Fatalf("missing config exit %d", code)
	}
	if code := serve(context.Background(), []string{"extra"}); code != exitUsage {
		t.Fatalf("extra args exit %d", code)
	}
}

func TestServeDiscoveryDeterministic(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	rt, _, _ := serveTestRuntime(t, cfg, dir)
	a := buildAgentPluginDiscovery(rt, "127.0.0.1:9999")
	b := buildAgentPluginDiscovery(rt, "127.0.0.1:9999")
	if !bytes.Equal(a, b) {
		t.Fatal("discovery output is not deterministic")
	}
	sum := sha256.Sum256(a)
	if len(sum) == 0 {
		t.Fatal("empty digest")
	}
}

func TestServeFromInitWorkspace(t *testing.T) {
	dir := t.TempDir()
	isolateOperatorApprovalKey(t)
	if code, _, stderr := captureRun(t, "init", "--dir", dir, "--json"); code != exitOK {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- serve(ctx, []string{"--config", filepath.Join(dir, "rail.workspace.json"), "--listen", addr})
	}()
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatal("serve from init workspace did not become ready")
	}
	resp, err := http.Get("http://" + addr + "/.well-known/agent-plugin.json")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), `"name": "echo"`) {
		cancel()
		t.Fatalf("init workspace discovery missing echo tool: %s", raw)
	}
	cancel()
	select {
	case code := <-codeCh:
		if code != exitOK {
			t.Fatalf("serve exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}
