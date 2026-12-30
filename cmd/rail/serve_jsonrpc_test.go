// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rail/core"
)

func TestServeMCPStandardJSONRPCDiscoveryAndFailClosedToolsCall(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	cfg.ServeTools[0].Amount = nil // allow argument amount for policy denial coverage
	rt, sender, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()

	post := func(headers map[string]string, body string) (int, map[string]any, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		return resp.StatusCode, decoded, string(raw)
	}

	// Standard initialize and tools/list without any Mcp-* headers.
	status, decoded, raw := post(nil, `{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"standard-client","version":"1.0"}}}`)
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("initialize without headers: %d %s", status, raw)
	}
	if decoded["error"] != nil {
		t.Fatalf("initialize error: %s", raw)
	}
	result, _ := decoded["result"].(map[string]any)
	if result["protocolVersion"] != core.MCPProtocolVersion {
		t.Fatalf("protocolVersion=%v: %s", result["protocolVersion"], raw)
	}
	serverInfo, _ := result["serverInfo"].(map[string]any)
	if serverInfo["name"] != "rail-mcp-gateway" || serverInfo["version"] != core.Version {
		t.Fatalf("serverInfo=%+v: %s", serverInfo, raw)
	}
	if caps, _ := result["capabilities"].(map[string]any); caps["tools"] == nil {
		t.Fatalf("capabilities missing tools: %s", raw)
	}
	// Matching Mcp-Method header accepted.
	status, decoded, raw = post(map[string]string{"Mcp-Method": "initialize"}, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`)
	if status != http.StatusOK || decoded == nil || decoded["error"] != nil {
		t.Fatalf("initialize with header: %d %s", status, raw)
	}
	// tools/list without headers.
	status, decoded, raw = post(nil, `{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`)
	if status != http.StatusOK || decoded == nil || decoded["error"] != nil {
		t.Fatalf("tools/list without headers: %d %s", status, raw)
	}
	listResult, _ := decoded["result"].(map[string]any)
	tools, _ := listResult["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("tools/list tools=%#v: %s", listResult["tools"], raw)
	}
	tool, _ := tools[0].(map[string]any)
	if tool["name"] != "echo" || tool["inputSchema"] == nil {
		t.Fatalf("tool descriptor=%+v: %s", tool, raw)
	}
	// tools/list with matching header.
	status, decoded, raw = post(map[string]string{"Mcp-Method": "tools/list"}, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if status != http.StatusOK || decoded == nil || decoded["error"] != nil {
		t.Fatalf("tools/list with header: %d %s", status, raw)
	}
	if sender.Calls() != 0 {
		t.Fatalf("discovery reached upstream: %d", sender.Calls())
	}

	// Fail-closed tools/call: missing tool name (no Mcp-Name, no params.name).
	status, decoded, raw = post(nil, `{"jsonrpc":"2.0","id":"bad-1","method":"tools/call","params":{"arguments":{"query":"x"}}}`)
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("missing tool name status: %d %s", status, raw)
	}
	errObj, _ := decoded["error"].(map[string]any)
	if errObj == nil || errObj["code"].(float64) != -32602 {
		t.Fatalf("missing tool name error=%v raw=%s", decoded["error"], raw)
	}
	// Fail-closed malformed JSON-RPC.
	status, decoded, raw = post(nil, `{"jsonrpc":`)
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("malformed json status: %d %s", status, raw)
	}
	if errObj, _ := decoded["error"].(map[string]any); errObj == nil || errObj["code"].(float64) != -32600 {
		t.Fatalf("malformed json error=%v raw=%s", decoded["error"], raw)
	}
	// Fail-closed policy denial: amount above policy max_amount_minor=1000.
	status, decoded, raw = post(nil, `{"jsonrpc":"2.0","id":"deny-1","method":"tools/call","params":{"name":"echo","arguments":{"amount":2000}}}`)
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("policy denial status: %d %s", status, raw)
	}
	errObj, _ = decoded["error"].(map[string]any)
	if errObj == nil || errObj["data"] != core.ErrAmountInvalid {
		t.Fatalf("policy denial error=%v raw=%s", decoded["error"], raw)
	}
	if sender.Calls() != 0 {
		t.Fatalf("rejected tools/call reached upstream: %d", sender.Calls())
	}
	// Valid mediated call via standard JSON-RPC method only (no Mcp-* headers).
	status, decoded, raw = post(nil, `{"jsonrpc":"2.0","id":"ok-1","method":"tools/call","params":{"name":"echo","arguments":{"amount":10,"query":"hello"}}}`)
	if status != http.StatusOK || decoded == nil || decoded["error"] != nil {
		t.Fatalf("valid standard tools/call: %d %s", status, raw)
	}
	if sender.Calls() != 1 {
		t.Fatalf("valid tools/call upstream calls=%d", sender.Calls())
	}
	result, _ = decoded["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("result content=%#v: %s", result, raw)
	}
	if strings.Contains(raw, "rail-serve-secret") {
		t.Fatalf("secret leaked: %s", raw)
	}
}
