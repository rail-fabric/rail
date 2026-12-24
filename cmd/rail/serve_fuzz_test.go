// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"rail/core"
)

func fuzzServeMethod(m string) string {
	if len(m) == 0 || len(m) > 16 {
		return "POST"
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-') {
			return "POST"
		}
	}
	return strings.ToUpper(m)
}

func FuzzServeRequest(f *testing.F) {
	dir, cfg := serveTestWorkspace(f, "127.0.0.1:0")
	rt, _, _ := serveTestRuntime(f, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787")}
	f.Add("POST", "/mcp", []byte(`{"jsonrpc":"2.0","id":"f1","method":"tools/call","params":{"name":"echo","arguments":{"query":"x"}}}`))
	f.Add("GET", "/.well-known/agent-plugin.json", []byte{})
	f.Add("GET", "/healthz", []byte{})
	f.Add("CONNECT", "http://api.example.test:443", []byte{})
	f.Add("GET", "/missing", []byte{})
	f.Fuzz(func(t *testing.T, method, target string, body []byte) {
		if len(target) > 1024 || len(body) > 1<<20 {
			return
		}
		method = fuzzServeMethod(method)
		u := &url.URL{Path: "/"}
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			if parsed, err := url.Parse(target); err == nil && parsed.Host != "" {
				u = parsed
			}
		} else if target != "" {
			u = &url.URL{Path: target}
		}
		req := &http.Request{
			Method: method, URL: u, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader(body)), Host: "127.0.0.1",
		}
		if u.Path == serveMCPPath || u.Host != "" {
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "echo")
			req.Header.Set("MCP-Protocol-Version", core.MCPProtocolVersion)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	})
}

// TestServeMutationHarness dispatches 50,000 deterministic mutated requests
// through the real serve handler and asserts every request receives a valid
// HTTP status without panicking.
func TestServeMutationHarness(t *testing.T) {
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	rt, _, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787")}
	rng := rand.New(rand.NewSource(0x140015))
	targets := []string{"/mcp", "/.well-known/agent-plugin.json", "/healthz", "/missing", "/mcp/extra", "http://api.example.test/v1/echo", "http://evil.example.test/x"}
	methods := []string{"GET", "POST", "HEAD", "PUT", "DELETE", "CONNECT", "PATCH", "OPTIONS"}
	for i := 0; i < 50000; i++ {
		method := methods[rng.Intn(len(methods))]
		target := targets[rng.Intn(len(targets))]
		if i%7 == 0 {
			target += "/" + strings.Repeat("x", rng.Intn(16))
		}
		body := make([]byte, rng.Intn(48))
		for j := range body {
			body[j] = byte(rng.Intn(256))
		}
		u := &url.URL{Path: "/"}
		if strings.HasPrefix(target, "http://") {
			if parsed, err := url.Parse(target); err == nil {
				u = parsed
			}
		} else {
			u = &url.URL{Path: target}
		}
		req := &http.Request{
			Method: method, URL: u, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader(body)), Host: "127.0.0.1",
		}
		if u.Path == serveMCPPath || u.Host != "" {
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "echo")
			req.Header.Set("MCP-Protocol-Version", core.MCPProtocolVersion)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code < 100 || rec.Code > 599 {
			t.Fatalf("invalid status %d at iteration %d", rec.Code, i)
		}
	}
}
