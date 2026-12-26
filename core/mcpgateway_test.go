// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type agentTestEnv struct {
	pipe          *pipeEnv
	rig           *pipeRig
	att           *AttestationResult
	cfg           AgentEgressConfig
	stream        *MemoryStreamingSender
	lastStreamLen int
}

func newAgentTestEnv(t *testing.T, mutate func(*AgentEgressConfig)) *agentTestEnv {
	t.Helper()
	env := newPipeEnv(t)
	e := &agentTestEnv{pipe: env}
	ss := NewMemoryStreamingSender(func(up UpstreamRequest, data []byte) (UpstreamResponse, *Error) {
		e.lastStreamLen = len(data)
		var cred []byte
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				cred = h.Value
			}
		}
		sum := sha256.Sum256(data)
		return UpstreamResponse{
			Status:  201,
			Headers: []EgressHeader{{Name: "content-type", Value: "application/json"}},
			Body:    []byte("streamed:" + hex.EncodeToString(sum[:8]) + ":" + string(cred)),
		}, nil
	})
	e.stream = ss
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		cfg.StreamSender = ss
	})
	if err != nil {
		t.Fatal(err)
	}
	e.rig = rig
	ev, _ := env.att.evidence(t, env.tick, env.tick, env.tick+MaxAttestationFreshness)
	res, verr := env.att.verifier.Verify(ev, env.tick)
	if verr != nil {
		t.Fatal(verr)
	}
	e.att = res
	cfg := AgentEgressConfig{
		Pipeline: rig.p, Custodian: env.cust, Attestation: res,
		WorkloadID: env.att.workload, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		Tick: FuncTick(func() uint64 { return env.tick }),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	e.cfg = cfg
	return e
}

func mustCompileSchema(t *testing.T, doc string) *CapabilitySchema {
	t.Helper()
	s, err := CompileCapabilitySchema([]byte(doc))
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return s
}

func mcpHeaders(name string) http.Header {
	h := http.Header{}
	h.Set("Mcp-Method", "tools/call")
	if name != "" {
		h.Set("Mcp-Name", name)
	}
	h.Set("MCP-Protocol-Version", MCPProtocolVersion)
	h.Set("Content-Type", "application/json")
	return h
}

func mcpCallBody(id string, name string, args string) string {
	if args == "" {
		args = "{}"
	}
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

func postMCP(t *testing.T, g *MCPGateway, headers http.Header, body string) (*httptest.ResponseRecorder, MCPResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	var resp MCPResponse
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response %q: %v", rec.Body.String(), err)
		}
	}
	return rec, resp
}

func TestMCPGatewayConfigValidation(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	validTool := MCPToolBinding{
		Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
		Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
		IdempotencyClass: IdempotencyClassIdempotentSafe,
	}
	// Missing / invalid agent configuration.
	if _, err := NewMCPGateway(MCPGatewayConfig{Tools: []MCPToolBinding{validTool}}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("missing agent: %v", err)
	}
	badAgent := env.cfg
	badAgent.WorkloadID = [16]byte{}
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: badAgent, Tools: []MCPToolBinding{validTool}}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("zero workload: %v", err)
	}
	badAgent = env.cfg
	badAgent.FencingToken = 0
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: badAgent, Tools: []MCPToolBinding{validTool}}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("zero fencing: %v", err)
	}
	// No tools / duplicate / malformed tool bindings.
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("no tools: %v", err)
	}
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{validTool, validTool}}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("duplicate tool: %v", err)
	}
	for _, name := range []string{"", "has space", "tab\tname", strings.Repeat("a", 129)} {
		tool := validTool
		tool.Name = name
		if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{tool}}); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad tool name %q: %v", name, err)
		}
	}
	mutations := []func(*MCPToolBinding){
		func(tb *MCPToolBinding) { tb.ResourceID = 0 },
		func(tb *MCPToolBinding) { tb.Host = "" },
		func(tb *MCPToolBinding) { tb.Path = "" },
		func(tb *MCPToolBinding) { tb.Method = 0 },
		func(tb *MCPToolBinding) { tb.Method = 6 },
		func(tb *MCPToolBinding) { tb.SecretID = [16]byte{} },
	}
	for i, mut := range mutations {
		tool := validTool
		mut(&tool)
		if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{tool}}); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad binding %d: %v", i, err)
		}
	}
	// Request bound validation.
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{validTool}, MaxRequest: 255}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("small request bound: %v", err)
	}
	if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{validTool}, MaxRequest: MCPMaxRequestBytes + 1}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("large request bound: %v", err)
	}
	g, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{validTool}})
	if err != nil {
		t.Fatal(err)
	}
	if g.cfg.MaxRequest != MCPMaxRequestBytes {
		t.Fatalf("default max request %d", g.cfg.MaxRequest)
	}
}

func TestMCPGatewayStatelessToolCall(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	schema := mustCompileSchema(t, testToolSchema)
	g, err := NewMCPGateway(MCPGatewayConfig{
		Agent: env.cfg,
		Tools: []MCPToolBinding{{
			Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
			Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
			IdempotencyClass: IdempotencyClassIdempotentSafe, ArgumentsSchema: schema,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, resp := postMCP(t, g, mcpHeaders("search"), mcpCallBody("1", "search", `{"query":"hello"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("content type %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Mcp-Session-Id") != "" {
		t.Fatal("stateless gateway must not set Mcp-Session-Id")
	}
	if resp.JSONRPC != "2.0" || string(resp.ID) != "1" || resp.Error != nil {
		t.Fatalf("response: %+v", resp)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("result type %T", resp.Result)
	}
	if isErr, _ := result["isError"].(bool); isErr {
		t.Fatal("unexpected isError")
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) != 1 {
		t.Fatalf("content: %#v", result["content"])
	}
	item, _ := content[0].(map[string]any)
	if item["type"] != "text" || item["text"] != "echo:[REDACTED]" {
		t.Fatalf("content item: %#v", item)
	}
	if env.pipe.sender.Calls() != 1 || env.pipe.sender.Applied() != 1 {
		t.Fatalf("sender calls=%d applied=%d", env.pipe.sender.Calls(), env.pipe.sender.Applied())
	}
	if env.rig.wal.Stats().Entries != 1 || env.rig.log.Size() != 1 {
		t.Fatalf("durable state wal=%d log=%d", env.rig.wal.Stats().Entries, env.rig.log.Size())
	}

	// Same JSON-RPC id and arguments replays without a second upstream effect.
	_, replay := postMCP(t, g, mcpHeaders("search"), mcpCallBody("1", "search", `{"query":"hello"}`))
	if replay.Error != nil {
		t.Fatalf("replay error: %+v", replay.Error)
	}
	if env.pipe.sender.Calls() != 1 || env.rig.log.Size() != 1 {
		t.Fatalf("replay applied second effect: calls=%d log=%d", env.pipe.sender.Calls(), env.rig.log.Size())
	}

	// Idempotency-Key header deduplicates across distinct JSON-RPC ids.
	h := mcpHeaders("search")
	h.Set("Idempotency-Key", "retry-token-1")
	if _, r2 := postMCP(t, g, h, mcpCallBody("2", "search", `{"query":"hello"}`)); r2.Error != nil {
		t.Fatalf("header idem call: %+v", r2.Error)
	}
	if env.pipe.sender.Calls() != 2 {
		t.Fatalf("expected second effect for new key, calls=%d", env.pipe.sender.Calls())
	}
	if _, r3 := postMCP(t, g, h, mcpCallBody("3", "search", `{"query":"hello"}`)); r3.Error != nil {
		t.Fatalf("header idem replay: %+v", r3.Error)
	}
	if env.pipe.sender.Calls() != 2 || env.pipe.sender.Applied() != 2 {
		t.Fatalf("header idem replay applied effect: calls=%d applied=%d", env.pipe.sender.Calls(), env.pipe.sender.Applied())
	}
	// The raw secret never appears in responses.
	if strings.Contains(rec.Body.String(), string(env.pipe.secret)) || strings.Contains(rec.Body.String(), "rail-pipeline-secret") {
		t.Fatal("secret leaked into MCP response")
	}
}

func TestMCPGatewayHeaderAndBodyRejections(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	g, err := NewMCPGateway(MCPGatewayConfig{
		Agent:      env.cfg,
		MaxRequest: 4096,
		Tools: []MCPToolBinding{{
			Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
			Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	validBody := mcpCallBody("1", "search", `{"query":"ok"}`)
	type tc struct {
		name    string
		method  string
		headers func() http.Header
		body    string
		status  int
	}
	cases := []tc{
		{"method_not_allowed", http.MethodGet, func() http.Header { return mcpHeaders("search") }, validBody, http.StatusMethodNotAllowed},
		{"session_header", http.MethodPost, func() http.Header {
			h := mcpHeaders("search")
			h.Set("Mcp-Session-Id", "abc")
			return h
		}, validBody, http.StatusOK},
		{"protocol_version", http.MethodPost, func() http.Header {
			h := mcpHeaders("search")
			h.Set("MCP-Protocol-Version", "2024-11-05")
			return h
		}, validBody, http.StatusOK},
		{"missing_method_header", http.MethodPost, func() http.Header {
			h := mcpHeaders("search")
			h.Del("Mcp-Method")
			return h
		}, validBody, http.StatusOK},
		{"wrong_method_header", http.MethodPost, func() http.Header {
			h := mcpHeaders("search")
			h.Set("Mcp-Method", "tools/list")
			return h
		}, validBody, http.StatusOK},
		{"missing_name_header", http.MethodPost, func() http.Header { return mcpHeaders("") }, validBody, http.StatusOK},
		{"name_header_mismatch", http.MethodPost, func() http.Header { return mcpHeaders("other") }, validBody, http.StatusOK},
		{"unknown_tool", http.MethodPost, func() http.Header { return mcpHeaders("nope") }, mcpCallBody("1", "nope", `{}`), http.StatusOK},
		{"malformed_json", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":`, http.StatusOK},
		{"duplicate_key", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/call","params":{"name":"search","arguments":{}}}`, http.StatusOK},
		{"json_array", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `[]`, http.StatusOK},
		{"json_string", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `"x"`, http.StatusOK},
		{"wrong_jsonrpc", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`, http.StatusOK},
		{"body_method_mismatch", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"name":"search","arguments":{}}}`, http.StatusOK},
		{"missing_id", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search","arguments":{}}}`, http.StatusOK},
		{"id_object", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{"name":"search","arguments":{}}}`, http.StatusOK},
		{"params_array", http.MethodPost, func() http.Header { return mcpHeaders("search") }, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`, http.StatusOK},
		{"arguments_array", http.MethodPost, func() http.Header { return mcpHeaders("search") }, mcpCallBody("1", "search", `[]`), http.StatusOK},
		{"body_too_large", http.MethodPost, func() http.Header { return mcpHeaders("search") }, mcpCallBody("1", "search", `{"query":"`+strings.Repeat("a", 5000)+`"}`), http.StatusOK},
		{"empty_body", http.MethodPost, func() http.Header { return mcpHeaders("search") }, ``, http.StatusOK},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, "/mcp", strings.NewReader(c.body))
		for k, vals := range c.headers() {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != c.status {
			t.Fatalf("%s: status %d want %d body %s", c.name, rec.Code, c.status, rec.Body.String())
		}
		if c.status == http.StatusMethodNotAllowed {
			if rec.Header().Get("Allow") != "POST" {
				t.Fatalf("%s: Allow header %q", c.name, rec.Header().Get("Allow"))
			}
			continue
		}
		var resp MCPResponse
		if derr := json.Unmarshal(rec.Body.Bytes(), &resp); derr != nil {
			t.Fatalf("%s: decode %q: %v", c.name, rec.Body.String(), derr)
		}
		if resp.Error == nil || resp.Error.Code != -32600 {
			t.Fatalf("%s: want -32600, got %+v", c.name, resp.Error)
		}
		if resp.Result != nil {
			t.Fatalf("%s: unexpected result", c.name)
		}
		wantID := "null"
		switch c.name {
		case "session_header", "protocol_version", "missing_method_header", "wrong_method_header",
			"missing_name_header", "name_header_mismatch", "unknown_tool", "wrong_jsonrpc",
			"body_method_mismatch", "params_array", "arguments_array":
			wantID = "1"
		}
		if string(resp.ID) != wantID {
			t.Fatalf("%s: error id %s want %s", c.name, resp.ID, wantID)
		}
	}
	if env.pipe.sender.Calls() != 0 {
		t.Fatalf("rejected requests reached upstream: %d", env.pipe.sender.Calls())
	}
}

func TestMCPGatewaySchemaAndPolicyEnforcement(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	schema := mustCompileSchema(t, testToolSchema)
	g, err := NewMCPGateway(MCPGatewayConfig{
		Agent: env.cfg,
		Tools: []MCPToolBinding{{
			Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
			Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
			ArgumentsSchema: schema,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{`{}`, `{"query":""}`, `{"query":"ok","extra":true}`, `{"query":"ok","limit":0}`} {
		_, resp := postMCP(t, g, mcpHeaders("search"), mcpCallBody("1", "search", args))
		if resp.Error == nil || resp.Error.Code != -32003 || resp.Error.Data != ErrCapabilityDenied {
			t.Fatalf("schema args %s: %+v", args, resp.Error)
		}
	}
	if env.pipe.sender.Calls() != 0 {
		t.Fatal("schema-rejected call reached upstream")
	}
	// Direct ExecuteRequest guards.
	if r := g.ExecuteRequest(nil, env.pipe.tick); r.Error == nil || r.Error.Code != -32600 {
		t.Fatalf("nil request: %+v", r.Error)
	}
	if r := g.ExecuteRequest(&MCPRequest{ID: json.RawMessage("1"), Tool: "nope"}, env.pipe.tick); r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("unknown tool: %+v", r.Error)
	}

	// RAILPOL2 rule constraints bound method/path/body on agent egress.
	raw, berr := BuildPolicy2(1, 1, 1, DefaultLeaseTTL, DefaultMaxEscrow, 0x0001, []PolicyRule2{{
		PolicyRule:     PolicyRule{ResourceID: 42, AllowedOps: 0x0001},
		AllowedMethods: 1 << EgressMethodPOST,
		PathPrefix:     "/v1/",
		MaxBodyBytes:   10,
	}})
	if berr != nil {
		t.Fatalf("build policy2: %v", berr)
	}
	cp, perr := ParsePolicy(raw)
	if perr != nil {
		t.Fatalf("parse policy2: %v", perr)
	}
	pol := NewSnapshot(cp, env.pipe.tick)
	pcfg := env.cfg
	pcfg.Policy = pol
	// Body larger than the 10-byte rule limit is denied before any lease/effect.
	pg, err := NewMCPGateway(MCPGatewayConfig{
		Agent: pcfg,
		Tools: []MCPToolBinding{{
			Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
			Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, resp := postMCP(t, pg, mcpHeaders("search"), mcpCallBody("1", "search", `{"query":"hello"}`))
	if resp.Error == nil || resp.Error.Code != -32000 || resp.Error.Data != ErrCapabilityDenied {
		t.Fatalf("body constraint: %+v", resp.Error)
	}
	// Method and path violations.
	methodTool := MCPToolBinding{
		Name: "read", ResourceID: 42, Host: "api.example.test", Port: 443,
		Method: EgressMethodGET, Path: "/v1/search", SecretID: env.pipe.secretID,
	}
	pathTool := methodTool
	pathTool.Name = "evil"
	pathTool.Method = EgressMethodPOST
	pathTool.Path = "/v2/search"
	missingTool := methodTool
	missingTool.Name = "missing"
	missingTool.ResourceID = 43
	missingTool.Method = EgressMethodPOST
	missingTool.Path = "/v1/search"
	pg2, err := NewMCPGateway(MCPGatewayConfig{Agent: pcfg, Tools: []MCPToolBinding{methodTool, pathTool, missingTool}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"read", "evil", "missing"} {
		_, r := postMCP(t, pg2, mcpHeaders(name), mcpCallBody("1", name, `{}`))
		if r.Error == nil || r.Error.Code != -32000 || r.Error.Data != ErrCapabilityDenied {
			t.Fatalf("policy denial for %s: %+v", name, r.Error)
		}
	}
	if env.pipe.sender.Calls() != 0 || env.pipe.cust.LeaseCount() != 0 {
		t.Fatalf("policy-denied calls reached lease/upstream: calls=%d leases=%d", env.pipe.sender.Calls(), env.pipe.cust.LeaseCount())
	}
}

func TestMCPGatewayLargePayloadStreaming(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	g, err := NewMCPGateway(MCPGatewayConfig{
		Agent: env.cfg,
		Tools: []MCPToolBinding{{
			Name: "upload", ResourceID: 42, Host: "api.example.test", Port: 443,
			Method: EgressMethodPOST, Path: "/v1/upload", SecretID: env.pipe.secretID,
			IdempotencyClass: IdempotencyClassIdempotentSafe,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.Repeat("a", 200_000)
	body := mcpCallBody("1", "upload", `{"blob":"`+blob+`"}`)
	rec, resp := postMCP(t, g, mcpHeaders("upload"), body)
	if rec.Code != http.StatusOK || resp.Error != nil {
		t.Fatalf("large call: status=%d err=%+v body=%s", rec.Code, resp.Error, rec.Body.String())
	}
	result, _ := resp.Result.(map[string]any)
	content, _ := result["content"].([]any)
	item, _ := content[0].(map[string]any)
	text, _ := item["text"].(string)
	if !strings.HasPrefix(text, "streamed:") || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("stream result %q", text)
	}
	if strings.Contains(text, string(env.pipe.secret)) {
		t.Fatal("secret leaked in stream response")
	}
	if env.lastStreamLen != len(`{"blob":"`+blob+`"}`) {
		t.Fatalf("streamed canonical args length %d", env.lastStreamLen)
	}
	if env.stream.Calls() != 1 || env.stream.Applied() != 1 {
		t.Fatalf("stream sender calls=%d applied=%d", env.stream.Calls(), env.stream.Applied())
	}
	if env.pipe.sender.Calls() != 0 {
		t.Fatalf("non-stream sender used for large payload: %d", env.pipe.sender.Calls())
	}
	if env.rig.wal.Stats().Entries != 1 || env.rig.log.Size() != 1 {
		t.Fatalf("durable state wal=%d log=%d", env.rig.wal.Stats().Entries, env.rig.log.Size())
	}

	// Direct 10 MiB egress through the same agent path.
	big := streamBody(10 << 20)
	idem := custID(0x77)
	out, eerr := env.cfg.executeEgress(env.pipe.secretID, 42, EgressMethodPOST, "api.example.test", 443,
		"/v1/upload", nil, big, idem, IdempotencyClassIdempotentSafe)
	if eerr != nil {
		t.Fatalf("10 MiB egress: %v", eerr)
	}
	if out.Status != 201 || env.lastStreamLen != len(big) {
		t.Fatalf("10 MiB result status=%d streamLen=%d", out.Status, env.lastStreamLen)
	}
	if bytes.Contains(out.Body, env.pipe.secret) {
		t.Fatal("secret leaked in 10 MiB response")
	}
	if env.stream.Applied() != 2 {
		t.Fatalf("stream applied=%d", env.stream.Applied())
	}
	// Replay with the same idempotency key and body is served from the pipeline.
	out2, eerr := env.cfg.executeEgress(env.pipe.secretID, 42, EgressMethodPOST, "api.example.test", 443,
		"/v1/upload", nil, big, idem, IdempotencyClassIdempotentSafe)
	if eerr != nil {
		t.Fatalf("10 MiB replay: %v", eerr)
	}
	if out2.Status != out.Status || env.stream.Applied() != 2 {
		t.Fatalf("10 MiB replay applied second effect: status=%d applied=%d", out2.Status, env.stream.Applied())
	}
	// Same key with a different body conflicts.
	if _, cerr := env.cfg.executeEgress(env.pipe.secretID, 42, EgressMethodPOST, "api.example.test", 443,
		"/v1/upload", nil, []byte("different"), idem, IdempotencyClassIdempotentSafe); cerr == nil || cerr.Code != ErrIdempotencyConflict {
		t.Fatalf("idempotency conflict: %v", cerr)
	}
	// Oversized stream body is refused before any lease is consumed.
	tooBig := make([]byte, MaxStreamBodyBytes+1)
	before := env.pipe.cust.LeaseCount()
	if _, oerr := env.cfg.executeEgress(env.pipe.secretID, 42, EgressMethodPOST, "api.example.test", 443,
		"/v1/upload", nil, tooBig, custID(0x78), IdempotencyClassIdempotentSafe); oerr == nil || oerr.Code != ErrEgressRequestInvalid {
		t.Fatalf("oversized stream: %v", oerr)
	}
	if env.pipe.cust.LeaseCount() != before {
		t.Fatalf("oversized body consumed a lease: %d -> %d", before, env.pipe.cust.LeaseCount())
	}
}

func TestMCPGatewayCanonicalJSONAndEnvelopePayload(t *testing.T) {
	var v any
	parsed, perr := parseStrictJSON([]byte(`{"b":[1,true,null,"x"],"a":{"z":2,"y":"q"}}`))
	if perr != nil {
		t.Fatal(perr)
	}
	v = parsed
	if got := string(canonicalJSON(v)); got != `{"a":{"y":"q","z":2},"b":[1,true,null,"x"]}` {
		t.Fatalf("canonical json %s", got)
	}
	small := []byte(`{"a":1}`)
	p, d := envelopePayloadForBody(small)
	if !bytes.Equal(p, small) || d != sha256.Sum256(small) {
		t.Fatal("small payload binding")
	}
	large := bytes.Repeat([]byte{0x42}, EgressMaxBodyLen+1)
	p, d = envelopePayloadForBody(large)
	sum := sha256.Sum256(large)
	if len(p) != 32 || !bytes.Equal(p, sum[:]) || d != sha256.Sum256(p) {
		t.Fatal("large payload digest binding")
	}
	// Idempotency header parsing: hex and arbitrary tokens.
	hexKey, ok := decodeIdempotencyHeader(strings.Repeat("ab", 16))
	var wantHex [16]byte
	for i := range wantHex {
		wantHex[i] = 0xab
	}
	if !ok || hexKey != wantHex {
		t.Fatalf("hex idem key: %v %x", ok, hexKey)
	}
	if _, ok := decodeIdempotencyHeader("   "); ok {
		t.Fatal("empty idempotency header accepted")
	}
	k1, ok1 := decodeIdempotencyHeader("token")
	k2, ok2 := decodeIdempotencyHeader("token")
	if !ok1 || !ok2 || k1 != k2 || k1 == ([16]byte{}) {
		t.Fatal("token idempotency derivation unstable")
	}
}
