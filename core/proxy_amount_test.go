// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestProxyStrictAmountParsingAndForwardDenials(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
		PathPrefix: "/v1/", MaxBodyBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	jsonHeaders := func() map[string]string { return map[string]string{"Content-Type": "application/json"} }
	valid := []struct {
		name    string
		body    string
		headers map[string]string
	}{
		{"json_whitespace", " \n\t{\"amount\":7}\r\n", jsonHeaders()},
		{"json_amount_minor", `{"amount_minor":8}`, jsonHeaders()},
		{"json_both_equal", `{"amount":9,"amount_minor":9,"other":"x"}`, jsonHeaders()},
		{"form_amount", `amount=10`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_minor", `amount_minor=11&x=y`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_both", `amount=12&amount_minor=12`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
	}
	for _, tc := range valid {
		before := env.pipe.sender.Calls()
		rec := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", tc.body, tc.headers)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d body %s", tc.name, rec.Code, rec.Body.String())
		}
		if env.pipe.sender.Calls() != before+1 {
			t.Fatalf("%s: upstream calls %d -> %d", tc.name, before, env.pipe.sender.Calls())
		}
	}

	invalid := []struct {
		name    string
		method  string
		target  string
		body    string
		headers map[string]string
	}{
		{"missing_amount", "POST", "http://api.example.test/v1/items", `{}`, jsonHeaders()},
		{"parse_error", "POST", "http://api.example.test/v1/items", `{`, jsonHeaders()},
		{"trailing_data", "POST", "http://api.example.test/v1/items", `{"amount":1} {}`, jsonHeaders()},
		{"bom", "POST", "http://api.example.test/v1/items", "\xEF\xBB\xBF{\"amount\":1}", jsonHeaders()},
		{"non_object_array", "POST", "http://api.example.test/v1/items", `[1]`, jsonHeaders()},
		{"non_object_string", "POST", "http://api.example.test/v1/items", `"1"`, jsonHeaders()},
		{"non_object_null", "POST", "http://api.example.test/v1/items", `null`, jsonHeaders()},
		{"duplicate_keys", "POST", "http://api.example.test/v1/items", `{"amount":1,"amount":2}`, jsonHeaders()},
		{"amount_disagree", "POST", "http://api.example.test/v1/items", `{"amount":1,"amount_minor":2}`, jsonHeaders()},
		{"case_variant_amount", "POST", "http://api.example.test/v1/items", `{"Amount":1}`, jsonHeaders()},
		{"case_variant_minor", "POST", "http://api.example.test/v1/items", `{"AMOUNT_MINOR":1}`, jsonHeaders()},
		{"nested_only", "POST", "http://api.example.test/v1/items", `{"payment":{"amount":1000000}}`, jsonHeaders()},
		{"nested_extra", "POST", "http://api.example.test/v1/items", `{"amount":1,"payment":{"amount":1000000}}`, jsonHeaders()},
		{"negative", "POST", "http://api.example.test/v1/items", `{"amount":-1}`, jsonHeaders()},
		{"fractional", "POST", "http://api.example.test/v1/items", `{"amount":1.5}`, jsonHeaders()},
		{"exponent", "POST", "http://api.example.test/v1/items", `{"amount":1e3}`, jsonHeaders()},
		{"string_value", "POST", "http://api.example.test/v1/items", `{"amount":"1"}`, jsonHeaders()},
		{"null_value", "POST", "http://api.example.test/v1/items", `{"amount":null}`, jsonHeaders()},
		{"bool_value", "POST", "http://api.example.test/v1/items", `{"amount":true}`, jsonHeaders()},
		{"overflow", "POST", "http://api.example.test/v1/items", `{"amount":999999999999999999999999}`, jsonHeaders()},
		{"mismatched_content_type", "POST", "http://api.example.test/v1/items", `{"amount":1}`, map[string]string{"Content-Type": "text/plain"}},
		{"missing_content_type", "POST", "http://api.example.test/v1/items", `{"amount":1}`, nil},
		{"multipart", "POST", "http://api.example.test/v1/items", `--x\r\namount=1\r\n--x--`, map[string]string{"Content-Type": "multipart/form-data; boundary=x"}},
		{"non_identity_encoding", "POST", "http://api.example.test/v1/items", `{"amount":1}`, map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}},
		{"query_amount", "POST", "http://api.example.test/v1/items?amount=1", `{"amount":1}`, jsonHeaders()},
		{"query_amount_case", "POST", "http://api.example.test/v1/items?Amount=1", `{"amount":1}`, jsonHeaders()},
		{"form_duplicate", "POST", "http://api.example.test/v1/items", `amount=1&amount=2`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_case_variant", "POST", "http://api.example.test/v1/items", `Amount=1`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_nested_key", "POST", "http://api.example.test/v1/items", `payment[amount]=1`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_disagree", "POST", "http://api.example.test/v1/items", `amount=1&amount_minor=2`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_negative", "POST", "http://api.example.test/v1/items", `amount=-1`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_fractional", "POST", "http://api.example.test/v1/items", `amount=1.5`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"form_overflow", "POST", "http://api.example.test/v1/items", `amount=999999999999999999999999`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"bodyless_get_no_default", "GET", "http://api.example.test/v1/items", ``, nil},
	}
	before := env.pipe.sender.Calls()
	for _, tc := range invalid {
		rec := proxyForward(t, h, tc.method, tc.target, tc.body, tc.headers)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrAmountInvalid) {
			t.Fatalf("%s: status %d body %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	if env.pipe.sender.Calls() != before {
		t.Fatalf("invalid proxy requests reached upstream: %d -> %d", before, env.pipe.sender.Calls())
	}
}

func TestProxyBodylessGetDefaultDistinction(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	base := ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42, PathPrefix: "/v1/",
	}
	unset, err := NewProxyHandler(base)
	if err != nil {
		t.Fatal(err)
	}
	rec := proxyForward(t, unset, http.MethodGet, "http://api.example.test/v1/items", "", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrAmountInvalid) {
		t.Fatalf("bodyless GET without default: %d %s", rec.Code, rec.Body.String())
	}
	if env.pipe.sender.Calls() != 0 {
		t.Fatalf("bodyless GET reached upstream: %d", env.pipe.sender.Calls())
	}
	zeroCfg := base
	zeroCfg.DefaultAmountMinor = coreInt64Ptr(0)
	zero, err := NewProxyHandler(zeroCfg)
	if err != nil {
		t.Fatal(err)
	}
	rec = proxyForward(t, zero, http.MethodGet, "http://api.example.test/v1/items", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bodyless GET with default 0: %d %s", rec.Code, rec.Body.String())
	}
	amt, aerr := zero.proxyAmountMinor("GET", "/v1/items", http.Header{}, nil)
	if aerr != nil || amt != 0 {
		t.Fatalf("default 0 amount: %d %v", amt, aerr)
	}
	fiveCfg := base
	fiveCfg.DefaultAmountMinor = coreInt64Ptr(5)
	five, err := NewProxyHandler(fiveCfg)
	if err != nil {
		t.Fatal(err)
	}
	amt, aerr = five.proxyAmountMinor("GET", "/v1/items", http.Header{}, nil)
	if aerr != nil || amt != 5 {
		t.Fatalf("default 5 amount: %d %v", amt, aerr)
	}
	// Default never authorizes a non-bodyless request without an amount.
	rec = proxyForward(t, five, http.MethodPost, "http://api.example.test/v1/items", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrAmountInvalid) {
		t.Fatalf("body without amount used default: %d %s", rec.Code, rec.Body.String())
	}
}

func TestProxyConnectStrictAmount(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
		PathPrefix: "/v1/", MaxBodyBytes: 4096,
		DefaultAmountMinor: coreInt64Ptr(0), TLSConfig: proxyTestTLSConfig(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, stop := startProxyListener(t, h)
	defer stop()
	doRequest := func(raw string) (*http.Response, string) {
		conn := openConnectTunnel(t, addr, "api.example.test:443")
		defer conn.Close()
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "api.example.test", MinVersion: tls.VersionTLS12})
		if herr := tlsConn.Handshake(); herr != nil {
			t.Fatalf("tls handshake: %v", herr)
		}
		if _, werr := io.WriteString(tlsConn, raw); werr != nil {
			t.Fatalf("write request: %v", werr)
		}
		resp, rerr := http.ReadResponse(bufio.NewReader(tlsConn), nil)
		if rerr != nil {
			t.Fatalf("read response: %v", rerr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(body)
	}
	validBody := `{"amount":10}`
	valid := fmt.Sprintf("POST /v1/items HTTP/1.1\r\nHost: api.example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(validBody), validBody)
	resp, body := doRequest(valid)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tunneled valid amount: %d %q", resp.StatusCode, body)
	}
	if env.pipe.sender.Calls() != 1 {
		t.Fatalf("tunneled valid calls: %d", env.pipe.sender.Calls())
	}
	invalidBodies := []string{
		`{"Amount":1}`,
		`{"payment":{"amount":1000000}}`,
		`{"amount":1,"payment":{"amount":1000000}}`,
		`{"amount":1,"amount_minor":2}`,
	}
	for _, b := range invalidBodies {
		raw := fmt.Sprintf("POST /v1/items HTTP/1.1\r\nHost: api.example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(b), b)
		resp, body := doRequest(raw)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, ErrAmountInvalid) {
			t.Fatalf("tunneled invalid %s: %d %q", b, resp.StatusCode, body)
		}
	}
	// Query-string amount through CONNECT is rejected before upstream.
	q := `{"amount":1}`
	raw := fmt.Sprintf("POST /v1/items?amount=1 HTTP/1.1\r\nHost: api.example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(q), q)
	resp, body = doRequest(raw)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, ErrAmountInvalid) {
		t.Fatalf("tunneled query amount: %d %q", resp.StatusCode, body)
	}
	if env.pipe.sender.Calls() != 1 {
		t.Fatalf("invalid tunneled requests reached upstream: %d", env.pipe.sender.Calls())
	}
}

func FuzzProxyAmountMinor(f *testing.F) {
	seeds := []struct{ method, path, ct, enc, body string }{
		{"POST", "/v1/items", "application/json", "", `{"amount":1}`},
		{"POST", "/v1/items", "application/json", "", `{"Amount":1}`},
		{"POST", "/v1/items", "application/json", "", `{"payment":{"amount":1}}`},
		{"POST", "/v1/items", "application/x-www-form-urlencoded", "", `amount=1`},
		{"GET", "/v1/items", "", "", ``},
		{"POST", "/v1/items?amount=1", "application/json", "", `{"amount":1}`},
		{"POST", "/v1/items", "multipart/form-data; boundary=x", "", `x`},
		{"POST", "/v1/items", "application/json", "gzip", `{"amount":1}`},
	}
	for _, s := range seeds {
		f.Add(s.method, s.path, s.ct, s.enc, []byte(s.body))
	}
	f.Fuzz(func(t *testing.T, method, path, ct, enc string, body []byte) {
		if len(method) > 16 || len(path) > 512 || len(ct) > 128 || len(enc) > 64 || len(body) > 4096 {
			return
		}
		headers := http.Header{}
		if ct != "" {
			headers.Set("Content-Type", ct)
		}
		if enc != "" {
			headers.Set("Content-Encoding", enc)
		}
		h := &ProxyHandler{cfg: ProxyConfig{DefaultAmountMinor: coreInt64Ptr(0)}}
		amt, err := h.proxyAmountMinor(method, path, headers, body)
		if err != nil && err.Code != ErrAmountInvalid {
			t.Fatalf("unexpected error code %q", err.Code)
		}
		if err == nil && amt < 0 {
			t.Fatalf("negative amount %d", amt)
		}
	})
}
