// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyConfigValidation(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	base := ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
	}
	if _, err := NewProxyHandler(ProxyConfig{AllowedHosts: base.AllowedHosts, SecretID: base.SecretID, ResourceID: 42}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("missing agent: %v", err)
	}
	noSecret := base
	noSecret.SecretID = [16]byte{}
	if _, err := NewProxyHandler(noSecret); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("zero secret: %v", err)
	}
	noHosts := base
	noHosts.AllowedHosts = nil
	if _, err := NewProxyHandler(noHosts); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("empty allowlist: %v", err)
	}
	tooMany := base
	tooMany.AllowedHosts = make([]string, MaxSecretHosts+1)
	for i := range tooMany.AllowedHosts {
		tooMany.AllowedHosts[i] = fmt.Sprintf("h%d.example.test", i)
	}
	if _, err := NewProxyHandler(tooMany); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("allowlist bound: %v", err)
	}
	for _, h := range []string{"", "bad host", "host:0", "host:65536", "[::1", "a b", "127.0.0.1", "169.254.169.254", "metadata.google.internal."} {
		cfg := base
		cfg.AllowedHosts = []string{h}
		if _, err := NewProxyHandler(cfg); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad allowed host %q: %v", h, err)
		}
	}
	smallBody := base
	smallBody.MaxBodyBytes = -1
	if _, err := NewProxyHandler(smallBody); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("negative body bound: %v", err)
	}
	bigBody := base
	bigBody.MaxBodyBytes = MaxStreamBodyBytes + 1
	if _, err := NewProxyHandler(bigBody); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("body bound: %v", err)
	}
	emptyTLS := base
	emptyTLS.TLSConfig = &tls.Config{}
	if _, err := NewProxyHandler(emptyTLS); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("tls config without certs: %v", err)
	}
	// Valid allowlist forms: wildcard, host:port, mixed case.
	okCfg := base
	okCfg.AllowedHosts = []string{"*", "api.example.test:8443", "API.Example.Test"}
	p, err := NewProxyHandler(okCfg)
	if err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if !p.anyHost || !p.hostAllowed("anything.example.test", 443) {
		t.Fatal("wildcard allowlist not applied")
	}
	if !p.allowed["api.example.test:8443"] || !p.allowed["api.example.test"] {
		t.Fatalf("allowlist entries: %#v", p.allowed)
	}
	if p.cfg.MaxBodyBytes != EgressMaxBodyLen {
		t.Fatalf("default body bound %d", p.cfg.MaxBodyBytes)
	}
	// Host/port splitting edge cases.
	if h, port, ok := splitHostPortDefault("[2001:db8::1]:443", 0); !ok || h != "2001:db8::1" || port != 443 {
		t.Fatalf("ipv6 split: %q %d %v", h, port, ok)
	}
	if h, port, ok := splitHostPortDefault("API.Example.Test", 80); !ok || h != "api.example.test" || port != 80 {
		t.Fatalf("default port split: %q %d %v", h, port, ok)
	}
	for _, bad := range []string{"", "a:0", "a:70000", "[::1]x", "host:notaport"} {
		if _, _, ok := splitHostPortDefault(bad, 0); ok {
			t.Fatalf("split accepted %q", bad)
		}
	}
	if _, ok := egressMethodOf("TRACE"); ok {
		t.Fatal("TRACE accepted as egress method")
	}
	for m, want := range map[string]uint8{"get": EgressMethodGET, "POST": EgressMethodPOST, "Put": EgressMethodPUT, "patch": EgressMethodPATCH, "DELETE": EgressMethodDELETE} {
		if got, ok := egressMethodOf(m); !ok || got != want {
			t.Fatalf("method %s -> %d %v", m, got, ok)
		}
	}
}

func coreInt64Ptr(v int64) *int64 { return &v }

func proxyForward(t *testing.T, h *ProxyHandler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestProxyForwardHTTPAndIdempotency(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
		PathPrefix: "/v1/", MaxBodyBytes: 4096, DefaultAmountMinor: coreInt64Ptr(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{
		"Content-Type": "application/json",
		"X-Client":     "rail", "Authorization": "Bearer attacker", "Cookie": "session=abc",
		"Proxy-Connection": "keep-alive", "Connection": "keep-alive",
	}
	rec := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", `{"amount":0,"a":1}`, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("forward status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "echo:[REDACTED]" {
		t.Fatalf("forward body %q", rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("content-type %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Content-Length") != "15" {
		t.Fatalf("content-length %q", rec.Header().Get("Content-Length"))
	}
	if rec.Header().Get("X-Echo") != "[REDACTED]" {
		t.Fatalf("x-echo %q", rec.Header().Get("X-Echo"))
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("set-cookie forwarded")
	}
	if env.pipe.sender.Calls() != 1 {
		t.Fatalf("sender calls %d", env.pipe.sender.Calls())
	}
	// Without an explicit Idempotency-Key, an identical forward request is a
	// new mutation and executes again (charging spend again in serve).
	rec2 := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", `{"amount":0,"a":1}`, headers)
	if rec2.Code != http.StatusOK || rec2.Body.String() != rec.Body.String() {
		t.Fatalf("second call mismatch: %d %q", rec2.Code, rec2.Body.String())
	}
	if env.pipe.sender.Calls() != 2 || env.pipe.sender.Applied() != 2 {
		t.Fatalf("no-key calls did not execute twice: calls=%d applied=%d", env.pipe.sender.Calls(), env.pipe.sender.Applied())
	}
	// Explicit Idempotency-Key permits safe retries of the same request.
	idemHeaders := map[string]string{"Content-Type": "application/json", "Idempotency-Key": "proxy-key-1"}
	if r := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", `{"amount":0,"a":2}`, idemHeaders); r.Code != http.StatusOK {
		t.Fatalf("idem first: %d %s", r.Code, r.Body.String())
	}
	if env.pipe.sender.Calls() != 3 {
		t.Fatalf("idem first calls=%d", env.pipe.sender.Calls())
	}
	if r := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", `{"amount":0,"a":2}`, idemHeaders); r.Code != http.StatusOK {
		t.Fatalf("idem replay: %d %s", r.Code, r.Body.String())
	}
	if env.pipe.sender.Calls() != 3 || env.pipe.sender.Applied() != 3 {
		t.Fatalf("explicit idem replay applied effect: calls=%d applied=%d", env.pipe.sender.Calls(), env.pipe.sender.Applied())
	}
	// Reusing the key with a different body is rejected.
	if r := proxyForward(t, h, http.MethodPost, "http://api.example.test/v1/items", `{"amount":0,"a":3}`, idemHeaders); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), ErrIdempotencyConflict) {
		t.Fatalf("idem conflict: %d %s", r.Code, r.Body.String())
	}
	if env.pipe.sender.Calls() != 3 {
		t.Fatalf("idem conflict reached upstream: calls=%d", env.pipe.sender.Calls())
	}
	// Allowed GET passes through.
	if r := proxyForward(t, h, http.MethodGet, "http://api.example.test/v1/items", "", nil); r.Code != http.StatusOK {
		t.Fatalf("get: %d %s", r.Code, r.Body.String())
	}
	before := env.pipe.sender.Calls()

	// Denials.
	cases := []struct {
		name   string
		method string
		target string
		body   string
		status int
		code   string
	}{
		{"host_denied", http.MethodGet, "http://evil.example.test/v1/items", "", http.StatusForbidden, ErrEgressHostDenied},
		{"path_prefix", http.MethodGet, "http://api.example.test/v2/items", "", http.StatusForbidden, ErrCapabilityDenied},
		{"body_bound", http.MethodPost, "http://api.example.test/v1/items", strings.Repeat("a", 4097), http.StatusRequestEntityTooLarge, ""},
		{"method", "TRACE", "http://api.example.test/v1/items", "", http.StatusBadRequest, ErrEgressRequestInvalid},
		{"dotdot_path", http.MethodGet, "http://api.example.test/v1/../secret", "", http.StatusBadRequest, ""},
	}
	for _, c := range cases {
		r := proxyForward(t, h, c.method, c.target, c.body, nil)
		if r.Code != c.status {
			t.Fatalf("%s: status %d want %d body %s", c.name, r.Code, c.status, r.Body.String())
		}
		if c.code != "" {
			var e struct {
				Error string `json:"error"`
			}
			if jerr := json.Unmarshal(r.Body.Bytes(), &e); jerr != nil || e.Error != c.code {
				t.Fatalf("%s: error body %q (%v)", c.name, r.Body.String(), jerr)
			}
		}
	}
	// Invalid absolute-form host is rejected with 400.
	badReq := httptest.NewRequest(http.MethodGet, "http://api.example.test/v1/items", nil)
	badReq.URL.Host = "[::1"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid target host: %d %s", badRec.Code, badRec.Body.String())
	}
	if env.pipe.sender.Calls() != before {
		t.Fatalf("denied requests reached upstream: %d -> %d", before, env.pipe.sender.Calls())
	}
}

func TestProxyHeaderFiltering(t *testing.T) {
	in := http.Header{}
	in.Set("Authorization", "Bearer attacker")
	in.Set("Proxy-Authorization", "Basic x")
	in.Set("Cookie", "session=abc")
	in.Set("Connection", "keep-alive")
	in.Set("Content-Length", "12")
	in.Set("Transfer-Encoding", "chunked")
	in.Set("X-Client", "rail")
	in.Add("X-Multi", "a")
	in.Add("X-Multi", "b")
	out := proxyRequestHeaders(in)
	names := map[string]bool{}
	for _, h := range out {
		names[h.Name] = true
		if h.Name == "x-client" && h.Value != "rail" {
			t.Fatalf("x-client %q", h.Value)
		}
	}
	for _, forbidden := range []string{"authorization", "proxy-authorization", "cookie", "connection", "content-length", "transfer-encoding", "proxy-connection", "keep-alive", "upgrade", "te", "trailer"} {
		if names[forbidden] {
			t.Fatalf("forbidden request header forwarded: %s", forbidden)
		}
	}
	count := 0
	for _, h := range out {
		if h.Name == "x-multi" {
			count++
		}
	}
	if count != 2 || len(out) != 3 {
		t.Fatalf("request header count %d len %d", count, len(out))
	}
	resp := http.Header{}
	resp.Set("Content-Type", "application/json")
	resp.Set("Set-Cookie", "session=abc")
	resp.Set("WWW-Authenticate", "Bearer")
	resp.Set("Connection", "close")
	resp.Set("Transfer-Encoding", "chunked")
	resp.Set("X-Trace", "1")
	filtered := proxyResponseHeaders(resp)
	if filtered.Get("Content-Type") != "application/json" || filtered.Get("X-Trace") != "1" {
		t.Fatalf("allowed response headers: %#v", filtered)
	}
	for _, forbidden := range []string{"Set-Cookie", "Www-Authenticate", "Connection", "Transfer-Encoding"} {
		if filtered.Get(forbidden) != "" {
			t.Fatalf("forbidden response header forwarded: %s", forbidden)
		}
	}
}

func TestProxyConnectDeniedAndNotImplemented(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
	})
	if err != nil {
		t.Fatal(err)
	}
	connect := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodConnect, "http://"+target, nil)
		req.Host = target
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := connect("evil.example.test:443")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrEgressHostDenied) {
		t.Fatalf("denied CONNECT: %d %s", rec.Code, rec.Body.String())
	}
	rec = connect("api.example.test:443")
	if rec.Code != http.StatusNotImplemented || !strings.Contains(rec.Body.String(), ErrUnsupportedSubstrate) {
		t.Fatalf("CONNECT without TLS config: %d %s", rec.Code, rec.Body.String())
	}
	rec = connect("api.example.test:99999")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid CONNECT target: %d %s", rec.Code, rec.Body.String())
	}
	if env.pipe.sender.Calls() != 0 {
		t.Fatalf("CONNECT denial reached upstream: %d", env.pipe.sender.Calls())
	}
}

func proxyTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "api.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api.example.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func startProxyListener(t *testing.T, h http.Handler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = srv.Close() }
}

func openConnectTunnel(t *testing.T, addr, target string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, werr := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); werr != nil {
		t.Fatal(werr)
	}
	br := bufio.NewReader(conn)
	resp, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if rerr != nil {
		t.Fatal(rerr)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		t.Fatalf("CONNECT %s status %d body %s", target, resp.StatusCode, body)
	}
	if br.Buffered() != 0 {
		t.Fatal("unexpected buffered bytes after CONNECT response")
	}
	return conn
}

func TestProxyConnectTLSTermination(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
		PathPrefix: "/v1/", MaxBodyBytes: 4096, DefaultAmountMinor: coreInt64Ptr(0),
		TLSConfig: proxyTestTLSConfig(t),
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

	resp, body := doRequest("GET /v1/items HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "echo:[REDACTED]" {
		t.Fatalf("tunneled GET: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("set-cookie leaked through tunnel")
	}
	if env.pipe.sender.Calls() != 1 {
		t.Fatalf("tunneled call sender count %d", env.pipe.sender.Calls())
	}

	resp, body = doRequest("POST /v2/items HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, ErrCapabilityDenied) {
		t.Fatalf("tunneled path denial: %d %q", resp.StatusCode, body)
	}
	big := bytes.Repeat([]byte("a"), 5000)
	resp, body = doRequest(fmt.Sprintf("POST /v1/items HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(big), big))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("tunneled oversized body: %d %q", resp.StatusCode, body)
	}
	if env.pipe.sender.Calls() != 1 {
		t.Fatalf("denied tunneled requests reached upstream: %d", env.pipe.sender.Calls())
	}
}
