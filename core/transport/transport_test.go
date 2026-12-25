// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"rail/core"
)

type fakeResolver struct {
	mu    sync.Mutex
	calls int
	addrs []netip.Addr
	err   error
	host  string
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.host != "" && host != r.host {
		return nil, errors.New("unexpected host")
	}
	if r.err != nil {
		return nil, r.err
	}
	out := make([]netip.Addr, len(r.addrs))
	copy(out, r.addrs)
	return out, nil
}

func (r *fakeResolver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func testCertPool(t testing.TB, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func newTLSServer(t testing.TB, handler http.Handler, maxVersion uint16) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := testCertPool(t, "api.example.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String(), pool
}

func newTestSender(t testing.TB, addrs []netip.Addr, serverAddr string, pool *x509.CertPool, mutate func(*Config)) (*Sender, *fakeResolver, *[]string) {
	t.Helper()
	res := &fakeResolver{host: "api.example.test", addrs: addrs}
	var mu sync.Mutex
	dialed := []string{}
	cfg := Config{
		Resolver:       res,
		RootCAs:        pool,
		MaxIdempotency: 8,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", serverAddr)
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, res, &dialed
}

func baseReq() core.UpstreamRequest {
	return core.UpstreamRequest{
		Method: core.EgressMethodPOST,
		Host:   "api.example.test",
		Port:   443,
		Path:   "/v1/echo",
		Headers: []core.UpstreamHeader{
			{Name: "Authorization", Value: []byte("Bearer rail-secret-sentinel")},
			{Name: "x-client", Value: []byte("test")},
		},
		Body:           []byte("ping"),
		IdempotencyKey: [16]byte{1, 2, 3},
	}
}

func TestIsPublicIP(t *testing.T) {
	public := []string{"93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, s := range public {
		if !IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("expected public: %s", s)
		}
	}
	denied := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "192.0.2.1",
		"198.51.100.1", "203.0.113.1", "198.18.0.1", "192.0.0.1", "255.255.255.255",
		"::1", "::", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe", "2001:db8::1", "fc00::1", "fd12::1", "fe80::1",
		"ff02::1", "2002::1", "2001::1", "100::1", "fe80::1%eth0",
	}
	for _, s := range denied {
		ip := netip.MustParseAddr(s)
		if IsPublicIP(ip) {
			t.Errorf("expected denied: %s", s)
		}
	}
	if IsPublicIP(netip.Addr{}) {
		t.Error("invalid addr accepted")
	}
}

func TestHostValidation(t *testing.T) {
	bad := []struct {
		host string
		code string
	}{
		{"127.0.0.1", core.ErrEgressHostDenied},
		{"169.254.169.254", core.ErrEgressHostDenied},
		{"[::1]", core.ErrEgressHostDenied},
		{"localhost", core.ErrEgressHostDenied},
		{"a.localhost", core.ErrEgressHostDenied},
		{"metadata.google.internal", core.ErrEgressHostDenied},
		{"x.metadata.google.internal", core.ErrEgressHostDenied},
		{"example.123", core.ErrEgressHostDenied},
		{"", core.ErrEgressRequestInvalid},
		{"UPPER.example", core.ErrEgressRequestInvalid},
		{"bad host", core.ErrEgressRequestInvalid},
		{"a..b", core.ErrEgressRequestInvalid},
	}
	for _, tc := range bad {
		err := ValidateHost(tc.host)
		if err == nil || err.Code != tc.code {
			t.Errorf("host %q: got %v want %s", tc.host, err, tc.code)
		}
	}
	if err := ValidateHost("api.example.test"); err != nil {
		t.Errorf("valid host rejected: %v", err)
	}
}

func TestPinnedControlHook(t *testing.T) {
	pinned := netip.MustParseAddr("93.184.216.34")
	ctl := pinnedControl(pinned)
	if err := ctl("tcp4", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("matching destination rejected: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:443", "10.0.0.1:443", "[::1]:443", "93.184.216.34", "bad"} {
		if err := ctl("tcp", addr, nil); err == nil {
			t.Errorf("mismatched destination accepted: %s", addr)
		}
	}
}

func TestSendPinnedTLSAndHeaderFiltering(t *testing.T) {
	var hits int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Host != "api.example.test" || r.Header.Get("x-client") != "test" {
			t.Errorf("unexpected request host=%q client=%q", r.Host, r.Header.Get("x-client"))
		}
		w.Header().Set("Set-Cookie", "s=leak")
		w.Header().Set("WWW-Authenticate", "Bearer leak")
		w.Header().Set("Location", "https://evil.example/")
		w.Header().Set("X-Upstream", "ok")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("echo:" + r.Header.Get("Authorization")))
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	s, res, dialed := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	resp, err := s.Send(baseReq())
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if resp.Status != 200 || string(resp.Body) != "echo:Bearer rail-secret-sentinel" {
		t.Fatalf("unexpected response: %d %q", resp.Status, resp.Body)
	}
	if res.Calls() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.Calls())
	}
	if len(*dialed) != 1 || (*dialed)[0] != "93.184.216.34:443" {
		t.Fatalf("dialed = %v", *dialed)
	}
	for _, h := range resp.Headers {
		switch h.Name {
		case "set-cookie", "www-authenticate", "location":
			t.Fatalf("forbidden response header retained: %s", h.Name)
		}
	}
	st := s.Stats()
	if st.Calls != 1 || st.Deduped != 0 || st.Errors != 0 || st.BytesIn == 0 || st.BytesOut == 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("hits = %d", hits)
	}
}

func TestRedirectBlockedNoFollow(t *testing.T) {
	var hits int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Location", "https://attacker.example/steal")
		w.WriteHeader(307)
		_, _ = w.Write([]byte("redirect body"))
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	s, res, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	_, err := s.Send(baseReq())
	if err == nil || err.Code != core.ErrEgressRedirectBlocked {
		t.Fatalf("expected redirect blocked, got %v", err)
	}
	if strings.Contains(err.Error(), "rail-secret-sentinel") || strings.Contains(err.Error(), "attacker") || strings.Contains(err.Error(), "169.254") {
		t.Fatalf("error leaked detail: %s", err.Error())
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("redirect followed: hits=%d", hits)
	}
	if res.Calls() != 1 {
		t.Fatalf("resolver calls = %d", res.Calls())
	}
	for _, code := range []int{301, 302, 308} {
		status := code
		addr2, pool2 := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://attacker.example/")
			w.WriteHeader(status)
		}), tls.VersionTLS13)
		s2, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr2, pool2, nil)
		if _, err := s2.Send(baseReq()); err == nil || err.Code != core.ErrEgressRedirectBlocked {
			t.Fatalf("status %d: got %v", code, err)
		}
	}
}

func TestSSRFAndRebindingDenied(t *testing.T) {
	cases := [][]netip.Addr{
		{netip.MustParseAddr("169.254.169.254")},
		{netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("10.0.0.1")},
		{netip.MustParseAddr("::ffff:127.0.0.1")},
		{netip.MustParseAddr("100.64.0.1")},
		{netip.MustParseAddr("64:ff9b::a9fe:a9fe")},
		{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.1")},
	}
	for i, addrs := range cases {
		s, res, dialed := newTestSender(t, addrs, "127.0.0.1:1", nil, nil)
		_, err := s.Send(baseReq())
		if err == nil || err.Code != core.ErrEgressHostDenied {
			t.Fatalf("case %d: got %v", i, err)
		}
		if len(*dialed) != 0 {
			t.Fatalf("case %d: dial attempted: %v", i, *dialed)
		}
		if res.Calls() != 1 {
			t.Fatalf("case %d: resolver calls = %d", i, res.Calls())
		}
	}
	// Host literal is rejected before DNS resolution.
	s, res, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "127.0.0.1:1", nil, nil)
	req := baseReq()
	req.Host = "169.254.169.254"
	if _, err := s.Send(req); err == nil || err.Code != core.ErrEgressHostDenied {
		t.Fatalf("literal host: %v", err)
	}
	if res.Calls() != 0 {
		t.Fatalf("resolver called for literal host: %d", res.Calls())
	}
	// TOCTOU rebinding: resolver would return private on the second call.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	rebinding := &rebindResolver{first: netip.MustParseAddr("93.184.216.34"), second: netip.MustParseAddr("127.0.0.1")}
	s2, err2 := New(Config{
		Resolver: rebinding,
		RootCAs:  pool,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "93.184.216.34:443" {
				return nil, errors.New("dial address not pinned: " + address)
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		},
	})
	if err2 != nil {
		t.Fatal(err2)
	}
	if _, err := s2.Send(baseReq()); err != nil {
		t.Fatalf("rebinding request failed: %v", err)
	}
	if rebinding.Calls() != 1 {
		t.Fatalf("resolver called %d times, want 1", rebinding.Calls())
	}
}

type rebindResolver struct {
	mu     sync.Mutex
	calls  int
	first  netip.Addr
	second netip.Addr
}

func (r *rebindResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.mu.Unlock()
	if call == 1 {
		return []netip.Addr{r.first}, nil
	}
	return []netip.Addr{r.second}, nil
}

func (r *rebindResolver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func TestTLS12Rejected(t *testing.T) {
	addr, pool := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}), tls.VersionTLS12)
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	_, err := s.Send(baseReq())
	if err == nil || err.Code != core.ErrEgressFailed {
		t.Fatalf("expected TLS failure, got %v", err)
	}
}

func TestIdempotentDedupeSequentialAndConcurrent(t *testing.T) {
	var hits int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		time.Sleep(60 * time.Millisecond)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("applied"))
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	var wg sync.WaitGroup
	errs := make(chan *core.Error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := s.Send(baseReq())
			if err != nil {
				errs <- err
				return
			}
			if string(resp.Body) != "applied" {
				errs <- &core.Error{Code: "BAD_BODY", Detail: string(resp.Body)}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent send failed: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
	st := s.Stats()
	if st.Deduped != 3 {
		t.Fatalf("deduped = %d, want 3", st.Deduped)
	}
	// Sequential repeat also dedupes.
	if _, err := s.Send(baseReq()); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("sequential repeat hit upstream: %d", got)
	}
}

func TestSlowlorisTimeoutAndConcurrencyLimit(t *testing.T) {
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(200)
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	defer close(release)
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, func(c *Config) {
		c.ResponseHeaderTimeout = 80 * time.Millisecond
		c.RequestTimeout = 400 * time.Millisecond
		c.DialTimeout = 100 * time.Millisecond
		c.TLSHandshakeTimeout = 100 * time.Millisecond
		c.MaxConcurrent = 1
	})
	done := make(chan *core.Error, 1)
	go func() {
		_, err := s.Send(baseReq())
		done <- err
	}()
	// Wait for the first request to occupy the semaphore.
	deadline := time.Now().Add(time.Second)
	for s.Stats().Calls == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	req2 := baseReq()
	req2.IdempotencyKey = [16]byte{9, 9, 9}
	start := time.Now()
	_, err2 := s.Send(req2)
	if err2 == nil || err2.Code != core.ErrEgressFailed {
		t.Fatalf("saturation error: %v", err2)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("saturation not fail-fast: %v", time.Since(start))
	}
	select {
	case err := <-done:
		if err == nil || err.Code != core.ErrEgressFailed {
			t.Fatalf("slowloris request should fail closed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slowloris request did not time out")
	}
}

func TestBodyLimitAndHeaderValidation(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write(make([]byte, 70000))
	})
	addr, pool := newTLSServer(t, handler, tls.VersionTLS13)
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	if _, err := s.Send(baseReq()); err == nil || err.Code != core.ErrEgressFailed {
		t.Fatalf("oversized body accepted: %v", err)
	}
	bad := baseReq()
	bad.Headers = append(bad.Headers, core.UpstreamHeader{Name: "Host", Value: []byte("evil.example")})
	if _, err := s.Send(bad); err == nil || err.Code != core.ErrEgressRequestInvalid {
		t.Fatalf("forbidden header accepted: %v", err)
	}
	bad2 := baseReq()
	bad2.Port = 8443
	if _, err := s.Send(bad2); err == nil || err.Code != core.ErrEgressRequestInvalid {
		t.Fatalf("non-allowlisted port accepted: %v", err)
	}
}
