// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"testing"

	"rail/core"
)

func BenchmarkValidateHost(b *testing.B) {
	for _, host := range []string{"api.example.test", "127.0.0.1", "metadata.google.internal", "a.b.c.d.example"} {
		b.Run(host, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = ValidateHost(host)
			}
		})
	}
}

func BenchmarkIsPublicIP(b *testing.B) {
	for _, s := range []string{"93.184.216.34", "169.254.169.254", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(s)
		b.Run(s, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = IsPublicIP(ip)
			}
		})
	}
}

func BenchmarkSendDeniedHost(b *testing.B) {
	s, _, _ := newTestSender(b, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "127.0.0.1:1", nil, func(c *Config) {
		c.AllowHosts = []string{"api.example.test"}
	})
	req := baseReq()
	req.Host = "169.254.169.254"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Send(req); err == nil || err.Code != core.ErrEgressHostDenied {
			b.Fatalf("expected host denial, got %v", err)
		}
	}
}

func BenchmarkSendPinnedTLS13(b *testing.B) {
	srv, pool := newTLSServer(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}), 0)
	s, _, _ := newTestSender(b, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, srv, pool, nil)
	req := baseReq()
	req.IdempotencyKey = [16]byte{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := s.Send(req)
		if err != nil || string(resp.Body) != "ok" {
			b.Fatalf("send failed: %v", err)
		}
	}
}

func BenchmarkSendIdempotentReplay(b *testing.B) {
	srv, pool := newTLSServer(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), 0)
	s, _, _ := newTestSender(b, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, srv, pool, nil)
	req := baseReq()
	if _, err := s.Send(req); err != nil {
		b.Fatalf("warm-up failed: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := s.Send(req)
		if err != nil || string(resp.Body) != "ok" {
			b.Fatalf("replay failed: %v", err)
		}
	}
	if got := s.Stats(); got.Calls != 1 || got.Deduped != uint64(b.N) {
		b.Fatalf("unexpected stats: %+v", got)
	}
}

// TestDeniedPathsZeroAlloc enforces SPEC-005 S4: rejected requests perform no
// heap allocation on the validation denial paths.
func TestDeniedPathsZeroAlloc(t *testing.T) {
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "127.0.0.1:1", nil, func(c *Config) {
		c.AllowHosts = []string{"api.example.test"}
	})
	cases := []struct {
		name   string
		mutate func(*core.UpstreamRequest)
		code   string
	}{
		{"method", func(r *core.UpstreamRequest) { r.Method = 99 }, core.ErrEgressRequestInvalid},
		{"host empty", func(r *core.UpstreamRequest) { r.Host = "" }, core.ErrEgressRequestInvalid},
		{"host ip literal", func(r *core.UpstreamRequest) { r.Host = "127.0.0.1" }, core.ErrEgressHostDenied},
		{"host ipv6 literal", func(r *core.UpstreamRequest) { r.Host = "[::1]" }, core.ErrEgressHostDenied},
		{"host metadata", func(r *core.UpstreamRequest) { r.Host = "metadata.google.internal" }, core.ErrEgressHostDenied},
		{"host localhost", func(r *core.UpstreamRequest) { r.Host = "localhost" }, core.ErrEgressHostDenied},
		{"host numeric", func(r *core.UpstreamRequest) { r.Host = "2130706433" }, core.ErrEgressHostDenied},
		{"host uppercase", func(r *core.UpstreamRequest) { r.Host = "API.example.test" }, core.ErrEgressRequestInvalid},
		{"host bad label", func(r *core.UpstreamRequest) { r.Host = "-bad.example.test" }, core.ErrEgressRequestInvalid},
		{"host allowlist", func(r *core.UpstreamRequest) { r.Host = "other.example.test" }, core.ErrEgressHostDenied},
		{"port", func(r *core.UpstreamRequest) { r.Port = 8443 }, core.ErrEgressRequestInvalid},
		{"path traversal", func(r *core.UpstreamRequest) { r.Path = "/a/../b" }, core.ErrEgressRequestInvalid},
		{"body length", func(r *core.UpstreamRequest) { r.Body = make([]byte, core.EgressMaxBodyLen+1) }, core.ErrEgressRequestInvalid},
		{"header count", func(r *core.UpstreamRequest) { r.Headers = make([]core.UpstreamHeader, core.EgressMaxHeaders+1) }, core.ErrEgressRequestInvalid},
		{"header forbidden", func(r *core.UpstreamRequest) { r.Headers = []core.UpstreamHeader{{Name: "Host", Value: []byte("x")}} }, core.ErrEgressRequestInvalid},
		{"header invalid name", func(r *core.UpstreamRequest) {
			r.Headers = []core.UpstreamHeader{{Name: "bad header", Value: []byte("x")}}
		}, core.ErrEgressRequestInvalid},
		{"header invalid value", func(r *core.UpstreamRequest) {
			r.Headers = []core.UpstreamHeader{{Name: "X-Test", Value: []byte{0x01}}}
		}, core.ErrEgressRequestInvalid},
	}
	for _, tc := range cases {
		req := baseReq()
		tc.mutate(&req)
		var last *core.Error
		allocs := testing.AllocsPerRun(200, func() {
			_, last = s.Send(req)
		})
		if last == nil || last.Code != tc.code {
			t.Fatalf("%s: expected code %s, got %v", tc.name, tc.code, last)
		}
		if allocs != 0 {
			t.Errorf("%s: denied path allocated %.1f objects/op", tc.name, allocs)
		}
	}
}

// TestModelIdempotencyLinearization is a deterministic model test of the
// idempotency table: for any interleaving, each key reaches the upstream at
// most once and every caller observes an identical response.
func TestModelIdempotencyLinearization(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	srv, pool := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		mu.Lock()
		hits[string(body)]++
		mu.Unlock()
		_, _ = w.Write(append([]byte("echo:"), body...))
	}), 0)
	s, _, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, srv, pool, func(c *Config) {
		c.MaxConcurrent = 16
		c.MaxIdempotency = 64
	})
	const keys = 8
	const repeats = 6
	type result struct {
		key  byte
		body string
		err  *core.Error
	}
	results := make(chan result, keys*repeats)
	var wg sync.WaitGroup
	for round := 0; round < repeats; round++ {
		for k := 0; k < keys; k++ {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				req := baseReq()
				req.Body = []byte(fmt.Sprintf("k%d", k))
				req.IdempotencyKey = [16]byte{byte(k + 1)}
				resp, err := s.Send(req)
				results <- result{key: byte(k), body: string(resp.Body), err: err}
			}(k)
		}
	}
	wg.Wait()
	close(results)
	seen := 0
	for r := range results {
		seen++
		if r.err != nil {
			t.Fatalf("key %d: unexpected error %v", r.key, r.err)
		}
		want := fmt.Sprintf("echo:k%d", r.key)
		if r.body != want {
			t.Fatalf("key %d: body %q, want %q", r.key, r.body, want)
		}
	}
	if seen != keys*repeats {
		t.Fatalf("results %d, want %d", seen, keys*repeats)
	}
	for k := 0; k < keys; k++ {
		key := fmt.Sprintf("k%d", k)
		if hits[key] != 1 {
			t.Errorf("upstream hits for %s = %d, want 1", key, hits[key])
		}
	}
	st := s.Stats()
	if st.Calls != keys || st.Deduped != keys*(repeats-1) || st.Errors != 0 {
		t.Errorf("stats = %+v, want calls=%d deduped=%d errors=0", st, keys, keys*(repeats-1))
	}
}
