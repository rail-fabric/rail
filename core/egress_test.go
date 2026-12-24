// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"strings"
	"testing"
)

func baseEgressReq() *EgressRequest {
	var w, s, idem [16]byte
	var rd [32]byte
	w[0], s[0], idem[0], rd[0] = 1, 2, 3, 4
	idem[15] = 0xaa
	return &EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/items?x=1",
		Headers:    []EgressHeader{{Name: "x-client", Value: "rail"}, {Name: "content-type", Value: "application/json"}},
		Body:       []byte(`{"a":1}`),
		WorkloadID: w, SecretID: s, IdempotencyKey: idem, RequestDigest: rd,
	}
}

func TestEgressRequestRoundTripAndLayout(t *testing.T) {
	req := baseEgressReq()
	raw, err := EncodeEgressRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < EgressRequestHeaderSize || len(raw) > EgressRequestMaxBytes {
		t.Fatalf("encoded length %d", len(raw))
	}
	if string(raw[0:8]) != EgressRequestMagic || raw[8] != 1 || raw[9] != 1 || le16(raw[10:12]) != 0 {
		t.Fatal("request header magic/version/kind/flags")
	}
	if le32(raw[12:16]) != uint32(len(raw)) {
		t.Fatal("request total_len")
	}
	if raw[16] != EgressMethodPOST || raw[17] != 1 {
		t.Fatal("request method/scheme")
	}
	if le16(raw[18:20]) != uint16(len(req.Host)) || le16(raw[20:22]) != 443 ||
		le16(raw[22:24]) != uint16(len(req.Path)) || le16(raw[24:26]) != 2 || le16(raw[26:28]) != 0 {
		t.Fatal("request lengths")
	}
	if le32(raw[28:32]) != uint32(len(req.Body)) {
		t.Fatal("request body_len")
	}
	for i := 112; i < 128; i++ {
		if raw[i] != 0 {
			t.Fatal("request reserved1 nonzero")
		}
	}
	dec, derr := DecodeEgressRequest(raw)
	if derr != nil {
		t.Fatal(derr)
	}
	if dec.Method != req.Method || dec.Scheme != req.Scheme || dec.Host != req.Host || dec.Port != req.Port ||
		dec.Path != req.Path || len(dec.Headers) != 2 || !bytes.Equal(dec.Body, req.Body) ||
		dec.WorkloadID != req.WorkloadID || dec.SecretID != req.SecretID ||
		dec.IdempotencyKey != req.IdempotencyKey || dec.RequestDigest != req.RequestDigest {
		t.Fatalf("decoded request mismatch: %+v", dec)
	}
	re, err := EncodeEgressRequest(dec)
	if err != nil || !bytes.Equal(re, raw) {
		t.Fatalf("non-canonical re-encode: %v", err)
	}
	// Empty header list and empty body are valid.
	min := baseEgressReq()
	min.Headers = nil
	min.Body = nil
	min.Method = EgressMethodGET
	rawMin, err := EncodeEgressRequest(min)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEgressRequest(rawMin); err != nil {
		t.Fatal(err)
	}
}

func TestEgressRequestValidationRejections(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*EgressRequest)
		code string
	}{
		{"method0", func(r *EgressRequest) { r.Method = 0 }, ErrEgressRequestInvalid},
		{"method6", func(r *EgressRequest) { r.Method = 6 }, ErrEgressRequestInvalid},
		{"scheme0", func(r *EgressRequest) { r.Scheme = 0 }, ErrEgressRequestInvalid},
		{"scheme2", func(r *EgressRequest) { r.Scheme = 2 }, ErrEgressRequestInvalid},
		{"port0", func(r *EgressRequest) { r.Port = 0 }, ErrEgressRequestInvalid},
		{"zero_workload", func(r *EgressRequest) { r.WorkloadID = [16]byte{} }, ErrEgressRequestInvalid},
		{"zero_secret", func(r *EgressRequest) { r.SecretID = [16]byte{} }, ErrEgressRequestInvalid},
		{"zero_idem", func(r *EgressRequest) { r.IdempotencyKey = [16]byte{} }, ErrEgressRequestInvalid},
		{"zero_digest", func(r *EgressRequest) { r.RequestDigest = [32]byte{} }, ErrEgressRequestInvalid},
		{"host_empty", func(r *EgressRequest) { r.Host = "" }, ErrEgressRequestInvalid},
		{"host_long", func(r *EgressRequest) { r.Host = strings.Repeat("a", 254) }, ErrEgressRequestInvalid},
		{"host_upper", func(r *EgressRequest) { r.Host = "API.example.test" }, ErrEgressRequestInvalid},
		{"host_trailing_dot", func(r *EgressRequest) { r.Host = "api.example.test." }, ErrEgressRequestInvalid},
		{"host_double_dot", func(r *EgressRequest) { r.Host = "api..example.test" }, ErrEgressRequestInvalid},
		{"host_leading_hyphen", func(r *EgressRequest) { r.Host = "-api.example.test" }, ErrEgressRequestInvalid},
		{"host_trailing_hyphen", func(r *EgressRequest) { r.Host = "api.example.test-" }, ErrEgressRequestInvalid},
		{"host_label_long", func(r *EgressRequest) { r.Host = strings.Repeat("a", 64) + ".test" }, ErrEgressRequestInvalid},
		{"host_userinfo", func(r *EgressRequest) { r.Host = "user@api.example.test" }, ErrEgressRequestInvalid},
		{"host_percent", func(r *EgressRequest) { r.Host = "api%2eexample.test" }, ErrEgressRequestInvalid},
		{"host_backslash", func(r *EgressRequest) { r.Host = `api\example.test` }, ErrEgressRequestInvalid},
		{"host_space", func(r *EgressRequest) { r.Host = "api example.test" }, ErrEgressRequestInvalid},
		{"host_port", func(r *EgressRequest) { r.Host = "api.example.test:443" }, ErrEgressHostDenied},
		{"host_ipv4", func(r *EgressRequest) { r.Host = "169.254.169.254" }, ErrEgressHostDenied},
		{"host_ipv4_public", func(r *EgressRequest) { r.Host = "93.184.216.34" }, ErrEgressHostDenied},
		{"host_ipv6", func(r *EgressRequest) { r.Host = "[::1]" }, ErrEgressHostDenied},
		{"host_ipv6_bare", func(r *EgressRequest) { r.Host = "::1" }, ErrEgressHostDenied},
		{"host_ipv4_mapped", func(r *EgressRequest) { r.Host = "[::ffff:127.0.0.1]" }, ErrEgressHostDenied},
		{"host_nat64", func(r *EgressRequest) { r.Host = "[64:ff9b::7f00:1]" }, ErrEgressHostDenied},
		{"host_localhost", func(r *EgressRequest) { r.Host = "localhost" }, ErrEgressHostDenied},
		{"host_sub_localhost", func(r *EgressRequest) { r.Host = "foo.localhost" }, ErrEgressHostDenied},
		{"host_metadata", func(r *EgressRequest) { r.Host = "metadata.google.internal" }, ErrEgressHostDenied},
		{"host_numeric_tld", func(r *EgressRequest) { r.Host = "example.123" }, ErrEgressHostDenied},
		{"path_empty", func(r *EgressRequest) { r.Path = "" }, ErrEgressRequestInvalid},
		{"path_relative", func(r *EgressRequest) { r.Path = "v1/items" }, ErrEgressRequestInvalid},
		{"path_long", func(r *EgressRequest) { r.Path = "/" + strings.Repeat("a", 2048) }, ErrEgressRequestInvalid},
		{"path_hash", func(r *EgressRequest) { r.Path = "/v1#frag" }, ErrEgressRequestInvalid},
		{"path_backslash", func(r *EgressRequest) { r.Path = `/v1\items` }, ErrEgressRequestInvalid},
		{"path_percent", func(r *EgressRequest) { r.Path = "/v1%2fitems" }, ErrEgressRequestInvalid},
		{"path_space", func(r *EgressRequest) { r.Path = "/v1 items" }, ErrEgressRequestInvalid},
		{"path_dotdot", func(r *EgressRequest) { r.Path = "/v1/../admin" }, ErrEgressRequestInvalid},
		{"path_dotdot_tail", func(r *EgressRequest) { r.Path = "/v1/.." }, ErrEgressRequestInvalid},
		{"header_upper", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "X-Client", Value: "a"}} }, ErrEgressRequestInvalid},
		{"header_underscore", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "x_client", Value: "a"}} }, ErrEgressRequestInvalid},
		{"header_empty_name", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "", Value: "a"}} }, ErrEgressRequestInvalid},
		{"header_long_name", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: strings.Repeat("a", 65), Value: "a"}} }, ErrEgressRequestInvalid},
		{"header_duplicate", func(r *EgressRequest) {
			r.Headers = []EgressHeader{{Name: "x-a", Value: "1"}, {Name: "x-a", Value: "2"}}
		}, ErrEgressRequestInvalid},
		{"header_value_cr", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "x-a", Value: "a\rb"}} }, ErrEgressRequestInvalid},
		{"header_value_lf", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "x-a", Value: "a\nb"}} }, ErrEgressRequestInvalid},
		{"header_value_del", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "x-a", Value: "a\x7fb"}} }, ErrEgressRequestInvalid},
		{"header_value_long", func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: "x-a", Value: strings.Repeat("a", 1025)}} }, ErrEgressRequestInvalid},
		{"body_too_large", func(r *EgressRequest) { r.Body = make([]byte, EgressMaxBodyLen+1) }, ErrEgressRequestInvalid},
	}
	forbidden := []string{"host", "authorization", "proxy-authorization", "cookie", "set-cookie", "content-length",
		"transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "proxy-connection"}
	for _, name := range forbidden {
		cases = append(cases, struct {
			name string
			mut  func(*EgressRequest)
			code string
		}{"forbidden_" + name, func(r *EgressRequest) { r.Headers = []EgressHeader{{Name: name, Value: "v"}} }, ErrEgressRequestInvalid})
	}
	if _, err := EncodeEgressRequest(nil); err == nil {
		t.Fatal("nil request accepted")
	}
	for _, c := range cases {
		req := baseEgressReq()
		c.mut(req)
		if _, err := EncodeEgressRequest(req); err == nil || err.Code != c.code {
			t.Fatalf("%s: expected %s got %v", c.name, c.code, err)
		}
	}
	// Too many headers.
	req := baseEgressReq()
	req.Headers = make([]EgressHeader, 65)
	for i := range req.Headers {
		req.Headers[i] = EgressHeader{Name: "x-h" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Value: "v"}
	}
	if _, err := EncodeEgressRequest(req); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatalf("too many headers: %v", err)
	}
	// Total request length cap (128 header + >65536 body/headers not possible via body alone).
	big := baseEgressReq()
	big.Host = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 60)
	big.Path = "/" + strings.Repeat("p", 2000)
	big.Headers = make([]EgressHeader, 60)
	for i := range big.Headers {
		big.Headers[i] = EgressHeader{Name: "x-h" + string(rune('a'+i%26)), Value: strings.Repeat("v", 1024)}
	}
	if _, err := EncodeEgressRequest(big); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatalf("oversize total accepted: %v", err)
	}
}

func TestEgressRequestDecodeRejections(t *testing.T) {
	raw, err := EncodeEgressRequest(baseEgressReq())
	if err != nil {
		t.Fatal(err)
	}
	muts := []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:EgressRequestHeaderSize-1] }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"trailing", func(b []byte) []byte { return append(append([]byte{}, b...), 0) }},
		{"magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"version", func(b []byte) []byte { b[8] = 2; return b }},
		{"kind", func(b []byte) []byte { b[9] = 2; return b }},
		{"flags", func(b []byte) []byte { b[10] = 1; return b }},
		{"reserved0", func(b []byte) []byte { b[26] = 1; return b }},
		{"reserved1", func(b []byte) []byte { b[112] = 1; return b }},
		{"total_len", func(b []byte) []byte { b[12]++; return b }},
		{"host_len_zero", func(b []byte) []byte { b[18] = 0; b[19] = 0; return b }},
		{"host_len_large", func(b []byte) []byte { b[18] = 0xff; b[19] = 0xff; return b }},
		{"header_count_large", func(b []byte) []byte { b[24] = 65; return b }},
		{"body_len_mismatch", func(b []byte) []byte { b[28]++; return b }},
		{"method", func(b []byte) []byte { b[16] = 9; return b }},
		{"scheme", func(b []byte) []byte { b[17] = 2; return b }},
		{"port_zero", func(b []byte) []byte { b[20] = 0; b[21] = 0; return b }},
		{"host_char", func(b []byte) []byte {
			off := EgressRequestHeaderSize
			b[off] = 'A'
			return b
		}},
		{"path_char", func(b []byte) []byte {
			off := EgressRequestHeaderSize + len("api.example.test")
			b[off] = 'x'
			return b
		}},
		{"header_name_len_zero", func(b []byte) []byte {
			off := EgressRequestHeaderSize + len("api.example.test") + len("/v1/items?x=1")
			b[off] = 0
			b[off+1] = 0
			return b
		}},
		{"header_value_len_large", func(b []byte) []byte {
			off := EgressRequestHeaderSize + len("api.example.test") + len("/v1/items?x=1")
			b[off+2] = 0xff
			b[off+3] = 0xff
			return b
		}},
	}
	for _, m := range muts {
		mut := m.mut(append([]byte(nil), raw...))
		if _, derr := DecodeEgressRequest(mut); derr == nil {
			t.Fatalf("decode mutation %s accepted", m.name)
		}
	}
}

func TestEgressResponseRoundTripAndRejections(t *testing.T) {
	resp := &EgressResponse{
		Status:  200,
		Headers: []EgressHeader{{Name: "content-type", Value: "text/plain"}, {Name: "x-ok", Value: "yes"}},
		Body:    []byte("hello"),
	}
	raw, err := EncodeEgressResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw[0:8]) != EgressResponseMagic || raw[8] != 1 || raw[9] != 1 || le16(raw[10:12]) != 0 ||
		le32(raw[12:16]) != uint32(len(raw)) || le16(raw[16:18]) != 200 || le16(raw[18:20]) != 2 || le32(raw[20:24]) != 5 {
		t.Fatal("response header layout")
	}
	dec, derr := DecodeEgressResponse(raw)
	if derr != nil {
		t.Fatal(derr)
	}
	if dec.Status != 200 || len(dec.Headers) != 2 || !bytes.Equal(dec.Body, resp.Body) || !bytes.Equal(dec.Encoded, raw) {
		t.Fatalf("decoded response: %+v", dec)
	}
	re, err := EncodeEgressResponse(dec)
	if err != nil || !bytes.Equal(re, raw) {
		t.Fatal("response re-encode mismatch")
	}
	// Status and header rejections.
	bad := []*EgressResponse{
		nil,
		{Status: 99},
		{Status: 600},
		{Status: 300},
		{Status: 301},
		{Status: 399},
		{Status: 200, Headers: []EgressHeader{{Name: "www-authenticate", Value: "x"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "set-cookie", Value: "x"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "proxy-authenticate", Value: "x"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "content-length", Value: "5"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "connection", Value: "close"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "Bad", Value: "x"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "x-a", Value: "a\nb"}}},
		{Status: 200, Body: make([]byte, EgressMaxBodyLen+1)},
	}
	for i, b := range bad {
		if _, e := EncodeEgressResponse(b); e == nil {
			t.Fatalf("bad response %d accepted", i)
		}
	}
	if _, e := EncodeEgressResponse(&EgressResponse{Status: 302}); e == nil || e.Code != ErrEgressRedirectBlocked {
		t.Fatalf("302 code: %v", e)
	}
	// Decode mutations.
	muts := []func([]byte) []byte{
		func(b []byte) []byte { return b[:31] },
		func(b []byte) []byte { return append(append([]byte{}, b...), 0) },
		func(b []byte) []byte { b[0] = 'X'; return b },
		func(b []byte) []byte { b[8] = 2; return b },
		func(b []byte) []byte { b[9] = 2; return b },
		func(b []byte) []byte { b[10] = 1; return b },
		func(b []byte) []byte { b[24] = 1; return b },
		func(b []byte) []byte { b[12]++; return b },
		func(b []byte) []byte { b[16] = 99; return b },
		func(b []byte) []byte { b[16] = 0x2c; b[17] = 0x01; return b },
		func(b []byte) []byte { b[18] = 65; return b },
		func(b []byte) []byte { b[20]++; return b },
		func(b []byte) []byte { b[32] = 'Z'; return b },
	}
	for i, m := range muts {
		mut := m(append([]byte(nil), raw...))
		if _, derr := DecodeEgressResponse(mut); derr == nil {
			t.Fatalf("response decode mutation %d accepted", i)
		}
	}
}

func TestJITInjectInjectionRedactionAndRefusal(t *testing.T) {
	req := baseEgressReq()
	req.Headers = []EgressHeader{{Name: "x-client", Value: "rail"}}
	secret := []byte("s3cr3t-value-123")
	sender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		authCount := 0
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				authCount++
				if string(h.Value) != "Bearer "+string(secret) {
					t.Errorf("injected header value mismatch")
				}
			}
			if h.Name == "x-client" && string(h.Value) != "rail" {
				t.Errorf("caller header lost")
			}
		}
		if authCount != 1 {
			t.Errorf("expected exactly one injected header, got %d", authCount)
		}
		if up.IdempotencyKey != req.IdempotencyKey {
			t.Errorf("idempotency key not propagated")
		}
		if up.Host != req.Host || up.Port != req.Port || up.Path != req.Path || up.Method != req.Method || !bytes.Equal(up.Body, req.Body) {
			t.Errorf("upstream request mismatch")
		}
		return UpstreamResponse{
			Status: 200,
			Headers: []EgressHeader{
				{Name: "x-echo", Value: "Bearer " + string(secret)},
				{Name: "x-plain", Value: "Bearer " + string(secret) + " tail"},
				{Name: "x-multi", Value: string(secret) + "," + string(secret)},
				{Name: "www-authenticate", Value: "Bearer " + string(secret)},
				{Name: "proxy-authenticate", Value: "Basic " + string(secret)},
				{Name: "set-cookie", Value: "s=Bearer " + string(secret)},
				{Name: "connection", Value: "close"},
				{Name: "content-length", Value: "10"},
			},
			Body: []byte("prefix Bearer " + string(secret) + " and " + string(secret) + " end"),
		}, nil
	})
	res, err := jitInject("Authorization", "Bearer ", secret, req, sender)
	if err != nil {
		t.Fatal(err)
	}
	if sender.Calls() != 1 || sender.Applied() != 1 {
		t.Fatalf("sender calls=%d applied=%d", sender.Calls(), sender.Applied())
	}
	if res.Status != 200 {
		t.Fatalf("status %d", res.Status)
	}
	if string(res.Body) != "prefix [REDACTED] and [REDACTED] end" {
		t.Fatalf("body not fully redacted: %q", res.Body)
	}
	if len(res.Encoded) == 0 || ContainsSecretBytes(res.Encoded, secret) {
		t.Fatal("secret leaked in encoded response")
	}
	got := map[string]string{}
	for _, h := range res.Headers {
		got[h.Name] = h.Value
		if ContainsSecretBytes([]byte(h.Value), secret) {
			t.Fatalf("secret leaked in header %s", h.Name)
		}
	}
	if got["x-echo"] != "[REDACTED]" || got["x-plain"] != "[REDACTED] tail" || got["x-multi"] != "[REDACTED],[REDACTED]" {
		t.Fatalf("header redaction mismatch: %+v", got)
	}
	for _, dropped := range []string{"www-authenticate", "proxy-authenticate", "set-cookie", "connection", "content-length"} {
		if _, exists := got[dropped]; exists {
			t.Fatalf("header %s not dropped", dropped)
		}
	}
	dec, derr := DecodeEgressResponse(res.Encoded)
	if derr != nil || string(dec.Body) != string(res.Body) {
		t.Fatalf("encoded response invalid: %v", derr)
	}
	// Redirect statuses are refused without a second call and without Location echo.
	for _, status := range []uint16{300, 301, 302, 303, 307, 308, 399} {
		redirectSender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
			return UpstreamResponse{Status: status, Headers: []EgressHeader{{Name: "location", Value: "http://169.254.169.254/latest"}}, Body: []byte("moved")}, nil
		})
		_, rerr := jitInject("Authorization", "Bearer ", secret, req, redirectSender)
		if rerr == nil || rerr.Code != ErrEgressRedirectBlocked {
			t.Fatalf("status %d: %v", status, rerr)
		}
		if redirectSender.Calls() != 1 {
			t.Fatalf("status %d: sender followed redirect (%d calls)", status, redirectSender.Calls())
		}
		if strings.Contains(rerr.Error(), "169.254") || ContainsSecretBytes([]byte(rerr.Error()), secret) || strings.Contains(rerr.Error(), "location") {
			t.Fatalf("redirect error leaked details: %s", rerr.Error())
		}
	}
	// Sender error details are replaced by static codes.
	leakySender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		return UpstreamResponse{}, errCode(ErrEgressFailed, "upstream echoed "+string(secret))
	})
	_, lerr := jitInject("Authorization", "Bearer ", secret, req, leakySender)
	if lerr == nil || lerr.Code != ErrEgressFailed || ContainsSecretBytes([]byte(lerr.Error()), secret) {
		t.Fatalf("sender error leak: %v", lerr)
	}
	blockedSender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		return UpstreamResponse{}, errCode(ErrEgressRedirectBlocked, "redirect refused")
	})
	if _, berr := jitInject("Authorization", "Bearer ", secret, req, blockedSender); berr == nil || berr.Code != ErrEgressRedirectBlocked {
		t.Fatalf("sender redirect blocked error: %v", berr)
	}
	// Invalid upstream status and malformed upstream headers fail closed.
	badResponses := []UpstreamResponse{
		{Status: 99},
		{Status: 600},
		{Status: 200, Headers: []EgressHeader{{Name: "Bad_Name", Value: "x"}}},
		{Status: 200, Headers: []EgressHeader{{Name: "x-a", Value: "a\nb"}}},
		{Status: 200, Headers: make([]EgressHeader, 65)},
		{Status: 200, Headers: []EgressHeader{{Name: "x-a", Value: strings.Repeat("v", 1025)}}},
		{Status: 200, Body: make([]byte, EgressResponseMaxBytes+1)},
		{Status: 200, Headers: []EgressHeader{{Name: "x-a", Value: strings.Repeat("v", 1024) + string(secret)}}},
		{Status: 200, Body: bytes.Repeat([]byte("a"), EgressMaxBodyLen-2)},
	}
	for i, br := range badResponses {
		s := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) { return br, nil })
		if i == len(badResponses)-1 {
			// Force redaction growth beyond the body cap.
			br.Body = append(bytes.Repeat([]byte("a"), EgressMaxBodyLen-len(secret)), secret...)
		}
		_, e := jitInject("Authorization", "Bearer ", secret, req, s)
		if e == nil || e.Code != ErrEgressFailed {
			t.Fatalf("bad upstream response %d: %v", i, e)
		}
	}
	// Nil arguments and invalid header/prefix.
	if _, e := jitInject("Authorization", "Bearer ", secret, nil, sender); e == nil {
		t.Fatal("nil request accepted")
	}
	if _, e := jitInject("Authorization", "Bearer ", secret, req, nil); e == nil {
		t.Fatal("nil sender accepted")
	}
	if _, e := jitInject("Bad Header", "", secret, req, sender); e == nil {
		t.Fatal("invalid header name accepted")
	}
	if _, e := jitInject("Authorization", "Bad\nPrefix", secret, req, sender); e == nil {
		t.Fatal("invalid prefix accepted")
	}
}

func TestMemorySenderIdempotency(t *testing.T) {
	s := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		return UpstreamResponse{Status: 201, Body: []byte("ok")}, nil
	})
	req := UpstreamRequest{Method: EgressMethodPOST, Host: "api.example.test", Port: 443, Path: "/x"}
	req.IdempotencyKey[0] = 1
	r1, err := s.Send(req)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.Send(req)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Status != 201 || r2.Status != 201 || string(r1.Body) != "ok" || string(r2.Body) != "ok" {
		t.Fatalf("responses: %+v %+v", r1, r2)
	}
	if s.Calls() != 2 || s.Applied() != 1 {
		t.Fatalf("calls=%d applied=%d", s.Calls(), s.Applied())
	}
	req.IdempotencyKey[0] = 2
	if _, err := s.Send(req); err != nil {
		t.Fatal(err)
	}
	if s.Applied() != 2 {
		t.Fatalf("second effect not applied: %d", s.Applied())
	}
	// Default handler.
	d := NewMemorySender(nil)
	req.IdempotencyKey[0] = 3
	dr, err := d.Send(req)
	if err != nil || dr.Status != 200 {
		t.Fatalf("default sender: %+v %v", dr, err)
	}
}
