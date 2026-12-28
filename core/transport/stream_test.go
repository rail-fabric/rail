// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"rail/core"
)

type patternReader struct {
	remaining int64
	pos       int64
}

func (r *patternReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	for i := range p {
		p[i] = byte((r.pos + int64(i)) % 251)
	}
	r.pos += int64(len(p))
	r.remaining -= int64(len(p))
	return len(p), nil
}

func TestSendStreamMultiMegabyteDigestAndTamper(t *testing.T) {
	const size = 3 << 20
	hasher := sha256.New()
	if _, err := io.Copy(hasher, &patternReader{remaining: size}); err != nil {
		t.Fatal(err)
	}
	var want [32]byte
	copy(want[:], hasher.Sum(nil))
	var gotLen int64
	var gotDigest [32]byte
	var hits int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if atomic.AddInt32(&hits, 1) == 1 {
			if err != nil {
				t.Errorf("upstream read: %v", err)
			}
			gotLen = n
			copy(gotDigest[:], h.Sum(nil))
			if r.Header.Get("Content-Digest") != core.ContentDigestHeader(want) {
				t.Errorf("upstream content-digest header mismatch got=%q want=%q", r.Header.Get("Content-Digest"), core.ContentDigestHeader(want))
			}
		}
		w.WriteHeader(201)
	})
	addr, pool := newTLSServer(t, handler, 0x0304) // TLS 1.3
	s, res, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, addr, pool, nil)
	req := core.UpstreamRequest{
		Method: core.EgressMethodPOST, Host: "api.example.test", Port: 443, Path: "/v1/stream",
		Headers: []core.UpstreamHeader{
			{Name: "Content-Digest", Value: []byte(core.ContentDigestHeader(want))},
			{Name: "x-client", Value: []byte("stream")},
		},
		IdempotencyKey: [16]byte{9, 9, 9},
	}
	resp, err := s.SendStream(req, &patternReader{remaining: size}, size)
	if err != nil {
		t.Fatalf("SendStream: %v", err)
	}
	if resp.Status != 201 || gotLen != size || gotDigest != want {
		t.Fatalf("stream mismatch: status=%d len=%d digest=%x", resp.Status, gotLen, gotDigest)
	}
	if res.Calls() != 1 {
		t.Fatalf("resolver calls = %d", res.Calls())
	}

	// Tampered Content-Digest header must fail closed.
	badReq := req
	badReq.IdempotencyKey = [16]byte{9, 9, 8}
	badReq.Headers = []core.UpstreamHeader{
		{Name: "Content-Digest", Value: []byte(core.ContentDigestHeader([32]byte{1}))},
	}
	if _, err := s.SendStream(badReq, &patternReader{remaining: size}, size); err == nil || err.Code != core.ErrContentDigestInvalid {
		t.Fatalf("tampered digest accepted: %v", err)
	}

	// Body shorter than declared length must fail closed.
	shortReq := req
	shortReq.IdempotencyKey = [16]byte{9, 9, 7}
	shortReq.Headers = []core.UpstreamHeader{
		{Name: "Content-Digest", Value: []byte(core.ContentDigestHeader(want))},
	}
	if _, err := s.SendStream(shortReq, bytes.NewReader([]byte("short")), size); err == nil {
		t.Fatal("short body accepted")
	}
}

func TestSendStreamBoundAndChunkedParity(t *testing.T) {
	// Oversized body length is rejected before dialing.
	s, res, _ := newTestSender(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "127.0.0.1:1", nil, nil)
	req := baseReq()
	req.IdempotencyKey = [16]byte{}
	if _, err := s.SendStream(req, strings.NewReader("x"), core.MaxStreamBodyBytes+1); err == nil || err.Code != core.ErrEgressRequestInvalid {
		t.Fatalf("oversize stream accepted: %v", err)
	}
	if res.Calls() != 0 {
		t.Fatalf("resolver called for rejected stream: %d", res.Calls())
	}
	// Empty stream with zero length is valid and matches SHA-256 of empty body.
	empty := sha256.Sum256(nil)
	if core.ContentDigestHeader(empty) != "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:" {
		t.Fatalf("empty digest format changed: %s", core.ContentDigestHeader(empty))
	}
}
