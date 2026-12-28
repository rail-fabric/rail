// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStreamContentDigestParityAndBound(t *testing.T) {
	payload := bytes.Repeat([]byte("rail-stream-digest-0123456789abcdef"), 200000) // ~6.4 MiB
	want := sha256.Sum256(payload)
	got, n, err := StreamContentDigest(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(payload)) || got != want {
		t.Fatalf("stream digest mismatch: n=%d want=%d digest=%x", n, len(payload), got)
	}
	// One byte over the bound must fail closed without retaining the body.
	if _, _, err := StreamContentDigest(bytes.NewReader(payload), int64(len(payload)-1)); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("oversize stream accepted: %v", err)
	}
	// Chunked writer parity with ContentDigestHeader.
	w := NewContentDigestWriter()
	for i := 0; i < len(payload); i += 4096 {
		end := i + 4096
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := w.Write(payload[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	d, n2 := w.Digest()
	if d != want || n2 != int64(len(payload)) || w.Header() != ContentDigestHeader(want) {
		t.Fatalf("writer parity failed: n=%d header=%s", n2, w.Header())
	}
}

func TestClearingMiddlewareStreamsLargePayloadAndRejectsTamper(t *testing.T) {
	env := newClearingEnv(t, false, false)
	body := bytes.Repeat([]byte(`{"query":"streaming-multi-megabyte-payload"}`), 130000) // ~5.6 MiB
	if len(body) < 5<<20 {
		t.Fatalf("test body too small: %d", len(body))
	}
	if _, err := env.send(t, 0x91, body, nil); err != nil {
		t.Fatalf("send large body: %v", err)
	}
	_, ks := env.trustBundle(t)
	mw, merr := NewClearingMiddleware(ClearingMiddlewareConfig{Trust: ks, ReplayWindow: -1, MaxBodyBytes: MaxStreamBodyBytes})
	if merr != nil {
		t.Fatal(merr)
	}
	var received int64
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		received = n
		w.WriteHeader(http.StatusNoContent)
	}))
	headers := func() map[string]string {
		return map[string]string{
			"Content-Type":          "application/json",
			"X-Test":                "abc",
			"Rail-Clearing-Receipt": env.header(ClearingHeaderReceipt),
			"Content-Digest":        env.header(ClearingHeaderContentDigest),
		}
	}
	build := func(b []byte, chunked bool) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(b))
		if chunked {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		}
		for k, v := range headers() {
			req.Header.Set(k, v)
		}
		return req
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, build(body, false))
	if rec.Code != http.StatusNoContent || received != int64(len(body)) {
		t.Fatalf("large body rejected: code=%d received=%d body=%s", rec.Code, received, rec.Body.String())
	}
	// Chunked transfer encoding must verify identically.
	received = 0
	recChunked := httptest.NewRecorder()
	handler.ServeHTTP(recChunked, build(body, true))
	if recChunked.Code != http.StatusNoContent || received != int64(len(body)) {
		t.Fatalf("chunked large body rejected: code=%d received=%d body=%s", recChunked.Code, received, recChunked.Body.String())
	}
	// Mid-stream body tampering must fail closed with 403 CONTENT_DIGEST_INVALID.
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)/2] ^= 0xff
	recTamper := httptest.NewRecorder()
	handler.ServeHTTP(recTamper, build(tampered, true))
	if recTamper.Code != http.StatusForbidden || !strings.Contains(recTamper.Body.String(), ErrContentDigestInvalid) {
		t.Fatalf("tampered body accepted: %d %s", recTamper.Code, recTamper.Body.String())
	}
	// The original body still works after a tampered request (no replay state
	// poisoning before verification).
	received = 0
	recAgain := httptest.NewRecorder()
	handler.ServeHTTP(recAgain, build(body, false))
	if recAgain.Code != http.StatusNoContent || received != int64(len(body)) {
		t.Fatalf("valid body after tamper failed: %d %s", recAgain.Code, recAgain.Body.String())
	}
}
