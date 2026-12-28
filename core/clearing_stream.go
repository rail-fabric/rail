// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"hash"
	"io"
)

// ContentDigestWriter computes an RFC 9530 SHA-256 Content-Digest while
// streaming bytes, using O(1) memory independent of payload size.
type ContentDigestWriter struct {
	h hash.Hash
	n int64
}

// NewContentDigestWriter returns a fresh streaming SHA-256 digest writer.
func NewContentDigestWriter() *ContentDigestWriter {
	return &ContentDigestWriter{h: sha256.New()}
}

func (w *ContentDigestWriter) Write(p []byte) (int, error) {
	n, err := w.h.Write(p)
	w.n += int64(n)
	return n, err
}

// Digest returns the SHA-256 digest and total byte count.
func (w *ContentDigestWriter) Digest() ([32]byte, int64) {
	var out [32]byte
	copy(out[:], w.h.Sum(nil))
	return out, w.n
}

// Header returns the RFC 9530 Content-Digest field value.
func (w *ContentDigestWriter) Header() string {
	d, _ := w.Digest()
	return ContentDigestHeader(d)
}

// StreamContentDigest hashes r in bounded memory without retaining the body.
// It rejects input above maxBytes with RESOURCE_EXHAUSTED.
func StreamContentDigest(r io.Reader, maxBytes int64) ([32]byte, int64, *Error) {
	var zero [32]byte
	if r == nil {
		return zero, 0, errCode(ErrEgressRequestInvalid, "nil content-digest reader")
	}
	if maxBytes <= 0 {
		maxBytes = MaxStreamBodyBytes
	}
	w := NewContentDigestWriter()
	n, err := io.Copy(w, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return zero, 0, errCode(ErrEgressRequestInvalid, "content-digest read failed")
	}
	if n > maxBytes {
		return zero, 0, errCode(ErrResourceExhausted, "content-digest input too large")
	}
	d, _ := w.Digest()
	return d, n, nil
}
