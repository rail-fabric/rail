// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"
)

// maxChildOutputBytes bounds each captured child stream in rail exec --json.
const maxChildOutputBytes = 64 * 1024

const childOutputSlack = 4096

type boundedRaw struct {
	buf       bytes.Buffer
	truncated bool
}

type childOutputCapture struct {
	mu      sync.Mutex
	limit   int
	secrets [][]byte
	stdout  boundedRaw
	stderr  boundedRaw
}

func newChildOutputCapture(limit int) *childOutputCapture {
	if limit <= 0 {
		limit = maxChildOutputBytes
	}
	return &childOutputCapture{limit: limit}
}

func (c *childOutputCapture) SetSecret(secret []byte) {
	if len(secret) == 0 {
		return
	}
	c.mu.Lock()
	c.secrets = append(c.secrets, append([]byte(nil), secret...))
	c.mu.Unlock()
}

func (c *childOutputCapture) snapshotSecrets() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.secrets))
	for i, s := range c.secrets {
		out[i] = append([]byte(nil), s...)
	}
	return out
}

func (c *childOutputCapture) appendRaw(raw *boundedRaw, p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	capBytes := c.limit + childOutputSlack
	if raw.buf.Len() >= capBytes {
		raw.truncated = true
		return
	}
	remain := capBytes - raw.buf.Len()
	if len(p) > remain {
		raw.buf.Write(p[:remain])
		raw.truncated = true
		return
	}
	raw.buf.Write(p)
}

func (c *childOutputCapture) StdoutWriter() io.Writer {
	return &childCaptureWriter{capture: c, stream: os.Stderr, which: "stdout"}
}

func (c *childOutputCapture) StderrWriter() io.Writer {
	return &childCaptureWriter{capture: c, stream: os.Stderr, which: "stderr"}
}

type childCaptureWriter struct {
	capture *childOutputCapture
	stream  io.Writer
	which   string
}

func (w *childCaptureWriter) Write(p []byte) (int, error) {
	secrets := w.capture.snapshotSecrets()
	if w.stream != nil {
		_, _ = w.stream.Write(redactChildBytes(p, secrets))
	}
	if w.which == "stdout" {
		w.capture.appendRaw(&w.capture.stdout, p)
	} else {
		w.capture.appendRaw(&w.capture.stderr, p)
	}
	return len(p), nil
}

func (c *childOutputCapture) Stdout() string {
	return c.finalize(&c.stdout)
}

func (c *childOutputCapture) Stderr() string {
	return c.finalize(&c.stderr)
}

func (c *childOutputCapture) finalize(raw *boundedRaw) string {
	c.mu.Lock()
	data := append([]byte(nil), raw.buf.Bytes()...)
	secrets := make([][]byte, len(c.secrets))
	for i, s := range c.secrets {
		secrets[i] = append([]byte(nil), s...)
	}
	limit := c.limit
	c.mu.Unlock()
	return sanitizeChildOutput(data, secrets, limit)
}

func redactChildBytes(p []byte, secrets [][]byte) []byte {
	out := append([]byte(nil), p...)
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		out = bytes.ReplaceAll(out, secret, []byte("[REDACTED]"))
	}
	return out
}

// sanitizeChildOutput redacts workspace secrets, makes output valid UTF-8,
// escapes non-printing control bytes, and enforces a deterministic byte bound.
func sanitizeChildOutput(raw []byte, secrets [][]byte, limit int) string {
	s := string(raw)
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		s = strings.ReplaceAll(s, string(secret), "[REDACTED]")
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if limit > 0 && len(out) > limit {
		const marker = "\n[truncated]"
		cut := limit - len(marker)
		if cut < 0 {
			cut = 0
		}
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + marker
	}
	return out
}
