// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"unicode/utf8"
)

// Strict RFC 8949 core deterministic CBOR subset used by SPEC-002.
// Supported majors: 0 (uint), 1 (negint), 2 (bstr), 3 (tstr), 4 (array),
// 5 (map), 6 (tag 18 only), 7 (null only). Preferred shortest encodings,
// definite lengths only, sorted unique map keys, no trailing bytes.

const cborMaxDepth = 32

type cborDecoder struct {
	b   []byte
	off int
}

func (d *cborDecoder) remaining() int { return len(d.b) - d.off }

func (d *cborDecoder) readHead() (major byte, val uint64, err *Error) {
	if d.off >= len(d.b) {
		return 0, 0, errCode(ErrMalformed, "cbor truncated")
	}
	ib := d.b[d.off]
	d.off++
	major = ib >> 5
	ai := ib & 0x1f
	switch {
	case ai < 24:
		val = uint64(ai)
	case ai == 24:
		if d.remaining() < 1 {
			return 0, 0, errCode(ErrMalformed, "cbor truncated uint8")
		}
		val = uint64(d.b[d.off])
		d.off++
		if val < 24 {
			return 0, 0, errCode(ErrMalformed, "cbor non-preferred integer")
		}
	case ai == 25:
		if d.remaining() < 2 {
			return 0, 0, errCode(ErrMalformed, "cbor truncated uint16")
		}
		val = uint64(d.b[d.off])<<8 | uint64(d.b[d.off+1])
		d.off += 2
		if val <= 0xff {
			return 0, 0, errCode(ErrMalformed, "cbor non-preferred integer")
		}
	case ai == 26:
		if d.remaining() < 4 {
			return 0, 0, errCode(ErrMalformed, "cbor truncated uint32")
		}
		val = uint64(d.b[d.off])<<24 | uint64(d.b[d.off+1])<<16 | uint64(d.b[d.off+2])<<8 | uint64(d.b[d.off+3])
		d.off += 4
		if val <= 0xffff {
			return 0, 0, errCode(ErrMalformed, "cbor non-preferred integer")
		}
	case ai == 27:
		if d.remaining() < 8 {
			return 0, 0, errCode(ErrMalformed, "cbor truncated uint64")
		}
		for i := 0; i < 8; i++ {
			val = val<<8 | uint64(d.b[d.off+i])
		}
		d.off += 8
		if val <= 0xffffffff {
			return 0, 0, errCode(ErrMalformed, "cbor non-preferred integer")
		}
	default:
		// 28..30 reserved, 31 indefinite length: all forbidden.
		return 0, 0, errCode(ErrMalformed, "cbor indefinite or reserved additional info")
	}
	if major == 7 && val != 22 {
		return 0, 0, errCode(ErrMalformed, "cbor simple or float item forbidden")
	}
	return major, val, nil
}

func (d *cborDecoder) Uint() (uint64, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return 0, err
	}
	if major != 0 {
		return 0, errCode(ErrMalformed, "cbor expected uint")
	}
	return val, nil
}

func (d *cborDecoder) Int() (int64, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return 0, err
	}
	switch major {
	case 0:
		if val > 1<<63-1 {
			return 0, errCode(ErrMalformed, "cbor int overflow")
		}
		return int64(val), nil
	case 1:
		if val > 1<<63-1 {
			return 0, errCode(ErrMalformed, "cbor negint overflow")
		}
		return -1 - int64(val), nil
	default:
		return 0, errCode(ErrMalformed, "cbor expected int")
	}
}

func (d *cborDecoder) Bstr(maxLen int) ([]byte, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return nil, err
	}
	if major != 2 {
		return nil, errCode(ErrMalformed, "cbor expected bstr")
	}
	if val > uint64(maxLen) || val > uint64(d.remaining()) {
		return nil, errCode(ErrMalformed, "cbor bstr length invalid")
	}
	n := int(val)
	out := d.b[d.off : d.off+n]
	d.off += n
	return out, nil
}

func (d *cborDecoder) Text(maxLen int) (string, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return "", err
	}
	if major != 3 {
		return "", errCode(ErrMalformed, "cbor expected tstr")
	}
	if val > uint64(maxLen) || val > uint64(d.remaining()) {
		return "", errCode(ErrMalformed, "cbor tstr length invalid")
	}
	n := int(val)
	raw := d.b[d.off : d.off+n]
	d.off += n
	if !utf8.Valid(raw) {
		return "", errCode(ErrMalformed, "cbor tstr invalid utf8")
	}
	return string(raw), nil
}

func (d *cborDecoder) ArrayLen(max int) (int, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return 0, err
	}
	if major != 4 {
		return 0, errCode(ErrMalformed, "cbor expected array")
	}
	if val > uint64(max) || val > uint64(d.remaining()) {
		return 0, errCode(ErrMalformed, "cbor array length invalid")
	}
	return int(val), nil
}

func (d *cborDecoder) MapLen(max int) (int, *Error) {
	major, val, err := d.readHead()
	if err != nil {
		return 0, err
	}
	if major != 5 {
		return 0, errCode(ErrMalformed, "cbor expected map")
	}
	if val > uint64(max) || val > uint64(d.remaining())/2 {
		return 0, errCode(ErrMalformed, "cbor map length invalid")
	}
	return int(val), nil
}

func (d *cborDecoder) Null() *Error {
	major, val, err := d.readHead()
	if err != nil {
		return err
	}
	if major != 7 || val != 22 {
		return errCode(ErrMalformed, "cbor expected null")
	}
	return nil
}

func (d *cborDecoder) Tag(want uint64) *Error {
	major, val, err := d.readHead()
	if err != nil {
		return err
	}
	if major != 6 {
		return errCode(ErrMalformed, "cbor expected tag")
	}
	if val != want {
		return errCode(ErrMalformed, "cbor unexpected tag")
	}
	return nil
}

func (d *cborDecoder) Finish() *Error {
	if d.off != len(d.b) {
		return errCode(ErrMalformed, "cbor trailing bytes")
	}
	return nil
}

// mapKeySpan returns the encoded bytes of the next map key without consuming
// its value, checking strictly increasing canonical key order.
func (d *cborDecoder) mapKeySpan(prev []byte, hasPrev bool) ([]byte, *Error) {
	start := d.off
	if d.off >= len(d.b) {
		return nil, errCode(ErrMalformed, "cbor truncated map key")
	}
	if err := d.skipItem(0); err != nil {
		return nil, err
	}
	cur := d.b[start:d.off]
	if hasPrev && bytes.Compare(prev, cur) >= 0 {
		return nil, errCode(ErrMalformed, "cbor map keys not strictly sorted")
	}
	return cur, nil
}

// skipItem validates and skips one complete deterministic item.
func (d *cborDecoder) skipItem(depth int) *Error {
	if depth > cborMaxDepth {
		return errCode(ErrMalformed, "cbor nesting too deep")
	}
	major, val, err := d.readHead()
	if err != nil {
		return err
	}
	switch major {
	case 0, 1:
		return nil
	case 2:
		if val > uint64(d.remaining()) {
			return errCode(ErrMalformed, "cbor bstr length invalid")
		}
		d.off += int(val)
		return nil
	case 3:
		if val > uint64(d.remaining()) {
			return errCode(ErrMalformed, "cbor tstr length invalid")
		}
		raw := d.b[d.off : d.off+int(val)]
		if !utf8.Valid(raw) {
			return errCode(ErrMalformed, "cbor tstr invalid utf8")
		}
		d.off += int(val)
		return nil
	case 4:
		if val > uint64(d.remaining()) {
			return errCode(ErrMalformed, "cbor array length invalid")
		}
		for i := uint64(0); i < val; i++ {
			if err := d.skipItem(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 5:
		if val > uint64(d.remaining())/2 {
			return errCode(ErrMalformed, "cbor map length invalid")
		}
		var prev []byte
		hasPrev := false
		for i := uint64(0); i < val; i++ {
			prevStart := d.off
			if err := d.skipItem(depth + 1); err != nil {
				return err
			}
			cur := d.b[prevStart:d.off]
			if hasPrev && bytes.Compare(prev, cur) >= 0 {
				return errCode(ErrMalformed, "cbor map keys not strictly sorted")
			}
			prev = cur
			hasPrev = true
			if err := d.skipItem(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 6:
		if val != 18 {
			return errCode(ErrMalformed, "cbor tag not allowed")
		}
		return d.skipItem(depth + 1)
	case 7:
		return nil
	}
	return errCode(ErrMalformed, "cbor unknown major")
}

// cborWriter encodes the deterministic subset into a caller-provided buffer.
type cborWriter struct {
	buf      []byte
	off      int
	overflow bool
}

func newCBORWriter(dst []byte) *cborWriter {
	return &cborWriter{buf: dst}
}

func (w *cborWriter) ensure(n int) bool {
	if w.overflow || n < 0 || w.off > len(w.buf)-n {
		w.overflow = true
		return false
	}
	return true
}

func (w *cborWriter) writeHead(major byte, val uint64) bool {
	switch {
	case val < 24:
		if !w.ensure(1) {
			return false
		}
		w.buf[w.off] = major<<5 | byte(val)
		w.off++
	case val <= 0xff:
		if !w.ensure(2) {
			return false
		}
		w.buf[w.off] = major<<5 | 24
		w.buf[w.off+1] = byte(val)
		w.off += 2
	case val <= 0xffff:
		if !w.ensure(3) {
			return false
		}
		w.buf[w.off] = major<<5 | 25
		w.buf[w.off+1] = byte(val >> 8)
		w.buf[w.off+2] = byte(val)
		w.off += 3
	case val <= 0xffffffff:
		if !w.ensure(5) {
			return false
		}
		w.buf[w.off] = major<<5 | 26
		w.buf[w.off+1] = byte(val >> 24)
		w.buf[w.off+2] = byte(val >> 16)
		w.buf[w.off+3] = byte(val >> 8)
		w.buf[w.off+4] = byte(val)
		w.off += 5
	default:
		if !w.ensure(9) {
			return false
		}
		w.buf[w.off] = major<<5 | 27
		for i := 0; i < 8; i++ {
			w.buf[w.off+1+i] = byte(val >> (56 - 8*i))
		}
		w.off += 9
	}
	return true
}

func (w *cborWriter) Uint(v uint64) bool { return w.writeHead(0, v) }

func (w *cborWriter) Int(v int64) bool {
	if v >= 0 {
		return w.writeHead(0, uint64(v))
	}
	return w.writeHead(1, uint64(^v))
}

func (w *cborWriter) Bstr(b []byte) bool {
	if !w.writeHead(2, uint64(len(b))) {
		return false
	}
	if !w.ensure(len(b)) {
		return false
	}
	copy(w.buf[w.off:], b)
	w.off += len(b)
	return true
}

func (w *cborWriter) Text(s string) bool {
	if !w.writeHead(3, uint64(len(s))) {
		return false
	}
	if !w.ensure(len(s)) {
		return false
	}
	copy(w.buf[w.off:], s)
	w.off += len(s)
	return true
}

func (w *cborWriter) ArrayHeader(n int) bool { return w.writeHead(4, uint64(n)) }
func (w *cborWriter) MapHeader(n int) bool   { return w.writeHead(5, uint64(n)) }

func (w *cborWriter) Null() bool {
	if !w.ensure(1) {
		return false
	}
	w.buf[w.off] = 0xf6
	w.off++
	return true
}

func (w *cborWriter) Tag(v uint64) bool { return w.writeHead(6, v) }

func (w *cborWriter) Raw(b []byte) bool {
	if !w.ensure(len(b)) {
		return false
	}
	copy(w.buf[w.off:], b)
	w.off += len(b)
	return true
}

func (w *cborWriter) Bytes() ([]byte, bool) {
	if w.overflow {
		return nil, false
	}
	return w.buf[:w.off], true
}
