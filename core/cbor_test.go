// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCBORCanonicalRoundTrip(t *testing.T) {
	buf := make([]byte, 256)
	w := newCBORWriter(buf)
	ok := w.ArrayHeader(4) &&
		w.Uint(0) &&
		w.Uint(23) &&
		w.Uint(24) &&
		w.Int(-8)
	if !ok {
		t.Fatal("encode failed")
	}
	raw := append([]byte(nil), buf[:w.off]...)
	want := "840017181827"
	if hex.EncodeToString(raw) != want {
		t.Fatalf("encoding = %x want %s", raw, want)
	}
	d := &cborDecoder{b: raw}
	n, err := d.ArrayLen(4)
	if err != nil || n != 4 {
		t.Fatalf("array len: %v", err)
	}
	vals := []int64{0, 23, 24, -8}
	for i, wantV := range vals {
		v, e := d.Int()
		if e != nil || v != wantV {
			t.Fatalf("item %d = %d err %v", i, v, e)
		}
	}
	if err := d.Finish(); err != nil {
		t.Fatal(err)
	}
	// Bstr/text/null/tag encodings.
	w = newCBORWriter(buf)
	if !w.MapHeader(2) || !w.Int(1) || !w.Int(-8) || !w.Int(395) || !w.Int(1) {
		t.Fatal("map encode")
	}
	wantMap := "a2012719018b01"
	if got := hex.EncodeToString(buf[:w.off]); got != wantMap {
		t.Fatalf("protected map = %s want %s", got, wantMap)
	}
}

func TestCBORRejectsNonCanonical(t *testing.T) {
	cases := []struct {
		name string
		hex  string
	}{
		{"nonpreferred uint 23", "1817"},
		{"nonpreferred uint 255", "1900ff"},
		{"nonpreferred uint32", "1a0000ffff"},
		{"nonpreferred uint64", "1b00000000ffffffff"},
		{"nonpreferred negint", "3800"},
		{"indefinite array", "9fff"},
		{"indefinite bstr", "5fff"},
		{"reserved ai28", "1c"},
		{"reserved ai30", "1e"},
		{"float16", "f90000"},
		{"float32", "fa00000000"},
		{"float64", "fb0000000000000000"},
		{"simple true", "f5"},
		{"simple false", "f4"},
		{"undefined", "f7"},
		{"tag 19", "d301"},
		{"tag 0", "c000"},
		{"invalid utf8", "62fffe"},
		{"truncated bstr", "5820dead"},
		{"truncated uint64", "1b0102"},
		{"oversized array length", "9bffffffffffffffff"},
	}
	for _, tc := range cases {
		raw := mustHex(t, tc.hex)
		d := &cborDecoder{b: raw}
		if err := d.skipItem(0); err == nil {
			t.Errorf("%s: skipItem accepted %s", tc.name, tc.hex)
		}
	}
}

func TestCBORMapKeyOrdering(t *testing.T) {
	// Canonical sorted map {1: 0, 395: 1} accepted.
	good := mustHex(t, "a2010019018b01")
	d := &cborDecoder{b: good}
	if err := d.skipItem(0); err != nil {
		t.Fatalf("sorted map rejected: %v", err)
	}
	// Unsorted {395: 1, 1: 0} rejected.
	bad := mustHex(t, "a219018b010100")
	d = &cborDecoder{b: bad}
	if err := d.skipItem(0); err == nil {
		t.Fatal("unsorted map accepted")
	}
	// Duplicate key {1:0, 1:1} rejected.
	dup := mustHex(t, "a201000101")
	d = &cborDecoder{b: dup}
	if err := d.skipItem(0); err == nil {
		t.Fatal("duplicate map key accepted")
	}
	// Non-canonical key encoding (uint 1 as 0x1801) rejected.
	noncanon := mustHex(t, "a2180100")
	d = &cborDecoder{b: noncanon}
	if err := d.skipItem(0); err == nil {
		t.Fatal("non-canonical key accepted")
	}
}

func TestCBORTrailingAndDepth(t *testing.T) {
	d := &cborDecoder{b: []byte{0x01, 0x02}}
	if _, err := d.Uint(); err != nil {
		t.Fatal(err)
	}
	if err := d.Finish(); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	// Nested arrays deeper than cborMaxDepth rejected.
	deep := bytes.Repeat([]byte{0x81}, cborMaxDepth+2)
	deep = append(deep, 0x00)
	d = &cborDecoder{b: deep}
	if err := d.skipItem(0); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func TestCBORWriterOverflow(t *testing.T) {
	buf := make([]byte, 2)
	w := newCBORWriter(buf)
	if w.Uint(1000) {
		t.Fatal("expected overflow")
	}
	if _, ok := w.Bytes(); ok {
		t.Fatal("overflow should not report success")
	}
}
