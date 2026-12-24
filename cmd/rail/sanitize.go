// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"unicode/utf8"
)

const hexDigits = "0123456789ABCDEF"

// sanitizeTerminal escapes every byte outside printable ASCII (0x20..0x7E)
// so untrusted strings cannot inject ANSI/CSI/OSC sequences, control
// characters, bidi overrides, or line breaks into terminal output
// (SPEC-006 §3.3). The output is always printable ASCII on one line.
func sanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			writeHexByte(&b, s[i])
			i++
			continue
		}
		switch {
		case r >= 0x20 && r <= 0x7E:
			b.WriteByte(byte(r))
		case r <= 0xFF:
			writeHexByte(&b, byte(r))
		case r <= 0xFFFF:
			b.WriteString(`\u`)
			writeHex16(&b, uint16(r))
		default:
			b.WriteString(`\U`)
			writeHex32(&b, uint32(r))
		}
		i += size
	}
	return b.String()
}

func writeHexByte(b *strings.Builder, v byte) {
	b.WriteString(`\x`)
	b.WriteByte(hexDigits[v>>4])
	b.WriteByte(hexDigits[v&0x0F])
}

func writeHex16(b *strings.Builder, v uint16) {
	for shift := 12; shift >= 0; shift -= 4 {
		b.WriteByte(hexDigits[(v>>uint(shift))&0x0F])
	}
}

func writeHex32(b *strings.Builder, v uint32) {
	for shift := 28; shift >= 0; shift -= 4 {
		b.WriteByte(hexDigits[(v>>uint(shift))&0x0F])
	}
}
