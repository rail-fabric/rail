// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestApprovalURIAndQRRoundTrip(t *testing.T) {
	ws := "0123456789abcdef0123456789abcdef"
	escrow := "fedcba9876543210fedcba9876543210"
	var hash [32]byte
	for i := range hash {
		hash[i] = byte(i)
	}
	ch, err := newApprovalChallenge(ws, escrow, hash, testNow())
	if err != nil {
		t.Fatalf("newApprovalChallenge: %v", err)
	}
	uri := ch.URI()
	wantPrefix := "rail://approve?v=1&ws=" + ws + "&escrow=" + escrow + "&hash="
	if !strings.HasPrefix(uri, wantPrefix) || !strings.Contains(uri, "&exp=") || !strings.Contains(uri, "&chal=") {
		t.Fatalf("unexpected approval URI: %s", uri)
	}
	parsed, perr := parseApprovalURI(uri)
	if perr != nil {
		t.Fatalf("parseApprovalURI: %v", perr)
	}
	if parsed.WorkspaceID != ws || parsed.EscrowID != escrow || parsed.RequestHash != ch.RequestHash ||
		parsed.ExpiresAt != ch.ExpiresAt || parsed.Challenge != ch.Challenge {
		t.Fatalf("URI round-trip mismatch: %+v vs %+v", parsed, ch)
	}
	terminal, svg, qerr := approvalChallengeQR(uri)
	if qerr != nil {
		t.Fatalf("approvalChallengeQR: %v", qerr)
	}
	if !strings.ContainsAny(terminal, "█▀▄") || len(strings.Split(strings.TrimRight(terminal, "\n"), "\n")) < 21 {
		t.Fatalf("terminal QR not rendered: %q", terminal)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, `fill="#000000"`) || !strings.Contains(svg, "</svg>") {
		t.Fatalf("SVG QR not rendered: %s", svg)
	}
	// Matrix invariants: version 1..10 sizes and finder patterns.
	for _, ecc := range []qrECC{qrECCLevelL, qrECCLevelM} {
		qr, err := EncodeQR([]byte("rail://approve?v=1"), ecc)
		if err != nil {
			t.Fatalf("EncodeQR: %v", err)
		}
		if qr.Size != qr.Version*4+17 || qr.Size < 21 || qr.Size > 57 {
			t.Fatalf("bad QR size %d for version %d", qr.Size, qr.Version)
		}
		for _, origin := range [][2]int{{0, 0}, {qr.Size - 7, 0}, {0, qr.Size - 7}} {
			if !qr.Modules[origin[1]][origin[0]] || !qr.Modules[origin[1]+3][origin[0]+3] || qr.Modules[origin[1]+1][origin[0]+1] {
				t.Fatalf("finder pattern broken at %v", origin)
			}
		}
	}
	// Versions 1-10 capacity boundaries and oversized rejection.
	for v := 1; v <= 10; v++ {
		capBytes := qrByteCapacity(qrECCLevelM, v)
		if capBytes <= 0 || qrByteCapacity(qrECCLevelM, v) > qrByteCapacity(qrECCLevelL, v) {
			t.Fatalf("bad capacity v%d M=%d L=%d", v, capBytes, qrByteCapacity(qrECCLevelL, v))
		}
		payload := strings.Repeat("A", capBytes)
		qr, err := EncodeQR([]byte(payload), qrECCLevelM)
		if err != nil {
			t.Fatalf("capacity v%d rejected: %v", v, err)
		}
		if qr.Version != v {
			t.Fatalf("capacity v%d chose version %d", v, qr.Version)
		}
	}
	if _, err := EncodeQR(nil, qrECCLevelM); err == nil {
		t.Fatal("empty payload accepted")
	}
	if _, err := EncodeQR([]byte(strings.Repeat("A", qrByteCapacity(qrECCLevelM, 10)+1)), qrECCLevelM); err == nil {
		t.Fatal("oversized payload accepted")
	}
}

func TestApprovalURIParseRejectsInvalid(t *testing.T) {
	bad := []string{
		"https://approve?v=1&ws=00&escrow=00&hash=00&exp=1&chal=00",
		"rail://approve?v=2&ws=0123456789abcdef0123456789abcdef&escrow=fedcba9876543210fedcba9876543210&hash=" + strings.Repeat("ab", 32) + "&exp=9999999999&chal=" + strings.Repeat("cd", 16),
		"rail://approve?v=1&ws=zz&escrow=fedcba9876543210fedcba9876543210&hash=" + strings.Repeat("ab", 32) + "&exp=9999999999&chal=" + strings.Repeat("cd", 16),
		"rail://approve?v=1&ws=0123456789abcdef0123456789abcdef&escrow=fedcba9876543210fedcba9876543210&hash=" + strings.Repeat("ab", 32) + "&exp=abc&chal=" + strings.Repeat("cd", 16),
		"rail://approve?v=1&ws=0123456789abcdef0123456789abcdef&ws=0123456789abcdef0123456789abcdef&escrow=fedcba9876543210fedcba9876543210&hash=" + strings.Repeat("ab", 32) + "&exp=9999999999&chal=" + strings.Repeat("cd", 16),
	}
	for i, raw := range bad {
		if _, err := parseApprovalURI(raw); err == nil {
			t.Fatalf("invalid URI %d accepted: %s", i, raw)
		}
	}
	if _, _, err := approvalChallengeQR(strings.Repeat("rail://approve?", 100)); err == nil {
		t.Fatal("oversized QR payload accepted")
	}
}
