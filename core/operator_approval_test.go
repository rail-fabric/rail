// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestOperatorApprovalSignVerifyAndReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var reqHash [32]byte
	copy(reqHash[:], []byte("0123456789abcdef0123456789abcdef"))
	ws, esc := "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"
	now := int64(1800000000)
	op, serr := SignOperatorApproval(priv, ws, esc, reqHash, uint64(now))
	if serr != nil {
		t.Fatal(serr)
	}
	if verr := VerifyOperatorApproval(pub, op, ws, esc, reqHash, now); verr != nil {
		t.Fatalf("valid approval rejected: %+v", verr)
	}
	// Signature bytes must bind workspace, escrow, request hash, and issued_at.
	bad := *op
	bad.Signature = "00" + op.Signature[2:]
	if bad.Signature == op.Signature {
		bad.Signature = "ff" + op.Signature[2:]
	}
	if VerifyOperatorApproval(pub, &bad, ws, esc, reqHash, now) == nil {
		t.Fatal("tampered signature accepted")
	}
	if VerifyOperatorApproval(pub, op, ws, "00000000000000000000000000000000", reqHash, now) == nil {
		t.Fatal("escrow mismatch accepted")
	}
	if VerifyOperatorApproval(pub, op, ws, esc, [32]byte{}, now) == nil {
		t.Fatal("request hash mismatch accepted")
	}
	if VerifyOperatorApproval(pub, op, "ffffffffffffffffffffffffffffffff", esc, reqHash, now) == nil {
		t.Fatal("workspace mismatch accepted")
	}
	if VerifyOperatorApproval(pub, op, ws, esc, reqHash, now+OperatorApprovalMaxAgeSeconds+1) == nil {
		t.Fatal("expired approval accepted")
	}
	if VerifyOperatorApproval(pub, op, ws, esc, reqHash, now-OperatorApprovalMaxFutureSeconds-1) == nil {
		t.Fatal("future approval accepted")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyOperatorApproval(otherPub, op, ws, esc, reqHash, now) == nil {
		t.Fatal("wrong key accepted")
	}
	unsigned := *op
	unsigned.Signature = ""
	if VerifyOperatorApproval(pub, &unsigned, ws, esc, reqHash, now) == nil {
		t.Fatal("unsigned approval accepted")
	}
	if VerifyOperatorApproval(pub, nil, ws, esc, reqHash, now) == nil {
		t.Fatal("nil approval accepted")
	}
}
