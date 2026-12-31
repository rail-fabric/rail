// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"time"

	"rail/core"
)

// runSignedApproveSelftest verifies the RAIL-APPROVE-V1 detached Ed25519
// operator approval path: a valid signature verifies and tampered, mismatched,
// wrong-key, and expired approvals fail closed.
func runSignedApproveSelftest() core.SelfTestCheck {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "key generation failed"}
	}
	var reqHash [32]byte
	copy(reqHash[:], []byte("rail-selftest-request-hash-0000"))
	wsID := "00112233445566778899aabbccddeeff"
	escrowID := "ffeeddccbbaa99887766554433221100"
	now := time.Now().Unix()
	op, serr := core.SignOperatorApproval(priv, wsID, escrowID, reqHash, uint64(now))
	if serr != nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: serr.Code + ": " + serr.Detail}
	}
	if verr := core.VerifyOperatorApproval(pub, op, wsID, escrowID, reqHash, now); verr != nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "valid approval rejected: " + verr.Detail}
	}
	// Tampered signature must fail.
	bad := *op
	badSig := []byte(op.Signature)
	if len(badSig) > 0 {
		if badSig[0] == '0' {
			badSig[0] = '1'
		} else {
			badSig[0] = '0'
		}
	}
	bad.Signature = string(badSig)
	if core.VerifyOperatorApproval(pub, &bad, wsID, escrowID, reqHash, now) == nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "tampered signature accepted"}
	}
	// Mismatched escrow must fail.
	if core.VerifyOperatorApproval(pub, op, wsID, "00000000000000000000000000000000", reqHash, now) == nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "escrow mismatch accepted"}
	}
	// Wrong key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if core.VerifyOperatorApproval(otherPub, op, wsID, escrowID, reqHash, now) == nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "wrong key accepted"}
	}
	// Expired/replayed approval must fail.
	stale, _ := core.SignOperatorApproval(priv, wsID, escrowID, reqHash, uint64(now-3600))
	if core.VerifyOperatorApproval(pub, stale, wsID, escrowID, reqHash, now) == nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "stale approval accepted"}
	}
	// Missing signature must fail.
	empty := *op
	empty.Signature = ""
	if core.VerifyOperatorApproval(pub, &empty, wsID, escrowID, reqHash, now) == nil {
		return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: false, Detail: "unsigned approval accepted"}
	}
	_ = hex.EncodeToString
	return core.SelfTestCheck{Name: "signed_approve_enforcement", Passed: true, Detail: "RAIL-APPROVE-V1 valid accepted; tampered/mismatched/wrong-key/stale/unsigned rejected"}
}
