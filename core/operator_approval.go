// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
)

const (
	// OperatorApprovalDomain is the domain-separation prefix for signed
	// operator escrow approvals (SPEC-042 R2).
	OperatorApprovalDomain = "RAIL-APPROVE-V1"

	// OperatorApprovalMaxAgeSeconds bounds how old a signed operator approval
	// may be before the custodian rejects it as stale/replayed.
	OperatorApprovalMaxAgeSeconds = 600
	// OperatorApprovalMaxFutureSeconds bounds clock skew for issued_at_unix.
	OperatorApprovalMaxFutureSeconds = 60
)

// OperatorApproval is a detached Ed25519 operator signature over a pending
// escrow release. It is verified inside MutationAuthority before an escrow
// hold can be released on workspaces initialized with
// operator_approval_pubkey (SPEC-042 R2).
type OperatorApproval struct {
	WorkspaceID  string `json:"workspace_id"`
	EscrowID     string `json:"escrow_id"`
	RequestHash  string `json:"request_hash"`
	IssuedAtUnix uint64 `json:"issued_at_unix"`
	Signature    string `json:"signature"`
}

// OperatorApprovalSigningBytes returns the canonical byte string signed by the
// operator key:
//
//	"RAIL-APPROVE-V1" || 0x00 || workspace_id || 0x00 || escrow_id || 0x00 ||
//	request_hash(32 raw bytes) || issued_at_unix(uint64 big-endian)
func OperatorApprovalSigningBytes(workspaceID, escrowID string, requestHash [32]byte, issuedAtUnix uint64) []byte {
	out := make([]byte, 0, len(OperatorApprovalDomain)+1+len(workspaceID)+1+len(escrowID)+1+32+8)
	out = append(out, OperatorApprovalDomain...)
	out = append(out, 0)
	out = append(out, workspaceID...)
	out = append(out, 0)
	out = append(out, escrowID...)
	out = append(out, 0)
	out = append(out, requestHash[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], issuedAtUnix)
	out = append(out, ts[:]...)
	return out
}

// SignOperatorApproval builds and signs an OperatorApproval.
func SignOperatorApproval(priv ed25519.PrivateKey, workspaceID, escrowID string, requestHash [32]byte, issuedAtUnix uint64) (*OperatorApproval, *Error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errCode(ErrApprovalInvalid, "operator approval signing key invalid")
	}
	workspaceID = strings.TrimSpace(workspaceID)
	escrowID = strings.ToLower(strings.TrimSpace(escrowID))
	if workspaceID == "" || escrowID == "" {
		return nil, errCode(ErrApprovalInvalid, "operator approval workspace or escrow id empty")
	}
	sig := ed25519.Sign(priv, OperatorApprovalSigningBytes(workspaceID, escrowID, requestHash, issuedAtUnix))
	return &OperatorApproval{
		WorkspaceID:  workspaceID,
		EscrowID:     escrowID,
		RequestHash:  hex.EncodeToString(requestHash[:]),
		IssuedAtUnix: issuedAtUnix,
		Signature:    hex.EncodeToString(sig),
	}, nil
}

// VerifyOperatorApproval verifies a detached operator approval against the
// pinned public key and expected workspace/escrow/request hash and freshness
// window. Any mismatch, missing signature, stale timestamp, or replay outside
// the window fails closed.
func VerifyOperatorApproval(pub ed25519.PublicKey, op *OperatorApproval, wantWorkspaceID, wantEscrowID string, wantRequestHash [32]byte, nowUnix int64) *Error {
	if len(pub) != ed25519.PublicKeySize {
		return errCode(ErrApprovalInvalid, "operator approval public key invalid")
	}
	if op == nil {
		return errCode(ErrApprovalInvalid, "operator approval required")
	}
	if strings.TrimSpace(op.WorkspaceID) == "" || strings.TrimSpace(op.EscrowID) == "" || op.Signature == "" || op.IssuedAtUnix == 0 {
		return errCode(ErrApprovalInvalid, "operator approval incomplete")
	}
	if op.WorkspaceID != strings.TrimSpace(wantWorkspaceID) {
		return errCode(ErrApprovalInvalid, "operator approval workspace mismatch")
	}
	if !strings.EqualFold(op.EscrowID, strings.TrimSpace(wantEscrowID)) {
		return errCode(ErrApprovalInvalid, "operator approval escrow mismatch")
	}
	wantHashHex := hex.EncodeToString(wantRequestHash[:])
	if !strings.EqualFold(op.RequestHash, wantHashHex) {
		return errCode(ErrApprovalInvalid, "operator approval request hash mismatch")
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	if op.IssuedAtUnix > uint64(nowUnix)+OperatorApprovalMaxFutureSeconds {
		return errCode(ErrApprovalInvalid, "operator approval issued in the future")
	}
	if uint64(nowUnix) > op.IssuedAtUnix && uint64(nowUnix)-op.IssuedAtUnix > OperatorApprovalMaxAgeSeconds {
		return errCode(ErrApprovalInvalid, "operator approval expired or replayed")
	}
	sig, derr := hex.DecodeString(strings.TrimSpace(op.Signature))
	if derr != nil || len(sig) != ed25519.SignatureSize {
		return errCode(ErrApprovalInvalid, "operator approval signature malformed")
	}
	if !ed25519.Verify(pub, OperatorApprovalSigningBytes(op.WorkspaceID, strings.ToLower(op.EscrowID), wantRequestHash, op.IssuedAtUnix), sig) {
		return errCode(ErrApprovalInvalid, "operator approval signature invalid")
	}
	return nil
}
