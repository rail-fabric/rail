// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"time"
)

// SPEC-044 zero-backend escrow approvals: ECDSA P-256 (WebAuthn/FIDO2) and
// WebAuthn assertion operator approvals bound to the same RAIL-APPROVE-V1
// canonical byte string as the Ed25519 path (SPEC-042 R2).

// ParseP256PublicKeyHex parses an uncompressed (04||X||Y, 65 bytes) or
// compressed (33 bytes) P-256 public key encoded as hex.
func ParseP256PublicKeyHex(s string) (*ecdsa.PublicKey, *Error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errCode(ErrApprovalInvalid, "p256 public key encoding invalid")
	}
	var x, y *big.Int
	switch len(raw) {
	case 65:
		if raw[0] != 0x04 {
			return nil, errCode(ErrApprovalInvalid, "p256 public key must be uncompressed 04||X||Y")
		}
		x = new(big.Int).SetBytes(raw[1:33])
		y = new(big.Int).SetBytes(raw[33:65])
	case 33:
		if raw[0] != 0x02 && raw[0] != 0x03 {
			return nil, errCode(ErrApprovalInvalid, "p256 compressed public key invalid")
		}
		xx, yy := elliptic.UnmarshalCompressed(elliptic.P256(), raw)
		if xx == nil || yy == nil {
			return nil, errCode(ErrApprovalInvalid, "p256 public key invalid point")
		}
		x, y = xx, yy
	default:
		return nil, errCode(ErrApprovalInvalid, "p256 public key length invalid")
	}
	curve := elliptic.P256()
	if x.Sign() <= 0 || y.Sign() <= 0 || !curve.IsOnCurve(x, y) {
		return nil, errCode(ErrApprovalInvalid, "p256 public key not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// verifyOperatorBinding checks workspace, escrow, request hash, and freshness
// without checking a signature (used by P-256 and WebAuthn paths).
func verifyOperatorBinding(op *OperatorApproval, wantWorkspaceID, wantEscrowID string, wantRequestHash [32]byte, nowUnix int64) *Error {
	if op == nil {
		return errCode(ErrApprovalInvalid, "operator approval required")
	}
	if strings.TrimSpace(op.WorkspaceID) == "" || strings.TrimSpace(op.EscrowID) == "" || op.IssuedAtUnix == 0 {
		return errCode(ErrApprovalInvalid, "operator approval incomplete")
	}
	if op.WorkspaceID != strings.TrimSpace(wantWorkspaceID) {
		return errCode(ErrApprovalInvalid, "operator approval workspace mismatch")
	}
	if !strings.EqualFold(op.EscrowID, strings.TrimSpace(wantEscrowID)) {
		return errCode(ErrApprovalInvalid, "operator approval escrow mismatch")
	}
	if !strings.EqualFold(op.RequestHash, hex.EncodeToString(wantRequestHash[:])) {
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
	return nil
}

func verifyP256Signature(pub *ecdsa.PublicKey, msg []byte, sig []byte) bool {
	if pub == nil || pub.Curve != elliptic.P256() || len(sig) == 0 {
		return false
	}
	digest := sha256.Sum256(msg)
	if len(sig) == 64 {
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, digest[:], r, s)
	}
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// VerifyP256OperatorApproval verifies a P-256 operator approval whose
// Signature is hex-encoded raw r||s (64 bytes) or ASN.1 DER over
// OperatorApprovalSigningBytes.
func VerifyP256OperatorApproval(pub *ecdsa.PublicKey, op *OperatorApproval, wantWorkspaceID, wantEscrowID string, wantRequestHash [32]byte, nowUnix int64) *Error {
	if pub == nil {
		return errCode(ErrApprovalInvalid, "p256 operator public key invalid")
	}
	if op == nil || strings.TrimSpace(op.Signature) == "" {
		return errCode(ErrApprovalInvalid, "operator approval incomplete")
	}
	if verr := verifyOperatorBinding(op, wantWorkspaceID, wantEscrowID, wantRequestHash, nowUnix); verr != nil {
		return verr
	}
	sig, derr := hex.DecodeString(strings.TrimSpace(op.Signature))
	if derr != nil || (len(sig) != 64 && len(sig) < 8) {
		return errCode(ErrApprovalInvalid, "operator approval signature malformed")
	}
	msg := OperatorApprovalSigningBytes(op.WorkspaceID, strings.ToLower(op.EscrowID), wantRequestHash, op.IssuedAtUnix)
	if !verifyP256Signature(pub, msg, sig) {
		return errCode(ErrApprovalInvalid, "operator approval signature invalid")
	}
	return nil
}

// ApproveWithOperatorP256 verifies a P-256 operator approval inside the
// custodian before releasing the escrow hold (SPEC-044).
func (a *MutationAuthority) ApproveWithOperatorP256(pub *ecdsa.PublicKey, op *OperatorApproval, approvalBytes []byte) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	if pub == nil {
		return errCode(ErrApprovalInvalid, "p256 operator public key not configured")
	}
	appr, perr := ParseApproval(approvalBytes)
	if perr != nil {
		return errCode(ErrApprovalInvalid, "approval malformed")
	}
	nowUnix := int64(0)
	if a.cfg.NowUnix != nil {
		nowUnix = a.cfg.NowUnix()
	}
	if verr := VerifyP256OperatorApproval(pub, op, a.cfg.WorkspaceID,
		hex.EncodeToString(appr.IdempotencyKey[:]), appr.RequestDigest, nowUnix); verr != nil {
		return verr
	}
	return a.approveLocked(approvalBytes)
}

type webauthnClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin,omitempty"`
}

// ApproveWithOperatorWebAuthn verifies an offline WebAuthn assertion
// (navigator.credentials.get) whose clientData.challenge is the base64url
// encoding of the canonical RAIL-APPROVE-V1 signing bytes. The assertion
// signature must verify with the registered P-256 credential key.
func (a *MutationAuthority) ApproveWithOperatorWebAuthn(pub *ecdsa.PublicKey, op *OperatorApproval, authData, clientData, sig, approvalBytes []byte) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	if pub == nil {
		return errCode(ErrApprovalInvalid, "webauthn p256 public key not configured")
	}
	if len(authData) < 37 {
		return errCode(ErrApprovalInvalid, "webauthn authenticator data invalid")
	}
	if authData[32]&0x01 == 0 {
		return errCode(ErrApprovalInvalid, "webauthn user presence required")
	}
	var cd webauthnClientData
	if jerr := json.Unmarshal(clientData, &cd); jerr != nil {
		return errCode(ErrApprovalInvalid, "webauthn client data invalid")
	}
	if cd.Type != "webauthn.get" {
		return errCode(ErrApprovalInvalid, "webauthn client data type invalid")
	}
	appr, perr := ParseApproval(approvalBytes)
	if perr != nil {
		return errCode(ErrApprovalInvalid, "approval malformed")
	}
	nowUnix := int64(0)
	if a.cfg.NowUnix != nil {
		nowUnix = a.cfg.NowUnix()
	}
	if verr := verifyOperatorBinding(op, a.cfg.WorkspaceID,
		hex.EncodeToString(appr.IdempotencyKey[:]), appr.RequestDigest, nowUnix); verr != nil {
		return verr
	}
	canonical := OperatorApprovalSigningBytes(op.WorkspaceID, strings.ToLower(op.EscrowID), appr.RequestDigest, op.IssuedAtUnix)
	wantChallenge := base64.RawURLEncoding.EncodeToString(canonical)
	if cd.Challenge != wantChallenge {
		if decoded, derr := base64.RawURLEncoding.DecodeString(cd.Challenge); derr != nil || string(decoded) != string(canonical) {
			return errCode(ErrApprovalInvalid, "webauthn challenge mismatch")
		}
	}
	clientHash := sha256.Sum256(clientData)
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash[:]...)
	digest := sha256.Sum256(signed)
	if len(sig) == 64 {
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return errCode(ErrApprovalInvalid, "webauthn assertion signature invalid")
		}
	} else if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errCode(ErrApprovalInvalid, "webauthn assertion signature invalid")
	}
	return a.approveLocked(approvalBytes)
}
