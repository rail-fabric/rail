// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

const (
	MutationLeaseSize      = 256
	ApprovalSize           = 192
	LeaseSignPrefix        = "RAIL-LEASE-V1"
	ApprovalSignPrefix     = "RAIL-APPROVAL-V1"
	LeaseFlagEscrowRelease = 0x0001
)

type MutationLease struct {
	Flags          uint16
	AuthorityEpoch uint64
	PolicyEpoch    uint64
	ResourceID     uint64
	FencingToken   uint64
	IssuedTick     uint64
	ExpiresTick    uint64
	WorkloadID     [16]byte
	IdempotencyKey [16]byte
	RequestDigest  [32]byte
	ActionDigest   [32]byte
	ApprovalDigest [32]byte
	Signature      [64]byte
}

func leaseSignInput(b []byte) [192 + len(LeaseSignPrefix)]byte {
	var buf [192 + len(LeaseSignPrefix)]byte
	copy(buf[:], LeaseSignPrefix)
	copy(buf[len(LeaseSignPrefix):], b[:192])
	return buf
}

// ParseLease structurally validates a 256-byte MutationLease.
func ParseLease(b []byte) (MutationLease, *Error) {
	var l MutationLease
	if len(b) != MutationLeaseSize {
		return l, errCode(ErrMalformed, "lease length")
	}
	if [8]byte(b[0:8]) != [8]byte{'R', 'A', 'I', 'L', 'L', 'S', 'E', '1'} {
		return l, errCode(ErrMalformed, "lease magic")
	}
	if b[8] != 1 {
		return l, errCode(ErrMalformed, "lease version")
	}
	if b[9] != 1 {
		return l, errCode(ErrMalformed, "lease kind")
	}
	l.Flags = binary.LittleEndian.Uint16(b[10:12])
	if l.Flags&^LeaseFlagEscrowRelease != 0 {
		return l, errCode(ErrMalformed, "lease flags")
	}
	if binary.LittleEndian.Uint16(b[12:14]) != MutationLeaseSize {
		return l, errCode(ErrMalformed, "lease bytes")
	}
	if binary.LittleEndian.Uint16(b[14:16]) != 0 {
		return l, errCode(ErrMalformed, "lease reserved0")
	}
	l.AuthorityEpoch = binary.LittleEndian.Uint64(b[16:24])
	l.PolicyEpoch = binary.LittleEndian.Uint64(b[24:32])
	l.ResourceID = binary.LittleEndian.Uint64(b[32:40])
	l.FencingToken = binary.LittleEndian.Uint64(b[40:48])
	l.IssuedTick = binary.LittleEndian.Uint64(b[48:56])
	l.ExpiresTick = binary.LittleEndian.Uint64(b[56:64])
	if l.AuthorityEpoch == 0 || l.PolicyEpoch == 0 || l.ResourceID == 0 || l.FencingToken == 0 {
		return l, errCode(ErrMalformed, "lease zero field")
	}
	if l.ExpiresTick <= l.IssuedTick {
		return l, errCode(ErrMalformed, "lease tick window")
	}
	copy(l.WorkloadID[:], b[64:80])
	copy(l.IdempotencyKey[:], b[80:96])
	copy(l.RequestDigest[:], b[96:128])
	copy(l.ActionDigest[:], b[128:160])
	copy(l.ApprovalDigest[:], b[160:192])
	copy(l.Signature[:], b[192:256])
	if l.Flags&LeaseFlagEscrowRelease == 0 {
		for _, c := range l.ApprovalDigest {
			if c != 0 {
				return l, errCode(ErrMalformed, "lease approval digest without flag")
			}
		}
	}
	return l, nil
}

// EncodeLease serializes a MutationLease to its canonical 256-byte layout.
func EncodeLease(l *MutationLease) [MutationLeaseSize]byte {
	var out [MutationLeaseSize]byte
	copy(out[0:8], []byte("RAILLSE1"))
	out[8] = 1
	out[9] = 1
	binary.LittleEndian.PutUint16(out[10:12], l.Flags)
	binary.LittleEndian.PutUint16(out[12:14], MutationLeaseSize)
	binary.LittleEndian.PutUint16(out[14:16], 0)
	binary.LittleEndian.PutUint64(out[16:24], l.AuthorityEpoch)
	binary.LittleEndian.PutUint64(out[24:32], l.PolicyEpoch)
	binary.LittleEndian.PutUint64(out[32:40], l.ResourceID)
	binary.LittleEndian.PutUint64(out[40:48], l.FencingToken)
	binary.LittleEndian.PutUint64(out[48:56], l.IssuedTick)
	binary.LittleEndian.PutUint64(out[56:64], l.ExpiresTick)
	copy(out[64:80], l.WorkloadID[:])
	copy(out[80:96], l.IdempotencyKey[:])
	copy(out[96:128], l.RequestDigest[:])
	copy(out[128:160], l.ActionDigest[:])
	copy(out[160:192], l.ApprovalDigest[:])
	copy(out[192:256], l.Signature[:])
	return out
}

// SignLease signs a MutationLease with Ed25519 over the domain-separated prefix.
func SignLease(l *MutationLease, priv ed25519.PrivateKey) *Error {
	if len(priv) != ed25519.PrivateKeySize {
		return errCode(ErrInvalidArgument, "lease signing key")
	}
	raw := EncodeLease(l)
	if _, err := ParseLease(raw[:]); err != nil {
		return err
	}
	in := leaseSignInput(raw[:])
	sig := ed25519.Sign(priv, in[:])
	copy(l.Signature[:], sig)
	copy(raw[192:256], sig)
	return nil
}

// VerifyLease parses and verifies a MutationLease signature.
func VerifyLease(b []byte, pub ed25519.PublicKey) (MutationLease, *Error) {
	l, err := ParseLease(b)
	if err != nil {
		return l, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return l, errCode(ErrInvalidArgument, "lease verify key")
	}
	in := leaseSignInput(b)
	if !ed25519.Verify(pub, in[:], l.Signature[:]) {
		return l, errCode(ErrMalformed, "lease signature invalid")
	}
	return l, nil
}

// CheckLeaseAuthorization enforces expiry, epoch match, and the policy TTL bound.
func CheckLeaseAuthorization(l *MutationLease, nowTick, policyEpoch, authorityEpoch, leaseTTL uint64) *Error {
	if l.ExpiresTick > l.IssuedTick+leaseTTL {
		return errCode(ErrMalformed, "lease exceeds ttl")
	}
	if nowTick >= l.ExpiresTick {
		return errCode(ErrMalformed, "lease expired")
	}
	if l.PolicyEpoch != policyEpoch {
		return errCode(ErrMalformed, "lease policy epoch")
	}
	if l.AuthorityEpoch != authorityEpoch {
		return errCode(ErrMalformed, "lease authority epoch")
	}
	return nil
}

type Approval struct {
	RequestDigest  [32]byte
	IdempotencyKey [16]byte
	FencingToken   uint64
	PolicyEpoch    uint64
	AuthorityEpoch uint64
	ExpiresTick    uint64
	ApproverID     [16]byte
	Signature      [64]byte
}

func approvalSignInput(b []byte) [128 + len(ApprovalSignPrefix)]byte {
	var buf [128 + len(ApprovalSignPrefix)]byte
	copy(buf[:], ApprovalSignPrefix)
	copy(buf[len(ApprovalSignPrefix):], b[:128])
	return buf
}

// ParseApproval structurally validates a 192-byte Approval.
func ParseApproval(b []byte) (Approval, *Error) {
	var a Approval
	if len(b) != ApprovalSize {
		return a, errCode(ErrMalformed, "approval length")
	}
	if [8]byte(b[0:8]) != [8]byte{'R', 'A', 'I', 'L', 'A', 'P', 'R', '1'} {
		return a, errCode(ErrMalformed, "approval magic")
	}
	if b[8] != 1 {
		return a, errCode(ErrMalformed, "approval version")
	}
	if b[9] != 1 {
		return a, errCode(ErrMalformed, "approval kind")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 {
		return a, errCode(ErrMalformed, "approval flags")
	}
	if binary.LittleEndian.Uint16(b[12:14]) != ApprovalSize {
		return a, errCode(ErrMalformed, "approval bytes")
	}
	if binary.LittleEndian.Uint16(b[14:16]) != 0 {
		return a, errCode(ErrMalformed, "approval reserved0")
	}
	copy(a.RequestDigest[:], b[16:48])
	copy(a.IdempotencyKey[:], b[48:64])
	a.FencingToken = binary.LittleEndian.Uint64(b[64:72])
	a.PolicyEpoch = binary.LittleEndian.Uint64(b[72:80])
	a.AuthorityEpoch = binary.LittleEndian.Uint64(b[80:88])
	a.ExpiresTick = binary.LittleEndian.Uint64(b[88:96])
	copy(a.ApproverID[:], b[96:112])
	for _, c := range b[112:128] {
		if c != 0 {
			return a, errCode(ErrMalformed, "approval reserved1")
		}
	}
	copy(a.Signature[:], b[128:192])
	if a.FencingToken == 0 || a.PolicyEpoch == 0 || a.AuthorityEpoch == 0 || a.ExpiresTick == 0 {
		return a, errCode(ErrMalformed, "approval zero field")
	}
	return a, nil
}

// EncodeApproval serializes an Approval to its canonical 192-byte layout.
func EncodeApproval(a *Approval) [ApprovalSize]byte {
	var out [ApprovalSize]byte
	copy(out[0:8], []byte("RAILAPR1"))
	out[8] = 1
	out[9] = 1
	binary.LittleEndian.PutUint16(out[12:14], ApprovalSize)
	copy(out[16:48], a.RequestDigest[:])
	copy(out[48:64], a.IdempotencyKey[:])
	binary.LittleEndian.PutUint64(out[64:72], a.FencingToken)
	binary.LittleEndian.PutUint64(out[72:80], a.PolicyEpoch)
	binary.LittleEndian.PutUint64(out[80:88], a.AuthorityEpoch)
	binary.LittleEndian.PutUint64(out[88:96], a.ExpiresTick)
	copy(out[96:112], a.ApproverID[:])
	copy(out[128:192], a.Signature[:])
	return out
}

// SignApproval signs an Approval with Ed25519 over its domain-separated prefix.
func SignApproval(a *Approval, priv ed25519.PrivateKey) *Error {
	if len(priv) != ed25519.PrivateKeySize {
		return errCode(ErrInvalidArgument, "approval signing key")
	}
	raw := EncodeApproval(a)
	if _, err := ParseApproval(raw[:]); err != nil {
		return err
	}
	in := approvalSignInput(raw[:])
	sig := ed25519.Sign(priv, in[:])
	copy(a.Signature[:], sig)
	copy(raw[128:192], sig)
	return nil
}

// VerifyApproval parses and verifies an Approval signature.
func VerifyApproval(b []byte, pub ed25519.PublicKey) (Approval, *Error) {
	a, err := ParseApproval(b)
	if err != nil {
		return a, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return a, errCode(ErrInvalidArgument, "approval verify key")
	}
	in := approvalSignInput(b)
	if !ed25519.Verify(pub, in[:], a.Signature[:]) {
		return a, errCode(ErrApprovalInvalid, "approval signature invalid")
	}
	return a, nil
}

// ApprovalDigest returns SHA-256 of the canonical 192-byte approval.
func ApprovalDigest(b []byte) [32]byte {
	return sha256.Sum256(b)
}
