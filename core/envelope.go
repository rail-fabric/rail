// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	EnvelopeHeaderSize   = 144
	DecisionRequestSize  = 128
	DecisionResponseSize = 80
	MaxEnvelopeSize      = 4096
	MaxPayloadSize       = 3952

	OpcodeAuthorizeMutation = 1
	OpcodeAuthorizeRead     = 2
	OpcodeEscrowRelease     = 3

	RequestFlagEscrowRequired = 0x0001

	DecisionDeny   = 0
	DecisionAllow  = 1
	DecisionEscrow = 2
)

const actionPrefixStr = "RAIL-ACTION-V1"

var (
	envelopeMagic = [8]byte{'R', 'A', 'I', 'L', 'A', 'C', 'T', '1'}
	actionPrefix  = []byte(actionPrefixStr)
)

// EnvelopeView is a zero-copy, validated view of an ActionEnvelope.
type EnvelopeView struct {
	Opcode         uint8
	Flags          uint16
	PayloadLen     uint32
	PolicyEpoch    uint64
	FencingToken   uint64
	Sequence       uint64
	AmountMinor    int64
	WorkloadID     [16]byte
	ResourceID     uint64
	IdempotencyKey [16]byte
	RequestDigest  [32]byte
	Payload        []byte
	TotalLen       uint32
}

// ActionDigest returns SHA-256("RAIL-ACTION-V1" || envelope bytes).
// For envelopes up to the 4096-byte cap it does not allocate.
func ActionDigest(env []byte) [32]byte {
	if len(env) <= MaxEnvelopeSize {
		var buf [len(actionPrefixStr) + MaxEnvelopeSize]byte
		n := copy(buf[:], actionPrefix)
		n += copy(buf[n:], env)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	h.Write(actionPrefix)
	h.Write(env)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ParseEnvelope validates and parses an ActionEnvelope into v without allocating.
func ParseEnvelopeInto(b []byte, v *EnvelopeView) ReasonCode {
	if len(b) > MaxEnvelopeSize {
		return ReasonEnvelopeTooLarge
	}
	if len(b) < 16 {
		return ReasonMalformed
	}
	if [8]byte(b[0:8]) != envelopeMagic {
		return ReasonMalformed
	}
	if b[8] != 1 {
		return ReasonUnknownVersion
	}
	if b[9] != 1 {
		return ReasonUnknownKind
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 {
		return ReasonUnknownFlag
	}
	totalLen := binary.LittleEndian.Uint32(b[12:16])
	if totalLen > MaxEnvelopeSize {
		return ReasonEnvelopeTooLarge
	}
	if int(totalLen) != len(b) {
		return ReasonMalformed
	}
	if len(b) < EnvelopeHeaderSize {
		return ReasonMalformed
	}
	if b[16] != 1 {
		return ReasonUnknownVersion
	}
	opcode := b[17]
	if opcode < 1 || opcode > 3 {
		return ReasonUnknownOpcode
	}
	reqFlags := binary.LittleEndian.Uint16(b[18:20])
	if reqFlags&^RequestFlagEscrowRequired != 0 {
		return ReasonUnknownFlag
	}
	payloadLen := binary.LittleEndian.Uint32(b[20:24])
	if payloadLen > MaxPayloadSize {
		return ReasonPayloadTooLarge
	}
	if int(payloadLen) != len(b)-EnvelopeHeaderSize {
		return ReasonMalformed
	}
	for _, c := range b[128:144] {
		if c != 0 {
			return ReasonReservedNonzero
		}
	}
	fencing := binary.LittleEndian.Uint64(b[32:40])
	if fencing != 0 && opcode != OpcodeEscrowRelease {
		return ReasonMalformed
	}
	amount := int64(binary.LittleEndian.Uint64(b[48:56]))
	if (opcode == OpcodeAuthorizeMutation || opcode == OpcodeEscrowRelease) && amount < 0 {
		return ReasonAmountInvalid
	}
	payload := b[EnvelopeHeaderSize:]
	digest := sha256.Sum256(payload)
	if !equal32(&digest, b[96:128]) {
		return ReasonRequestDigestMismatch
	}
	if v != nil {
		v.Opcode = opcode
		v.Flags = reqFlags
		v.PayloadLen = payloadLen
		v.PolicyEpoch = binary.LittleEndian.Uint64(b[24:32])
		v.FencingToken = fencing
		v.Sequence = binary.LittleEndian.Uint64(b[40:48])
		v.AmountMinor = amount
		copy(v.WorkloadID[:], b[56:72])
		v.ResourceID = binary.LittleEndian.Uint64(b[72:80])
		copy(v.IdempotencyKey[:], b[80:96])
		copy(v.RequestDigest[:], b[96:128])
		v.Payload = payload
		v.TotalLen = totalLen
	}
	return ReasonOK
}

// ParseEnvelope validates and parses an ActionEnvelope without allocating.
func ParseEnvelope(b []byte) (EnvelopeView, ReasonCode) {
	var v EnvelopeView
	code := ParseEnvelopeInto(b, &v)
	if code != ReasonOK {
		return EnvelopeView{}, code
	}
	return v, code
}

func equal32(a *[32]byte, b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var diff byte
	for i := 0; i < 32; i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// BuildEnvelope constructs a canonical ActionEnvelope. Off-path helper.
func BuildEnvelope(opcode uint8, flags uint16, policyEpoch, fencingToken, sequence uint64, amountMinor int64, workloadID [16]byte, resourceID uint64, idempotencyKey [16]byte, payload []byte) ([]byte, *Error) {
	if len(payload) > MaxPayloadSize {
		return nil, errCode(ErrMalformed, "payload too large")
	}
	if opcode < 1 || opcode > 3 {
		return nil, errCode(ErrMalformed, "unknown opcode")
	}
	if flags&^RequestFlagEscrowRequired != 0 {
		return nil, errCode(ErrMalformed, "unknown flag")
	}
	if fencingToken != 0 && opcode != OpcodeEscrowRelease {
		return nil, errCode(ErrMalformed, "fencing token must be zero")
	}
	if (opcode == OpcodeAuthorizeMutation || opcode == OpcodeEscrowRelease) && amountMinor < 0 {
		return nil, errCode(ErrMalformed, "negative amount")
	}
	total := EnvelopeHeaderSize + len(payload)
	if total > MaxEnvelopeSize {
		return nil, errCode(ErrMalformed, "envelope too large")
	}
	out := make([]byte, total)
	copy(out[0:8], envelopeMagic[:])
	out[8] = 1
	out[9] = 1
	binary.LittleEndian.PutUint16(out[10:12], 0)
	binary.LittleEndian.PutUint32(out[12:16], uint32(total))
	out[16] = 1
	out[17] = opcode
	binary.LittleEndian.PutUint16(out[18:20], flags)
	binary.LittleEndian.PutUint32(out[20:24], uint32(len(payload)))
	binary.LittleEndian.PutUint64(out[24:32], policyEpoch)
	binary.LittleEndian.PutUint64(out[32:40], fencingToken)
	binary.LittleEndian.PutUint64(out[40:48], sequence)
	binary.LittleEndian.PutUint64(out[48:56], uint64(amountMinor))
	copy(out[56:72], workloadID[:])
	binary.LittleEndian.PutUint64(out[72:80], resourceID)
	copy(out[80:96], idempotencyKey[:])
	digest := sha256.Sum256(payload)
	copy(out[96:128], digest[:])
	copy(out[144:], payload)
	return out, nil
}

// DecisionResponse is the 80-byte canonical response (SPEC-000 §6.3, SPEC-002 §3.3).
type DecisionResponse [DecisionResponseSize]byte

func (r *DecisionResponse) Version() uint8         { return r[0] }
func (r *DecisionResponse) Decision() uint8        { return r[1] }
func (r *DecisionResponse) Reason() ReasonCode     { return ReasonCode(binary.LittleEndian.Uint16(r[2:4])) }
func (r *DecisionResponse) Reserved() uint32       { return binary.LittleEndian.Uint32(r[4:8]) }
func (r *DecisionResponse) PolicyEpoch() uint64    { return binary.LittleEndian.Uint64(r[8:16]) }
func (r *DecisionResponse) FencingToken() uint64   { return binary.LittleEndian.Uint64(r[16:24]) }
func (r *DecisionResponse) ReceiptSeq() uint64     { return binary.LittleEndian.Uint64(r[24:32]) }
func (r *DecisionResponse) AuthorityEpoch() uint64 { return binary.LittleEndian.Uint64(r[32:40]) }
func (r *DecisionResponse) RequestDigest() [32]byte {
	var d [32]byte
	copy(d[:], r[40:72])
	return d
}

func (r *DecisionResponse) SetVersion(v uint8)          { r[0] = v }
func (r *DecisionResponse) SetDecision(v uint8)         { r[1] = v }
func (r *DecisionResponse) SetReason(v ReasonCode)      { binary.LittleEndian.PutUint16(r[2:4], uint16(v)) }
func (r *DecisionResponse) SetReserved(v uint32)        { binary.LittleEndian.PutUint32(r[4:8], v) }
func (r *DecisionResponse) SetPolicyEpoch(v uint64)     { binary.LittleEndian.PutUint64(r[8:16], v) }
func (r *DecisionResponse) SetFencingToken(v uint64)    { binary.LittleEndian.PutUint64(r[16:24], v) }
func (r *DecisionResponse) SetReceiptSeq(v uint64)      { binary.LittleEndian.PutUint64(r[24:32], v) }
func (r *DecisionResponse) SetAuthorityEpoch(v uint64)  { binary.LittleEndian.PutUint64(r[32:40], v) }
func (r *DecisionResponse) SetRequestDigest(d [32]byte) { copy(r[40:72], d[:]) }

// DecisionDigest returns SHA-256 of the final 80 response bytes.
func (r *DecisionResponse) DecisionDigest() [32]byte {
	return sha256.Sum256(r[:])
}

// ValidateResponse checks structural invariants of a DecisionResponse.
func ValidateResponse(r *DecisionResponse) *Error {
	if r.Version() != 1 {
		return errCode(ErrMalformed, "response version")
	}
	d := r.Decision()
	if d > DecisionEscrow {
		return errCode(ErrMalformed, "response decision")
	}
	if r.Reserved() != 0 {
		return errCode(ErrMalformed, "response reserved nonzero")
	}
	for _, b := range r[72:80] {
		if b != 0 {
			return errCode(ErrMalformed, "response reserved2 nonzero")
		}
	}
	reason := r.Reason()
	if d == DecisionDeny && (reason == ReasonOK || reason == ReasonEscrowRequired) {
		return errCode(ErrMalformed, "deny reason invalid")
	}
	if d == DecisionAllow && reason != ReasonOK {
		return errCode(ErrMalformed, "allow reason invalid")
	}
	if d == DecisionEscrow && reason != ReasonEscrowRequired {
		return errCode(ErrMalformed, "escrow reason invalid")
	}
	return nil
}
