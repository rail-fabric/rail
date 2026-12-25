// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"sort"
	"sync"
)

const (
	AttestationEvidenceSize  = 160
	AttestationMagic         = "RAILATT1"
	AttestationDomain        = "RAIL-ATTEST-V1"
	AttestationResultDomain  = "RAIL-ATTEST-RESULT-V1"
	MaxAttestationFreshness  = 300000 // 300 s in 1 ms ticks
	MaxChallengeTTL          = 300000
	MaxAttestationChallenges = 4096
)

type AttestationEvidence struct {
	WorkloadID  [16]byte
	Measurement [32]byte
	Nonce       [16]byte
	IssuedTick  uint64
	ExpiresTick uint64
	Signature   [64]byte
}

func isZero16(b [16]byte) bool {
	var zero [16]byte
	return subtle.ConstantTimeCompare(b[:], zero[:]) == 1
}

func isZero32(b [32]byte) bool {
	var zero [32]byte
	return subtle.ConstantTimeCompare(b[:], zero[:]) == 1
}

func encodeAttestationBody(e *AttestationEvidence) ([]byte, *Error) {
	if e == nil || isZero16(e.WorkloadID) || isZero32(e.Measurement) || isZero16(e.Nonce) {
		return nil, errCode(ErrAttestationInvalid, "attestation fields")
	}
	if e.ExpiresTick <= e.IssuedTick || e.ExpiresTick-e.IssuedTick > MaxAttestationFreshness {
		return nil, errCode(ErrAttestationInvalid, "attestation freshness bounds")
	}
	buf := make([]byte, AttestationEvidenceSize)
	copy(buf[0:8], AttestationMagic)
	buf[8] = 1
	buf[9] = 1
	binary.LittleEndian.PutUint16(buf[10:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], AttestationEvidenceSize)
	copy(buf[16:32], e.WorkloadID[:])
	copy(buf[32:64], e.Measurement[:])
	copy(buf[64:80], e.Nonce[:])
	binary.LittleEndian.PutUint64(buf[80:88], e.IssuedTick)
	binary.LittleEndian.PutUint64(buf[88:96], e.ExpiresTick)
	copy(buf[96:160], e.Signature[:])
	return buf, nil
}

// SignAttestationEvidence signs an attestation body with an attester key.
func SignAttestationEvidence(e *AttestationEvidence, priv ed25519.PrivateKey) ([]byte, *Error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errCode(ErrAttestationInvalid, "attestation signer")
	}
	body, err := encodeAttestationBody(e)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(AttestationDomain)+96)
	msg = append(msg, AttestationDomain...)
	msg = append(msg, body[0:96]...)
	sig := ed25519.Sign(priv, msg)
	copy(body[96:160], sig)
	return body, nil
}

// DecodeAttestationEvidence strictly parses a 160-byte attestation envelope.
func DecodeAttestationEvidence(b []byte) (*AttestationEvidence, *Error) {
	if len(b) != AttestationEvidenceSize {
		return nil, errCode(ErrAttestationInvalid, "attestation length")
	}
	if string(b[0:8]) != AttestationMagic || b[8] != 1 || b[9] != 1 {
		return nil, errCode(ErrAttestationInvalid, "attestation magic or version")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 || binary.LittleEndian.Uint32(b[12:16]) != AttestationEvidenceSize {
		return nil, errCode(ErrAttestationInvalid, "attestation flags or length field")
	}
	e := &AttestationEvidence{}
	copy(e.WorkloadID[:], b[16:32])
	copy(e.Measurement[:], b[32:64])
	copy(e.Nonce[:], b[64:80])
	e.IssuedTick = binary.LittleEndian.Uint64(b[80:88])
	e.ExpiresTick = binary.LittleEndian.Uint64(b[88:96])
	copy(e.Signature[:], b[96:160])
	if isZero16(e.WorkloadID) || isZero32(e.Measurement) || isZero16(e.Nonce) {
		return nil, errCode(ErrAttestationInvalid, "attestation zero fields")
	}
	if e.ExpiresTick <= e.IssuedTick || e.ExpiresTick-e.IssuedTick > MaxAttestationFreshness {
		return nil, errCode(ErrAttestationInvalid, "attestation freshness bounds")
	}
	return e, nil
}

// VerifyAttestationEvidenceSignature verifies the Ed25519 signature on a
// 160-byte RAILATT1 software attestation envelope (SPEC-009 offline proof).
func VerifyAttestationEvidenceSignature(b []byte, pub ed25519.PublicKey) *Error {
	if !verifyAttestationSignature(b, pub) {
		return errCode(ErrAttestationInvalid, "attestation signature")
	}
	return nil
}

func verifyAttestationSignature(b []byte, pub ed25519.PublicKey) bool {
	if len(b) != AttestationEvidenceSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	msg := make([]byte, 0, len(AttestationDomain)+96)
	msg = append(msg, AttestationDomain...)
	msg = append(msg, b[0:96]...)
	return ed25519.Verify(pub, msg, b[96:160])
}

// AttestationLevel records the root of trust behind an attestation result.
type AttestationLevel uint8

const (
	// AttestationLevelSoftwareDev is an Ed25519-signed software statement.
	AttestationLevelSoftwareDev AttestationLevel = 0
	// AttestationLevelHardware is a hardware-rooted quote (TEE/TPM/SPIRE).
	AttestationLevelHardware AttestationLevel = 1
)

type AttestationResult struct {
	WorkloadID     [16]byte
	Measurement    [32]byte
	Nonce          [16]byte
	VerifiedTick   uint64
	ExpiresTick    uint64
	EvidenceDigest [32]byte
	ResultDigest   [32]byte
	Level          AttestationLevel
}

func computeAttestationResultDigest(r *AttestationResult) [32]byte {
	h := sha256.New()
	h.Write([]byte(AttestationResultDomain))
	h.Write(r.WorkloadID[:])
	h.Write(r.Measurement[:])
	h.Write(r.Nonce[:])
	var tmp [16]byte
	binary.LittleEndian.PutUint64(tmp[0:8], r.VerifiedTick)
	binary.LittleEndian.PutUint64(tmp[8:16], r.ExpiresTick)
	h.Write(tmp[:])
	h.Write(r.EvidenceDigest[:])
	h.Write([]byte{byte(r.Level)})
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type AttestationVerifierConfig struct {
	TrustedKeys           []ed25519.PublicKey
	ReferenceMeasurements [][32]byte
	ChallengeTTL          uint64
	MaxFreshness          uint64
	MaxChallenges         int
	// Level declares the root of trust this verifier checks. Software
	// verifiers MUST leave it zero (SoftwareDev); hardware providers set
	// AttestationLevelHardware.
	Level AttestationLevel
	// Providers registers concrete hardware attestation providers
	// (SPEC-007 §3.2). When non-empty, TrustedKeys and
	// ReferenceMeasurements may be empty; provider results are still
	// checked against ReferenceMeasurements when provided.
	Providers []AttestationProvider
}

type challengeRecord struct {
	workloadID  [16]byte
	expiresTick uint64
	used        bool
}

type AttestationVerifier struct {
	mu            sync.Mutex
	keys          []ed25519.PublicKey
	measurements  map[[32]byte]struct{}
	challenges    map[[16]byte]*challengeRecord
	challengeTTL  uint64
	maxFreshness  uint64
	maxChallenges int
	level         AttestationLevel
	providers     map[string]AttestationProvider
}

func NewAttestationVerifier(cfg AttestationVerifierConfig) (*AttestationVerifier, *Error) {
	if len(cfg.Providers) == 0 && (len(cfg.TrustedKeys) == 0 || len(cfg.ReferenceMeasurements) == 0) {
		return nil, errCode(ErrInvalidArgument, "attestation verifier requires keys and measurements")
	}
	if cfg.ChallengeTTL == 0 {
		cfg.ChallengeTTL = MaxChallengeTTL
	}
	if cfg.MaxFreshness == 0 {
		cfg.MaxFreshness = MaxAttestationFreshness
	}
	if cfg.ChallengeTTL > MaxChallengeTTL || cfg.MaxFreshness > MaxAttestationFreshness {
		return nil, errCode(ErrInvalidArgument, "attestation freshness exceeds 300 s")
	}
	if cfg.MaxChallenges == 0 {
		cfg.MaxChallenges = MaxAttestationChallenges
	}
	if cfg.MaxChallenges < 1 {
		return nil, errCode(ErrInvalidArgument, "attestation challenge cap")
	}
	v := &AttestationVerifier{
		keys:          make([]ed25519.PublicKey, 0, len(cfg.TrustedKeys)),
		measurements:  make(map[[32]byte]struct{}, len(cfg.ReferenceMeasurements)),
		challenges:    make(map[[16]byte]*challengeRecord),
		challengeTTL:  cfg.ChallengeTTL,
		maxFreshness:  cfg.MaxFreshness,
		maxChallenges: cfg.MaxChallenges,
		level:         cfg.Level,
		providers:     make(map[string]AttestationProvider, len(cfg.Providers)),
	}
	for _, p := range cfg.Providers {
		if p == nil || p.Name() == "" || len(p.Name()) > 64 {
			return nil, errCode(ErrInvalidArgument, "attestation provider name")
		}
		if _, dup := v.providers[p.Name()]; dup {
			return nil, errCode(ErrInvalidArgument, "duplicate attestation provider")
		}
		v.providers[p.Name()] = p
	}
	for _, k := range cfg.TrustedKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, errCode(ErrInvalidArgument, "attestation root key size")
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, k)
		v.keys = append(v.keys, cp)
	}
	for _, m := range cfg.ReferenceMeasurements {
		if isZero32(m) {
			return nil, errCode(ErrInvalidArgument, "reference measurement zero")
		}
		v.measurements[m] = struct{}{}
	}
	return v, nil
}

// Challenge issues a single-use 128-bit nonce bound to workloadID.
func (v *AttestationVerifier) Challenge(workloadID [16]byte, nowTick uint64) (nonce [16]byte, expiresTick uint64, err *Error) {
	if isZero16(workloadID) {
		return nonce, 0, errCode(ErrAttestationInvalid, "challenge workload")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// Prune expired challenges to keep the table bounded.
	if len(v.challenges) >= v.maxChallenges {
		for n, c := range v.challenges {
			if nowTick >= c.expiresTick {
				delete(v.challenges, n)
			}
		}
		if len(v.challenges) >= v.maxChallenges {
			return nonce, 0, errCode(ErrResourceExhausted, "attestation challenge table full")
		}
	}
	for i := 0; i < 8; i++ {
		var raw [16]byte
		if _, rerr := rand.Read(raw[:]); rerr != nil {
			return nonce, 0, errCode(ErrAttestationInvalid, "challenge randomness")
		}
		if isZero16(raw) {
			continue
		}
		if _, exists := v.challenges[raw]; exists {
			continue
		}
		exp := nowTick + v.challengeTTL
		if exp < nowTick {
			return nonce, 0, errCode(ErrAttestationInvalid, "challenge tick overflow")
		}
		v.challenges[raw] = &challengeRecord{workloadID: workloadID, expiresTick: exp}
		return raw, exp, nil
	}
	return nonce, 0, errCode(ErrAttestationInvalid, "challenge generation")
}

// Verify appraises attestation evidence and consumes the bound challenge.
func (v *AttestationVerifier) Verify(evidence []byte, nowTick uint64) (*AttestationResult, *Error) {
	e, derr := DecodeAttestationEvidence(evidence)
	if derr != nil {
		return nil, derr
	}
	verifiedSig := false
	for _, k := range v.keys {
		if verifyAttestationSignature(evidence, k) {
			verifiedSig = true
			break
		}
	}
	if !verifiedSig {
		return nil, errCode(ErrAttestationInvalid, "attestation signature")
	}
	if _, ok := v.measurements[e.Measurement]; !ok {
		return nil, errCode(ErrAttestationInvalid, "attestation measurement")
	}
	if nowTick < e.IssuedTick {
		return nil, errCode(ErrAttestationExpired, "attestation issued in future")
	}
	if nowTick >= e.ExpiresTick || nowTick-e.IssuedTick > v.maxFreshness {
		return nil, errCode(ErrAttestationExpired, "attestation expired")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.challenges[e.Nonce]
	if !ok {
		return nil, errCode(ErrAttestationInvalid, "attestation challenge unknown")
	}
	if c.workloadID != e.WorkloadID {
		return nil, errCode(ErrAttestationInvalid, "attestation workload mismatch")
	}
	if c.used {
		return nil, errCode(ErrAttestationReplayed, "attestation nonce replayed")
	}
	if nowTick >= c.expiresTick {
		return nil, errCode(ErrAttestationExpired, "attestation challenge expired")
	}
	c.used = true
	res := &AttestationResult{
		WorkloadID:     e.WorkloadID,
		Measurement:    e.Measurement,
		Nonce:          e.Nonce,
		VerifiedTick:   nowTick,
		ExpiresTick:    e.ExpiresTick,
		EvidenceDigest: sha256.Sum256(evidence),
		Level:          v.level,
	}
	if nowTick+v.maxFreshness < res.ExpiresTick {
		res.ExpiresTick = nowTick + v.maxFreshness
	}
	res.ResultDigest = computeAttestationResultDigest(res)
	return res, nil
}

// ValidateAttestationResult verifies integrity, identity, and freshness of a
// previously issued result.
func ValidateAttestationResult(r *AttestationResult, nowTick uint64) *Error {
	if r == nil || isZero16(r.WorkloadID) || isZero32(r.Measurement) || isZero16(r.Nonce) {
		return errCode(ErrAttestationInvalid, "attestation result fields")
	}
	want := computeAttestationResultDigest(r)
	if subtle.ConstantTimeCompare(want[:], r.ResultDigest[:]) != 1 {
		return errCode(ErrAttestationInvalid, "attestation result digest")
	}
	if nowTick < r.VerifiedTick {
		return errCode(ErrAttestationInvalid, "attestation result tick")
	}
	if nowTick >= r.ExpiresTick || nowTick-r.VerifiedTick > MaxAttestationFreshness {
		return errCode(ErrAttestationExpired, "attestation result expired")
	}
	return nil
}

// Providers returns the registered hardware provider names in deterministic
// sorted order.
func (v *AttestationVerifier) Providers() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]string, 0, len(v.providers))
	for name := range v.providers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// VerifyProvider appraises hardware-rooted evidence with a registered
// provider and consumes the bound single-use challenge. The provider MUST
// return AttestationLevelHardware; a software provider registered here is
// rejected with ATTESTATION_INVALID. When ReferenceMeasurements were
// configured the provider measurement MUST be in the allowlist.
func (v *AttestationVerifier) VerifyProvider(name string, evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if isZero16(expectedWorkload) || isZero16(nonce) {
		return nil, errCode(ErrAttestationInvalid, "attestation provider binding")
	}
	v.mu.Lock()
	prov, ok := v.providers[name]
	v.mu.Unlock()
	if !ok {
		return nil, errCode(ErrUnsupportedSubstrate, "attestation provider not registered")
	}
	res, err := prov.Verify(evidence, expectedWorkload, nonce, nowTick)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Level < AttestationLevelHardware {
		return nil, errCode(ErrAttestationInvalid, "provider did not return hardware attestation")
	}
	if res.WorkloadID != expectedWorkload || res.Nonce != nonce {
		return nil, errCode(ErrAttestationInvalid, "provider result binding")
	}
	if len(v.measurements) > 0 {
		if _, ok := v.measurements[res.Measurement]; !ok {
			return nil, errCode(ErrAttestationInvalid, "attestation measurement")
		}
	}
	v.mu.Lock()
	c, ok := v.challenges[nonce]
	if !ok {
		v.mu.Unlock()
		return nil, errCode(ErrAttestationInvalid, "attestation challenge unknown")
	}
	if c.workloadID != expectedWorkload {
		v.mu.Unlock()
		return nil, errCode(ErrAttestationInvalid, "attestation workload mismatch")
	}
	if c.used {
		v.mu.Unlock()
		return nil, errCode(ErrAttestationReplayed, "attestation nonce replayed")
	}
	if nowTick >= c.expiresTick {
		v.mu.Unlock()
		return nil, errCode(ErrAttestationExpired, "attestation challenge expired")
	}
	c.used = true
	v.mu.Unlock()
	if verr := ValidateAttestationResult(res, nowTick); verr != nil {
		return nil, verr
	}
	return res, nil
}
