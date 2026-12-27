// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"math"
)

const (
	ReceiptEntryMaxBytes  = 256
	ReceiptHardCapBytes   = 65536
	ReceiptTypicalBytes   = 4096
	MaxCheckpointBodySize = 512

	OutcomeCommitted    = 0
	OutcomeApplied      = 1
	OutcomeFailed       = 2
	OutcomeExpired      = 3
	OutcomeAborted      = 4
	OutcomeConfigChange = 5

	COSEAlgEdDSA   int64 = -8
	COSEAlgEd25519 int64 = -19
	COSEAlgMLDSA65 int64 = -49

	COSEHeaderAlg    int64  = 1
	COSEHeaderVDS    int64  = 395
	COSEHeaderVDP    int64  = 396
	VDSRFC9162SHA256 int64  = 1
	VDPInclusion     int64  = -1
	VDPConsistency   int64  = -2
	COSETagSign1     uint64 = 18

	EmitAlg int64 = COSEAlgEd25519
)

type SuitePolicy struct {
	AllowAlg8     bool
	AllowAlg19    bool
	AllowAlg49    bool
	RequireHybrid bool
}

func DefaultSuitePolicy() SuitePolicy {
	return SuitePolicy{AllowAlg8: true, AllowAlg19: true, AllowAlg49: true}
}

func (p SuitePolicy) Allows(alg int64) bool {
	switch alg {
	case COSEAlgEdDSA:
		return p.AllowAlg8
	case COSEAlgEd25519:
		return p.AllowAlg19
	case COSEAlgMLDSA65:
		return p.AllowAlg49
	}
	return false
}

type ReceiptEntry struct {
	PrevEntryHash  [32]byte
	Sequence       uint64
	ActionDigest   [32]byte
	DecisionDigest [32]byte
	PolicyHash     [32]byte
	FencingToken   uint64
	IdempotencyKey [16]byte
	AuthorityEpoch uint64
	OutcomeCode    uint8
}

// EncodeReceiptEntry encodes the canonical 10-item deterministic CBOR array.
func EncodeReceiptEntry(e *ReceiptEntry, dst []byte) (int, *Error) {
	if e.Sequence == 0 || e.Sequence > math.MaxInt64 {
		return 0, errCode(ErrMalformed, "receipt sequence out of range")
	}
	if e.OutcomeCode > OutcomeConfigChange {
		return 0, errCode(ErrMalformed, "receipt outcome out of range")
	}
	w := newCBORWriter(dst)
	ok := w.ArrayHeader(10) &&
		w.Uint(1) &&
		w.Bstr(e.PrevEntryHash[:]) &&
		w.Uint(e.Sequence) &&
		w.Bstr(e.ActionDigest[:]) &&
		w.Bstr(e.DecisionDigest[:]) &&
		w.Bstr(e.PolicyHash[:]) &&
		w.Uint(e.FencingToken) &&
		w.Bstr(e.IdempotencyKey[:]) &&
		w.Uint(e.AuthorityEpoch) &&
		w.Uint(uint64(e.OutcomeCode))
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "receipt entry buffer too small")
	}
	n := w.off
	if n > ReceiptEntryMaxBytes {
		return 0, errCode(ErrReceiptTooLarge, "receipt entry exceeds 256 bytes")
	}
	return n, nil
}

// EncodeReceiptEntryAlloc encodes an entry into a new slice.
func EncodeReceiptEntryAlloc(e *ReceiptEntry) ([]byte, *Error) {
	var buf [ReceiptEntryMaxBytes]byte
	n, err := EncodeReceiptEntry(e, buf[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func receiptMalformed(detail string) *Error {
	return errCode(ErrReceiptMalformed, detail)
}

// DecodeReceiptEntry strictly decodes a canonical receipt entry.
func DecodeReceiptEntry(b []byte) (ReceiptEntry, *Error) {
	var e ReceiptEntry
	if len(b) == 0 || len(b) > ReceiptEntryMaxBytes {
		return e, receiptMalformed("receipt entry length")
	}
	d := &cborDecoder{b: b}
	n, err := d.ArrayLen(10)
	if err != nil || n != 10 {
		return e, receiptMalformed("receipt entry array length")
	}
	ver, err := d.Uint()
	if err != nil || ver != 1 {
		return e, receiptMalformed("receipt entry version")
	}
	prev, err := d.Bstr(32)
	if err != nil || len(prev) != 32 {
		return e, receiptMalformed("receipt entry prev hash")
	}
	copy(e.PrevEntryHash[:], prev)
	seq, err := d.Uint()
	if err != nil || seq == 0 || seq > math.MaxInt64 {
		return e, receiptMalformed("receipt entry sequence")
	}
	e.Sequence = seq
	action, err := d.Bstr(32)
	if err != nil || len(action) != 32 {
		return e, receiptMalformed("receipt entry action digest")
	}
	copy(e.ActionDigest[:], action)
	decision, err := d.Bstr(32)
	if err != nil || len(decision) != 32 {
		return e, receiptMalformed("receipt entry decision digest")
	}
	copy(e.DecisionDigest[:], decision)
	policy, err := d.Bstr(32)
	if err != nil || len(policy) != 32 {
		return e, receiptMalformed("receipt entry policy hash")
	}
	copy(e.PolicyHash[:], policy)
	fencing, err := d.Uint()
	if err != nil {
		return e, receiptMalformed("receipt entry fencing token")
	}
	e.FencingToken = fencing
	idem, err := d.Bstr(16)
	if err != nil || len(idem) != 16 {
		return e, receiptMalformed("receipt entry idempotency key")
	}
	copy(e.IdempotencyKey[:], idem)
	authority, err := d.Uint()
	if err != nil {
		return e, receiptMalformed("receipt entry authority epoch")
	}
	e.AuthorityEpoch = authority
	outcome, err := d.Uint()
	if err != nil || outcome > OutcomeConfigChange {
		return e, receiptMalformed("receipt entry outcome")
	}
	e.OutcomeCode = uint8(outcome)
	if err := d.Finish(); err != nil {
		return e, receiptMalformed("receipt entry trailing bytes")
	}
	return e, nil
}

type InclusionProof struct {
	TreeSize  uint64
	LeafIndex uint64
	Path      [MaxProofHashes][32]byte
	PathLen   int
}

type ConsistencyProof struct {
	OldSize uint64
	NewSize uint64
	Path    [MaxProofHashes][32]byte
	PathLen int
}

func encodeInclusionProofContent(p *InclusionProof, dst []byte) (int, *Error) {
	if p.TreeSize == 0 || p.TreeSize > math.MaxInt64 || p.LeafIndex >= p.TreeSize || p.PathLen < 0 || p.PathLen > MaxProofHashes {
		return 0, receiptMalformed("inclusion proof content")
	}
	w := newCBORWriter(dst)
	ok := w.ArrayHeader(3) && w.Uint(p.TreeSize) && w.Uint(p.LeafIndex) && w.ArrayHeader(p.PathLen)
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "inclusion proof buffer")
	}
	for i := 0; i < p.PathLen; i++ {
		if !w.Bstr(p.Path[i][:]) {
			return 0, errCode(ErrReceiptTooLarge, "inclusion proof buffer")
		}
	}
	return w.off, nil
}

func encodeConsistencyProofContent(p *ConsistencyProof, dst []byte) (int, *Error) {
	if p.OldSize == 0 || p.OldSize > math.MaxInt64 || p.NewSize <= p.OldSize || p.NewSize > math.MaxInt64 || p.PathLen < 1 || p.PathLen > MaxProofHashes {
		return 0, receiptMalformed("consistency proof content")
	}
	w := newCBORWriter(dst)
	ok := w.ArrayHeader(3) && w.Uint(p.OldSize) && w.Uint(p.NewSize) && w.ArrayHeader(p.PathLen)
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "consistency proof buffer")
	}
	for i := 0; i < p.PathLen; i++ {
		if !w.Bstr(p.Path[i][:]) {
			return 0, errCode(ErrReceiptTooLarge, "consistency proof buffer")
		}
	}
	return w.off, nil
}

func decodeInclusionProofContent(b []byte) (InclusionProof, *Error) {
	var p InclusionProof
	d := &cborDecoder{b: b}
	n, err := d.ArrayLen(3)
	if err != nil || n != 3 {
		return p, receiptMalformed("inclusion proof array")
	}
	ts, err := d.Uint()
	if err != nil || ts == 0 || ts > math.MaxInt64 {
		return p, receiptMalformed("inclusion tree size")
	}
	li, err := d.Uint()
	if err != nil || li >= ts {
		return p, receiptMalformed("inclusion leaf index")
	}
	pl, err := d.ArrayLen(MaxProofHashes)
	if err != nil {
		return p, receiptMalformed("inclusion path array")
	}
	p.TreeSize = ts
	p.LeafIndex = li
	p.PathLen = pl
	for i := 0; i < pl; i++ {
		h, err := d.Bstr(32)
		if err != nil || len(h) != 32 {
			return p, receiptMalformed("inclusion path hash")
		}
		copy(p.Path[i][:], h)
	}
	if err := d.Finish(); err != nil {
		return p, receiptMalformed("inclusion proof trailing bytes")
	}
	return p, nil
}

func decodeConsistencyProofContent(b []byte) (ConsistencyProof, *Error) {
	var p ConsistencyProof
	d := &cborDecoder{b: b}
	n, err := d.ArrayLen(3)
	if err != nil || n != 3 {
		return p, receiptMalformed("consistency proof array")
	}
	os, err := d.Uint()
	if err != nil || os == 0 || os > math.MaxInt64 {
		return p, receiptMalformed("consistency old size")
	}
	ns, err := d.Uint()
	if err != nil || ns <= os || ns > math.MaxInt64 {
		return p, receiptMalformed("consistency new size")
	}
	pl, err := d.ArrayLen(MaxProofHashes)
	if err != nil || pl == 0 {
		return p, receiptMalformed("consistency path array")
	}
	p.OldSize = os
	p.NewSize = ns
	p.PathLen = pl
	for i := 0; i < pl; i++ {
		h, err := d.Bstr(32)
		if err != nil || len(h) != 32 {
			return p, receiptMalformed("consistency path hash")
		}
		copy(p.Path[i][:], h)
	}
	if err := d.Finish(); err != nil {
		return p, receiptMalformed("consistency proof trailing bytes")
	}
	return p, nil
}

// encodeProtectedHeader encodes the deterministic map {1: alg, 395: 1}.
func encodeProtectedHeader(alg int64, dst []byte) (int, *Error) {
	if alg != COSEAlgEdDSA && alg != COSEAlgEd25519 && alg != COSEAlgMLDSA65 {
		return 0, errCode(ErrAlgorithmUnsupported, "alg not supported for emission")
	}
	w := newCBORWriter(dst)
	ok := w.MapHeader(2) &&
		w.Int(COSEHeaderAlg) && w.Int(alg) &&
		w.Int(COSEHeaderVDS) && w.Int(VDSRFC9162SHA256)
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "protected header buffer")
	}
	return w.off, nil
}

// encodeReceiptProtected encodes the map {1: alg} for checkpoint signatures.
func encodeCheckpointProtected(alg int64, dst []byte) (int, *Error) {
	if alg != COSEAlgEdDSA && alg != COSEAlgEd25519 && alg != COSEAlgMLDSA65 {
		return 0, errCode(ErrAlgorithmUnsupported, "alg not supported for emission")
	}
	w := newCBORWriter(dst)
	if !w.MapHeader(1) || !w.Int(COSEHeaderAlg) || !w.Int(alg) {
		return 0, errCode(ErrReceiptTooLarge, "checkpoint protected buffer")
	}
	return w.off, nil
}

func encodeSigStructure(protected []byte, payload []byte, dst []byte) (int, *Error) {
	w := newCBORWriter(dst)
	ok := w.ArrayHeader(4) && w.Text("Signature1") && w.Bstr(protected) && w.Bstr(nil) && w.Bstr(payload)
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "sig structure buffer")
	}
	return w.off, nil
}

func buildInclusionReceiptRaw(entryCBOR []byte, treeSize, leafIndex uint64, path [][32]byte, alg int64, sign func(msg []byte) ([]byte, *Error)) ([]byte, *Error) {
	if len(path) > MaxProofHashes {
		return nil, receiptMalformed("inclusion path too long")
	}
	leaf := LeafHash(entryCBOR)
	var proof InclusionProof
	proof.TreeSize = treeSize
	proof.LeafIndex = leafIndex
	proof.PathLen = len(path)
	for i := range path {
		proof.Path[i] = path[i]
	}
	root, err := ComputeInclusionRoot(leaf, leafIndex, treeSize, path)
	if err != nil {
		return nil, err
	}
	var prot [16]byte
	pn, err := encodeProtectedHeader(alg, prot[:])
	if err != nil {
		return nil, err
	}
	var content [2304]byte
	cn, err := encodeInclusionProofContent(&proof, content[:])
	if err != nil {
		return nil, err
	}
	// unprotected: {396: {-1: [bstr(content)]}}
	var unprot [2400]byte
	w := newCBORWriter(unprot[:])
	ok := w.MapHeader(1) &&
		w.Int(COSEHeaderVDP) &&
		w.MapHeader(1) &&
		w.Int(VDPInclusion) &&
		w.ArrayHeader(1) &&
		w.Bstr(content[:cn])
	if !ok {
		return nil, errCode(ErrReceiptTooLarge, "receipt unprotected buffer")
	}
	un := w.off
	var sigStruct [256]byte
	sn, err := encodeSigStructure(prot[:pn], root[:], sigStruct[:])
	if err != nil {
		return nil, err
	}
	sig, serr := sign(sigStruct[:sn])
	if serr != nil {
		return nil, serr
	}
	out := make([]byte, 8192)
	ow := newCBORWriter(out)
	ok = ow.Tag(COSETagSign1) &&
		ow.ArrayHeader(4) &&
		ow.Bstr(prot[:pn]) &&
		ow.Raw(unprot[:un]) &&
		ow.Null() &&
		ow.Bstr(sig)
	if !ok {
		return nil, errCode(ErrReceiptTooLarge, "receipt encode buffer")
	}
	if ow.off > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "receipt exceeds hard cap")
	}
	return out[:ow.off], nil
}

// BuildInclusionReceipt builds a tagged COSE_Sign1 inclusion receipt with detached root.
func BuildInclusionReceipt(entryCBOR []byte, treeSize, leafIndex uint64, path [][32]byte, alg int64, signer ed25519.PrivateKey) ([]byte, *Error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "receipt signing key")
	}
	return buildInclusionReceiptRaw(entryCBOR, treeSize, leafIndex, path, alg, func(msg []byte) ([]byte, *Error) {
		return ed25519.Sign(signer, msg), nil
	})
}

func buildConsistencyReceiptRaw(oldSize, newSize uint64, oldRoot, newRoot [32]byte, path [][32]byte, alg int64, sign func(msg []byte) ([]byte, *Error)) ([]byte, *Error) {
	if len(path) > MaxProofHashes {
		return nil, receiptMalformed("consistency path too long")
	}
	var proof ConsistencyProof
	proof.OldSize = oldSize
	proof.NewSize = newSize
	proof.PathLen = len(path)
	for i := range path {
		proof.Path[i] = path[i]
	}
	if err := VerifyConsistency(oldSize, newSize, oldRoot, newRoot, path); err != nil {
		return nil, err
	}
	var prot [16]byte
	pn, err := encodeProtectedHeader(alg, prot[:])
	if err != nil {
		return nil, err
	}
	var content [2304]byte
	cn, err := encodeConsistencyProofContent(&proof, content[:])
	if err != nil {
		return nil, err
	}
	var unprot [2400]byte
	w := newCBORWriter(unprot[:])
	ok := w.MapHeader(1) &&
		w.Int(COSEHeaderVDP) &&
		w.MapHeader(1) &&
		w.Int(VDPConsistency) &&
		w.ArrayHeader(1) &&
		w.Bstr(content[:cn])
	if !ok {
		return nil, errCode(ErrReceiptTooLarge, "receipt unprotected buffer")
	}
	un := w.off
	var sigStruct [256]byte
	sn, err := encodeSigStructure(prot[:pn], newRoot[:], sigStruct[:])
	if err != nil {
		return nil, err
	}
	sig, serr := sign(sigStruct[:sn])
	if serr != nil {
		return nil, serr
	}
	out := make([]byte, 8192)
	ow := newCBORWriter(out)
	ok = ow.Tag(COSETagSign1) &&
		ow.ArrayHeader(4) &&
		ow.Bstr(prot[:pn]) &&
		ow.Raw(unprot[:un]) &&
		ow.Null() &&
		ow.Bstr(sig)
	if !ok {
		return nil, errCode(ErrReceiptTooLarge, "receipt encode buffer")
	}
	if ow.off > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "receipt exceeds hard cap")
	}
	return out[:ow.off], nil
}

// BuildConsistencyReceipt builds a tagged COSE_Sign1 consistency receipt.
func BuildConsistencyReceipt(oldSize, newSize uint64, oldRoot, newRoot [32]byte, path [][32]byte, alg int64, signer ed25519.PrivateKey) ([]byte, *Error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "receipt signing key")
	}
	return buildConsistencyReceiptRaw(oldSize, newSize, oldRoot, newRoot, path, alg, func(msg []byte) ([]byte, *Error) {
		return ed25519.Sign(signer, msg), nil
	})
}

type ParsedReceipt struct {
	Alg         int64
	VDS         int64
	ProofType   int64
	Protected   []byte
	Signature   []byte
	Inclusion   InclusionProof
	Consistency ConsistencyProof
}

func decodeReceipt(b []byte, policy SuitePolicy) (*ParsedReceipt, *Error) {
	if len(b) > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "receipt exceeds hard cap")
	}
	d := &cborDecoder{b: b}
	if err := d.Tag(COSETagSign1); err != nil {
		return nil, receiptMalformed("receipt tag")
	}
	n, err := d.ArrayLen(4)
	if err != nil || n != 4 {
		return nil, receiptMalformed("receipt array")
	}
	prot, err := d.Bstr(256)
	if err != nil {
		return nil, receiptMalformed("receipt protected")
	}
	// Parse protected map {1: alg, 395: 1}.
	pd := &cborDecoder{b: prot}
	mn, err := pd.MapLen(2)
	if err != nil || mn != 2 {
		return nil, receiptMalformed("protected map length")
	}
	k1, err := pd.Int()
	if err != nil || k1 != COSEHeaderAlg {
		return nil, receiptMalformed("protected alg key")
	}
	alg, err := pd.Int()
	if err != nil {
		return nil, receiptMalformed("protected alg value")
	}
	k2, err := pd.Int()
	if err != nil || k2 != COSEHeaderVDS {
		return nil, receiptMalformed("protected vds key")
	}
	vds, err := pd.Int()
	if err != nil {
		return nil, receiptMalformed("protected vds value")
	}
	if err := pd.Finish(); err != nil {
		return nil, receiptMalformed("protected trailing bytes")
	}
	if !policy.Allows(alg) {
		return nil, errCode(ErrAlgorithmUnsupported, "receipt alg not allowed")
	}
	if vds != VDSRFC9162SHA256 {
		return nil, receiptMalformed("receipt vds")
	}
	// Unprotected map {396: {-1/-2: [bstr proof]}}.
	un, err := d.MapLen(1)
	if err != nil || un != 1 {
		return nil, receiptMalformed("unprotected map length")
	}
	uk, err := d.Int()
	if err != nil || uk != COSEHeaderVDP {
		return nil, receiptMalformed("unprotected key")
	}
	pm, err := d.MapLen(1)
	if err != nil || pm != 1 {
		return nil, receiptMalformed("vdp map length")
	}
	pt, err := d.Int()
	if err != nil || (pt != VDPInclusion && pt != VDPConsistency) {
		return nil, receiptMalformed("vdp proof type")
	}
	an, err := d.ArrayLen(1)
	if err != nil || an != 1 {
		return nil, receiptMalformed("vdp proof array")
	}
	content, err := d.Bstr(4096)
	if err != nil {
		return nil, receiptMalformed("vdp proof content bstr")
	}
	if err := d.Null(); err != nil {
		return nil, receiptMalformed("receipt payload not detached null")
	}
	sig, err := d.Bstr(4096)
	if err != nil {
		return nil, receiptMalformed("receipt signature bstr")
	}
	wantSig := 64
	if alg == COSEAlgMLDSA65 {
		wantSig = 3309
	}
	if len(sig) != wantSig {
		return nil, receiptMalformed("receipt signature length")
	}
	if err := d.Finish(); err != nil {
		return nil, receiptMalformed("receipt trailing bytes")
	}
	pr := &ParsedReceipt{Alg: alg, VDS: vds, ProofType: pt, Protected: prot, Signature: sig}
	if pt == VDPInclusion {
		ip, err := decodeInclusionProofContent(content)
		if err != nil {
			return nil, err
		}
		pr.Inclusion = ip
	} else {
		cp, err := decodeConsistencyProofContent(content)
		if err != nil {
			return nil, err
		}
		pr.Consistency = cp
	}
	return pr, nil
}

// VerifyInclusionReceipt verifies a COSE_Sign1 inclusion receipt against an entry.
// It returns the recomputed root covered by the receipt signature.
func VerifyInclusionReceipt(receiptBytes, entryCBOR []byte, pub ed25519.PublicKey, policy SuitePolicy) ([32]byte, *Error) {
	var zero [32]byte
	if len(pub) != ed25519.PublicKeySize {
		return zero, errCode(ErrInvalidArgument, "receipt verify key")
	}
	pr, err := decodeReceipt(receiptBytes, policy)
	if err != nil {
		return zero, err
	}
	if policy.RequireHybrid {
		return zero, errCode(ErrHybridRequired, "hybrid receipt required")
	}
	if pr.Alg == COSEAlgMLDSA65 {
		return zero, errCode(ErrAlgorithmUnsupported, "single ML-DSA receipt requires hybrid verifier")
	}
	if pr.ProofType != VDPInclusion {
		return zero, receiptMalformed("expected inclusion receipt")
	}
	leaf := LeafHash(entryCBOR)
	path := pr.Inclusion.Path[:pr.Inclusion.PathLen]
	root, err := ComputeInclusionRoot(leaf, pr.Inclusion.LeafIndex, pr.Inclusion.TreeSize, path)
	if err != nil {
		return zero, err
	}
	var sigStruct [256]byte
	sn, err := encodeSigStructure(pr.Protected, root[:], sigStruct[:])
	if err != nil {
		return zero, err
	}
	if !ed25519.Verify(pub, sigStruct[:sn], pr.Signature) {
		return zero, errCode(ErrReceiptSignature, "inclusion receipt signature invalid")
	}
	return root, nil
}

// VerifyConsistencyReceipt verifies a COSE_Sign1 consistency receipt between roots.
func VerifyConsistencyReceipt(receiptBytes []byte, oldRoot, newRoot [32]byte, pub ed25519.PublicKey, policy SuitePolicy) *Error {
	if len(pub) != ed25519.PublicKeySize {
		return errCode(ErrInvalidArgument, "receipt verify key")
	}
	pr, err := decodeReceipt(receiptBytes, policy)
	if err != nil {
		return err
	}
	if policy.RequireHybrid {
		return errCode(ErrHybridRequired, "hybrid receipt required")
	}
	if pr.Alg == COSEAlgMLDSA65 {
		return errCode(ErrAlgorithmUnsupported, "single ML-DSA receipt requires hybrid verifier")
	}
	if pr.ProofType != VDPConsistency {
		return receiptMalformed("expected consistency receipt")
	}
	// RFC 9942: verify signature over newer root before the consistency proof.
	var sigStruct [256]byte
	sn, err := encodeSigStructure(pr.Protected, newRoot[:], sigStruct[:])
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, sigStruct[:sn], pr.Signature) {
		return errCode(ErrReceiptSignature, "consistency receipt signature invalid")
	}
	path := pr.Consistency.Path[:pr.Consistency.PathLen]
	return VerifyConsistency(pr.Consistency.OldSize, pr.Consistency.NewSize, oldRoot, newRoot, path)
}

// ---- Checkpoints and witness bundles ----

var checkpointPrefix = []byte("RAIL-CHECKPOINT-V1")

type CheckpointBody struct {
	TreeSize           uint64
	RootHash           [32]byte
	LogTimestamp       uint64
	PrevCheckpointHash [32]byte
	// Epoch is the witness configuration epoch (SPEC-007 §3.8). Zero encodes
	// the historical v1 five-element layout; non-zero encodes v2 with Epoch.
	Epoch uint64
}

// CheckpointHash returns SHA-256("RAIL-CHECKPOINT-V1" || body bytes).
func CheckpointHash(body []byte) [32]byte {
	if len(body) <= MaxCheckpointBodySize {
		var buf [len("RAIL-CHECKPOINT-V1") + MaxCheckpointBodySize]byte
		n := copy(buf[:], checkpointPrefix)
		n += copy(buf[n:], body)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	h.Write(checkpointPrefix)
	h.Write(body)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func EncodeCheckpointBody(c *CheckpointBody) ([]byte, *Error) {
	if c.TreeSize == 0 || c.TreeSize > math.MaxInt64 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint tree size")
	}
	buf := make([]byte, MaxCheckpointBodySize)
	w := newCBORWriter(buf)
	var ok bool
	if c.Epoch <= 1 {
		ok = w.ArrayHeader(5) &&
			w.Uint(1) &&
			w.Uint(c.TreeSize) &&
			w.Bstr(c.RootHash[:]) &&
			w.Uint(c.LogTimestamp) &&
			w.Bstr(c.PrevCheckpointHash[:])
	} else {
		ok = w.ArrayHeader(6) &&
			w.Uint(2) &&
			w.Uint(c.TreeSize) &&
			w.Bstr(c.RootHash[:]) &&
			w.Uint(c.LogTimestamp) &&
			w.Bstr(c.PrevCheckpointHash[:]) &&
			w.Uint(c.Epoch)
	}
	if !ok || w.off > MaxCheckpointBodySize {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body encode")
	}
	out := make([]byte, w.off)
	copy(out, buf[:w.off])
	return out, nil
}

func DecodeCheckpointBody(b []byte) (*CheckpointBody, *Error) {
	if len(b) == 0 || len(b) > MaxCheckpointBodySize {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body length")
	}
	d := &cborDecoder{b: b}
	n, err := d.ArrayLen(6)
	if err != nil || (n != 5 && n != 6) {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body array")
	}
	ver, err := d.Uint()
	if err != nil || (n == 5 && ver != 1) || (n == 6 && ver != 2) {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body version")
	}
	ts, err := d.Uint()
	if err != nil || ts == 0 || ts > math.MaxInt64 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body tree size")
	}
	root, err := d.Bstr(32)
	if err != nil || len(root) != 32 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body root")
	}
	tsTick, err := d.Uint()
	if err != nil {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body timestamp")
	}
	prev, err := d.Bstr(32)
	if err != nil || len(prev) != 32 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body prev hash")
	}
	epoch := uint64(1)
	if n == 6 {
		ep, eerr := d.Uint()
		if eerr != nil || ep < 2 {
			return nil, errCode(ErrCheckpointInvalid, "checkpoint body epoch")
		}
		epoch = ep
	}
	if err := d.Finish(); err != nil {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint body trailing bytes")
	}
	c := &CheckpointBody{TreeSize: ts, LogTimestamp: tsTick, Epoch: epoch}
	copy(c.RootHash[:], root)
	copy(c.PrevCheckpointHash[:], prev)
	return c, nil
}

// EncodeCheckpointCOSESign1 creates a tagged COSE_Sign1 over the checkpoint body.
func EncodeCheckpointCOSESign1(body []byte, alg int64, signer ed25519.PrivateKey) ([]byte, *Error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "checkpoint signing key")
	}
	var prot [16]byte
	pn, err := encodeCheckpointProtected(alg, prot[:])
	if err != nil {
		return nil, err
	}
	var sigStruct [768]byte
	sn, err := encodeSigStructure(prot[:pn], body, sigStruct[:])
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(signer, sigStruct[:sn])
	out := make([]byte, 1024)
	w := newCBORWriter(out)
	ok := w.Tag(COSETagSign1) &&
		w.ArrayHeader(4) &&
		w.Bstr(prot[:pn]) &&
		w.MapHeader(0) &&
		w.Bstr(body) &&
		w.Bstr(sig)
	if !ok {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint cose encode")
	}
	res := make([]byte, w.off)
	copy(res, out[:w.off])
	return res, nil
}

func VerifyCheckpointCOSESign1(sigBytes, expectedBody []byte, pub ed25519.PublicKey, policy SuitePolicy) *Error {
	if len(pub) != ed25519.PublicKeySize {
		return errCode(ErrInvalidArgument, "checkpoint verify key")
	}
	d := &cborDecoder{b: sigBytes}
	if err := d.Tag(COSETagSign1); err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint cose tag")
	}
	n, err := d.ArrayLen(4)
	if err != nil || n != 4 {
		return errCode(ErrCheckpointInvalid, "checkpoint cose array")
	}
	prot, err := d.Bstr(64)
	if err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint cose protected")
	}
	pd := &cborDecoder{b: prot}
	mn, err := pd.MapLen(1)
	if err != nil || mn != 1 {
		return errCode(ErrCheckpointInvalid, "checkpoint protected map")
	}
	k, err := pd.Int()
	if err != nil || k != COSEHeaderAlg {
		return errCode(ErrCheckpointInvalid, "checkpoint protected key")
	}
	alg, err := pd.Int()
	if err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint protected alg")
	}
	if err := pd.Finish(); err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint protected trailing")
	}
	if !policy.Allows(alg) {
		return errCode(ErrAlgorithmUnsupported, "checkpoint alg not allowed")
	}
	un, err := d.MapLen(0)
	if err != nil || un != 0 {
		return errCode(ErrCheckpointInvalid, "checkpoint unprotected not empty")
	}
	payload, err := d.Bstr(MaxCheckpointBodySize)
	if err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint payload")
	}
	if len(payload) != len(expectedBody) || !bytesEqual(payload, expectedBody) {
		return errCode(ErrCheckpointInvalid, "checkpoint payload mismatch")
	}
	sig, err := d.Bstr(64)
	if err != nil || len(sig) != 64 {
		return errCode(ErrCheckpointInvalid, "checkpoint signature")
	}
	if err := d.Finish(); err != nil {
		return errCode(ErrCheckpointInvalid, "checkpoint cose trailing")
	}
	var sigStruct [768]byte
	sn, err := encodeSigStructure(prot, expectedBody, sigStruct[:])
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, sigStruct[:sn], sig) {
		return errCode(ErrCheckpointInvalid, "checkpoint signature invalid")
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// EncodeCheckpointBundle encodes [log_signature:bstr, witnesses:[+ bstr]].
func EncodeCheckpointBundle(logSig []byte, witnessSigs [][]byte) ([]byte, *Error) {
	if len(logSig) == 0 || len(witnessSigs) == 0 || len(witnessSigs) > 16 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint bundle arguments")
	}
	buf := make([]byte, 4096)
	w := newCBORWriter(buf)
	ok := w.ArrayHeader(2) && w.Bstr(logSig) && w.ArrayHeader(len(witnessSigs))
	for i := 0; ok && i < len(witnessSigs); i++ {
		ok = w.Bstr(witnessSigs[i])
	}
	if !ok {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint bundle encode")
	}
	out := make([]byte, w.off)
	copy(out, buf[:w.off])
	return out, nil
}

// BuildCheckpointBundle signs a checkpoint body with the log key and witnesses.
func BuildCheckpointBundle(body []byte, alg int64, logPriv ed25519.PrivateKey, witnessPrivs []ed25519.PrivateKey) ([]byte, *Error) {
	logSig, err := EncodeCheckpointCOSESign1(body, alg, logPriv)
	if err != nil {
		return nil, err
	}
	wSigs := make([][]byte, 0, len(witnessPrivs))
	for _, wp := range witnessPrivs {
		ws, err := EncodeCheckpointCOSESign1(body, alg, wp)
		if err != nil {
			return nil, err
		}
		wSigs = append(wSigs, ws)
	}
	return EncodeCheckpointBundle(logSig, wSigs)
}

type decodedBundle struct {
	LogSig    []byte
	Witnesses [][]byte
}

func decodeCheckpointBundle(raw []byte) (*decodedBundle, *Error) {
	if len(raw) > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "checkpoint bundle too large")
	}
	d := &cborDecoder{b: raw}
	n, err := d.ArrayLen(2)
	if err != nil || n != 2 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint bundle array")
	}
	ls, err := d.Bstr(4096)
	if err != nil || len(ls) == 0 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint log signature")
	}
	wn, err := d.ArrayLen(16)
	if err != nil || wn == 0 {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint witness array")
	}
	b := &decodedBundle{LogSig: ls}
	for i := 0; i < wn; i++ {
		ws, err := d.Bstr(4096)
		if err != nil || len(ws) == 0 {
			return nil, errCode(ErrCheckpointInvalid, "checkpoint witness signature")
		}
		b.Witnesses = append(b.Witnesses, ws)
	}
	if err := d.Finish(); err != nil {
		return nil, errCode(ErrCheckpointInvalid, "checkpoint bundle trailing bytes")
	}
	return b, nil
}

// VerifyCheckpointBundle verifies log and 2-of-3 witness signatures over bodyRaw.
func VerifyCheckpointBundle(bundleRaw, bodyRaw []byte, logPub ed25519.PublicKey, witnesses []ed25519.PublicKey, policy SuitePolicy) *Error {
	return VerifyCheckpointBundleQuorum(bundleRaw, bodyRaw, logPub, witnesses, 2, policy)
}

// VerifyCheckpointBundleQuorum verifies a checkpoint bundle against a witness
// set and explicit quorum threshold (SPEC-007 §3.8).
func VerifyCheckpointBundleQuorum(bundleRaw, bodyRaw []byte, logPub ed25519.PublicKey, witnesses []ed25519.PublicKey, quorum int, policy SuitePolicy) *Error {
	if _, err := DecodeCheckpointBody(bodyRaw); err != nil {
		return err
	}
	if len(witnesses) < 2 || len(witnesses) > 3 {
		return errCode(ErrCheckpointInvalid, "witness registry must hold 2..3 keys")
	}
	if quorum < 2 || quorum > len(witnesses) {
		return errCode(ErrCheckpointInvalid, "witness quorum out of range")
	}
	b, err := decodeCheckpointBundle(bundleRaw)
	if err != nil {
		return err
	}
	if err := VerifyCheckpointCOSESign1(b.LogSig, bodyRaw, logPub, policy); err != nil {
		if err.Code == ErrAlgorithmUnsupported {
			return err
		}
		return errCode(ErrCheckpointInvalid, "log signature invalid")
	}
	used := make([]bool, len(witnesses))
	valid := 0
	for _, ws := range b.Witnesses {
		matched := -1
		for ki := range witnesses {
			if VerifyCheckpointCOSESign1(ws, bodyRaw, witnesses[ki], policy) == nil {
				matched = ki
				break
			}
		}
		if matched < 0 {
			// Distinguish algorithm unsupported vs invalid signature.
			if algErr := witnessAlgUnsupported(ws, policy); algErr != nil {
				return algErr
			}
			return errCode(ErrCheckpointInvalid, "unknown or invalid witness signature")
		}
		if used[matched] {
			return errCode(ErrCheckpointInvalid, "duplicate witness key")
		}
		used[matched] = true
		valid++
	}
	if valid < quorum {
		return errCode(ErrCheckpointNoQuorum, "fewer than quorum distinct witnesses")
	}
	return nil
}

func witnessAlgUnsupported(sigBytes []byte, policy SuitePolicy) *Error {
	// Parse just enough to report ALGORITHM_UNSUPPORTED when alg is not allowed.
	d := &cborDecoder{b: sigBytes}
	if err := d.Tag(COSETagSign1); err != nil {
		return nil
	}
	if n, err := d.ArrayLen(4); err != nil || n != 4 {
		return nil
	}
	prot, err := d.Bstr(64)
	if err != nil {
		return nil
	}
	pd := &cborDecoder{b: prot}
	if mn, err := pd.MapLen(1); err != nil || mn != 1 {
		return nil
	}
	if k, err := pd.Int(); err != nil || k != COSEHeaderAlg {
		return nil
	}
	alg, err := pd.Int()
	if err != nil {
		return nil
	}
	if !policy.Allows(alg) {
		return errCode(ErrAlgorithmUnsupported, "checkpoint alg not allowed")
	}
	return nil
}

// CheckpointState tracks the last accepted checkpoint for chain and fork checks.
type CheckpointState struct {
	Initialized bool
	TreeSize    uint64
	RootHash    [32]byte
	Body        []byte
}

// VerifyAndAdvance verifies a checkpoint bundle and advances the chain state.
func (s *CheckpointState) VerifyAndAdvance(bundleRaw, bodyRaw []byte, logPub ed25519.PublicKey, witnesses []ed25519.PublicKey, policy SuitePolicy) *Error {
	return s.VerifyAndAdvanceQuorum(bundleRaw, bodyRaw, logPub, witnesses, 2, policy)
}

// VerifyAndAdvanceQuorum verifies a checkpoint bundle with an explicit
// witness quorum and advances the chain state.
func (s *CheckpointState) VerifyAndAdvanceQuorum(bundleRaw, bodyRaw []byte, logPub ed25519.PublicKey, witnesses []ed25519.PublicKey, quorum int, policy SuitePolicy) *Error {
	if err := VerifyCheckpointBundleQuorum(bundleRaw, bodyRaw, logPub, witnesses, quorum, policy); err != nil {
		return err
	}
	body, err := DecodeCheckpointBody(bodyRaw)
	if err != nil {
		return err
	}
	if !s.Initialized {
		var zero [32]byte
		if body.PrevCheckpointHash != zero {
			return errCode(ErrCheckpointInvalid, "genesis checkpoint prev hash must be zero")
		}
	} else {
		wantPrev := CheckpointHash(s.Body)
		if body.PrevCheckpointHash != wantPrev {
			return errCode(ErrCheckpointInvalid, "checkpoint prev hash mismatch")
		}
		if body.TreeSize == s.TreeSize {
			if body.RootHash != s.RootHash {
				return errCode(ErrLogFork, "conflicting checkpoint at same tree size")
			}
			return errCode(ErrCheckpointInvalid, "checkpoint tree size not strictly greater")
		}
		if body.TreeSize < s.TreeSize {
			return errCode(ErrCheckpointInvalid, "checkpoint tree size regression")
		}
	}
	bodyCopy := make([]byte, len(bodyRaw))
	copy(bodyCopy, bodyRaw)
	s.Initialized = true
	s.TreeSize = body.TreeSize
	s.RootHash = body.RootHash
	s.Body = bodyCopy
	return nil
}

// DetectCheckpointEquivocation fails closed with WITNESS_EQUIVOCATION when two
// checkpoint bodies claim the same tree size and witness epoch with different
// roots or previous-checkpoint hashes.
func DetectCheckpointEquivocation(bodies [][]byte) *Error {
	type head struct {
		root [32]byte
		prev [32]byte
	}
	seen := map[[2]uint64]head{}
	for _, raw := range bodies {
		cp, err := DecodeCheckpointBody(raw)
		if err != nil {
			return err
		}
		key := [2]uint64{cp.TreeSize, cp.Epoch}
		if prev, ok := seen[key]; ok {
			if prev.root != cp.RootHash || prev.prev != cp.PrevCheckpointHash {
				return errCode(ErrWitnessEquivocation, "conflicting checkpoints at same tree size and epoch")
			}
			continue
		}
		seen[key] = head{root: cp.RootHash, prev: cp.PrevCheckpointHash}
	}
	return nil
}

// VerifyCheckpointSet verifies every checkpoint bundle and then rejects
// equivocation between any two valid checkpoints.
func VerifyCheckpointSet(bodies, bundles [][]byte, logPub ed25519.PublicKey, witnesses []ed25519.PublicKey, policy SuitePolicy) *Error {
	if len(bodies) == 0 || len(bodies) != len(bundles) {
		return errCode(ErrCheckpointInvalid, "checkpoint set size")
	}
	for i := range bodies {
		if err := VerifyCheckpointBundle(bundles[i], bodies[i], logPub, witnesses, policy); err != nil {
			return err
		}
	}
	return DetectCheckpointEquivocation(bodies)
}
