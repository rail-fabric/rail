// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// HybridReceiptTag wraps [bstr(Ed25519 COSE_Sign1), bstr(ML-DSA-65 COSE_Sign1)]
// (SPEC-007 §3.4).
const HybridReceiptTag uint64 = 399

// MLDSA65KeyFromSeed derives an ML-DSA-65 private key from a 32-byte seed.
func MLDSA65KeyFromSeed(seed [32]byte) *mldsa65.PrivateKey {
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk
}

// MLDSA65PublicFromSeed returns the raw 1,952-byte ML-DSA-65 public key.
func MLDSA65PublicFromSeed(seed [32]byte) []byte {
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	return pk.Bytes()
}

// MLDSA65PublicKeyFromBytes parses a raw FIPS 204 ML-DSA-65 public key.
func MLDSA65PublicKeyFromBytes(b []byte) (*mldsa65.PublicKey, *Error) {
	if len(b) != mldsa65.PublicKeySize {
		return nil, errCode(ErrInvalidArgument, "mldsa public key length")
	}
	var buf [mldsa65.PublicKeySize]byte
	copy(buf[:], b)
	pk := new(mldsa65.PublicKey)
	pk.Unpack(&buf)
	return pk, nil
}

func mldsaSignFunc(priv *mldsa65.PrivateKey) func([]byte) ([]byte, *Error) {
	return func(msg []byte) ([]byte, *Error) {
		if priv == nil {
			return nil, errCode(ErrInvalidArgument, "mldsa signing key")
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(priv, msg, nil, false, sig); err != nil {
			return nil, errCode(ErrReceiptSignature, "mldsa sign failed")
		}
		return sig, nil
	}
}

func encodeHybridReceipt(edReceipt, mldsaReceipt []byte) ([]byte, *Error) {
	out := make([]byte, 16384)
	w := newCBORWriter(out)
	ok := w.Tag(HybridReceiptTag) &&
		w.ArrayHeader(2) &&
		w.Bstr(edReceipt) &&
		w.Bstr(mldsaReceipt)
	if !ok {
		return nil, errCode(ErrReceiptTooLarge, "hybrid receipt buffer")
	}
	if w.off > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "hybrid receipt exceeds hard cap")
	}
	res := make([]byte, w.off)
	copy(res, out[:w.off])
	return res, nil
}

func decodeHybridReceipt(raw []byte) (edReceipt, mldsaReceipt []byte, err *Error) {
	if len(raw) > ReceiptHardCapBytes {
		return nil, nil, errCode(ErrReceiptTooLarge, "hybrid receipt exceeds hard cap")
	}
	d := &cborDecoder{b: raw}
	if terr := d.Tag(HybridReceiptTag); terr != nil {
		return nil, nil, errCode(ErrReceiptMalformed, "hybrid receipt tag")
	}
	n, aerr := d.ArrayLen(2)
	if aerr != nil || n != 2 {
		return nil, nil, errCode(ErrReceiptMalformed, "hybrid receipt array")
	}
	ed, e1 := d.Bstr(8192)
	if e1 != nil || len(ed) == 0 {
		return nil, nil, errCode(ErrReceiptMalformed, "hybrid ed receipt")
	}
	ml, e2 := d.Bstr(16384)
	if e2 != nil || len(ml) == 0 {
		return nil, nil, errCode(ErrReceiptMalformed, "hybrid mldsa receipt")
	}
	if ferr := d.Finish(); ferr != nil {
		return nil, nil, errCode(ErrReceiptMalformed, "hybrid receipt trailing bytes")
	}
	return ed, ml, nil
}

func sameInclusionProof(a, b InclusionProof) bool {
	if a.TreeSize != b.TreeSize || a.LeafIndex != b.LeafIndex || a.PathLen != b.PathLen {
		return false
	}
	for i := 0; i < a.PathLen; i++ {
		if a.Path[i] != b.Path[i] {
			return false
		}
	}
	return true
}

func sameConsistencyProof(a, b ConsistencyProof) bool {
	if a.OldSize != b.OldSize || a.NewSize != b.NewSize || a.PathLen != b.PathLen {
		return false
	}
	for i := 0; i < a.PathLen; i++ {
		if a.Path[i] != b.Path[i] {
			return false
		}
	}
	return true
}

// BuildHybridInclusionReceipt emits tag 399 over an Ed25519 (-19) and an
// ML-DSA-65 (-49) COSE_Sign1 over the same proof and root (SPEC-007 §3.4).
func BuildHybridInclusionReceipt(entryCBOR []byte, treeSize, leafIndex uint64, path [][32]byte, edSigner ed25519.PrivateKey, mldsaSigner *mldsa65.PrivateKey) ([]byte, *Error) {
	if len(edSigner) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "hybrid ed signing key")
	}
	edReceipt, err := buildInclusionReceiptRaw(entryCBOR, treeSize, leafIndex, path, COSEAlgEd25519, func(msg []byte) ([]byte, *Error) {
		return ed25519.Sign(edSigner, msg), nil
	})
	if err != nil {
		return nil, err
	}
	mlReceipt, err := buildInclusionReceiptRaw(entryCBOR, treeSize, leafIndex, path, COSEAlgMLDSA65, mldsaSignFunc(mldsaSigner))
	if err != nil {
		return nil, err
	}
	return encodeHybridReceipt(edReceipt, mlReceipt)
}

// BuildHybridConsistencyReceipt emits tag 399 over Ed25519 (-19) and
// ML-DSA-65 (-49) consistency receipts.
func BuildHybridConsistencyReceipt(oldSize, newSize uint64, oldRoot, newRoot [32]byte, path [][32]byte, edSigner ed25519.PrivateKey, mldsaSigner *mldsa65.PrivateKey) ([]byte, *Error) {
	if len(edSigner) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "hybrid ed signing key")
	}
	edReceipt, err := buildConsistencyReceiptRaw(oldSize, newSize, oldRoot, newRoot, path, COSEAlgEd25519, func(msg []byte) ([]byte, *Error) {
		return ed25519.Sign(edSigner, msg), nil
	})
	if err != nil {
		return nil, err
	}
	mlReceipt, err := buildConsistencyReceiptRaw(oldSize, newSize, oldRoot, newRoot, path, COSEAlgMLDSA65, mldsaSignFunc(mldsaSigner))
	if err != nil {
		return nil, err
	}
	return encodeHybridReceipt(edReceipt, mlReceipt)
}

// VerifyHybridInclusionReceipt verifies both signatures and the shared proof.
func VerifyHybridInclusionReceipt(receiptBytes, entryCBOR []byte, edPub ed25519.PublicKey, mldsaPub *mldsa65.PublicKey, policy SuitePolicy) ([32]byte, *Error) {
	var zero [32]byte
	if len(edPub) != ed25519.PublicKeySize || mldsaPub == nil {
		return zero, errCode(ErrInvalidArgument, "hybrid verify keys")
	}
	edRaw, mlRaw, herr := decodeHybridReceipt(receiptBytes)
	if herr != nil {
		return zero, herr
	}
	edPr, err := decodeReceipt(edRaw, policy)
	if err != nil {
		return zero, err
	}
	mlPr, err := decodeReceipt(mlRaw, policy)
	if err != nil {
		return zero, err
	}
	if (edPr.Alg != COSEAlgEd25519 && edPr.Alg != COSEAlgEdDSA) || mlPr.Alg != COSEAlgMLDSA65 {
		return zero, errCode(ErrAlgorithmUnsupported, "hybrid algorithm mismatch")
	}
	if edPr.ProofType != VDPInclusion || mlPr.ProofType != VDPInclusion {
		return zero, errCode(ErrReceiptMalformed, "expected inclusion receipts")
	}
	if !sameInclusionProof(edPr.Inclusion, mlPr.Inclusion) {
		return zero, errCode(ErrReceiptMalformed, "hybrid proof mismatch")
	}
	leaf := LeafHash(entryCBOR)
	path := edPr.Inclusion.Path[:edPr.Inclusion.PathLen]
	root, err := ComputeInclusionRoot(leaf, edPr.Inclusion.LeafIndex, edPr.Inclusion.TreeSize, path)
	if err != nil {
		return zero, err
	}
	var sigStruct [256]byte
	sn, err := encodeSigStructure(edPr.Protected, root[:], sigStruct[:])
	if err != nil {
		return zero, err
	}
	if !ed25519.Verify(edPub, sigStruct[:sn], edPr.Signature) {
		return zero, errCode(ErrReceiptSignature, "hybrid ed signature invalid")
	}
	sn, err = encodeSigStructure(mlPr.Protected, root[:], sigStruct[:])
	if err != nil {
		return zero, err
	}
	if !mldsa65.Verify(mldsaPub, sigStruct[:sn], nil, mlPr.Signature) {
		return zero, errCode(ErrReceiptSignature, "hybrid mldsa signature invalid")
	}
	return root, nil
}

// VerifyHybridConsistencyReceipt verifies both consistency signatures.
func VerifyHybridConsistencyReceipt(receiptBytes []byte, oldRoot, newRoot [32]byte, edPub ed25519.PublicKey, mldsaPub *mldsa65.PublicKey, policy SuitePolicy) *Error {
	if len(edPub) != ed25519.PublicKeySize || mldsaPub == nil {
		return errCode(ErrInvalidArgument, "hybrid verify keys")
	}
	edRaw, mlRaw, herr := decodeHybridReceipt(receiptBytes)
	if herr != nil {
		return herr
	}
	edPr, err := decodeReceipt(edRaw, policy)
	if err != nil {
		return err
	}
	mlPr, err := decodeReceipt(mlRaw, policy)
	if err != nil {
		return err
	}
	if (edPr.Alg != COSEAlgEd25519 && edPr.Alg != COSEAlgEdDSA) || mlPr.Alg != COSEAlgMLDSA65 {
		return errCode(ErrAlgorithmUnsupported, "hybrid algorithm mismatch")
	}
	if edPr.ProofType != VDPConsistency || mlPr.ProofType != VDPConsistency {
		return errCode(ErrReceiptMalformed, "expected consistency receipts")
	}
	if !sameConsistencyProof(edPr.Consistency, mlPr.Consistency) {
		return errCode(ErrReceiptMalformed, "hybrid proof mismatch")
	}
	var sigStruct [256]byte
	sn, err := encodeSigStructure(edPr.Protected, newRoot[:], sigStruct[:])
	if err != nil {
		return err
	}
	if !ed25519.Verify(edPub, sigStruct[:sn], edPr.Signature) {
		return errCode(ErrReceiptSignature, "hybrid ed signature invalid")
	}
	sn, err = encodeSigStructure(mlPr.Protected, newRoot[:], sigStruct[:])
	if err != nil {
		return err
	}
	if !mldsa65.Verify(mldsaPub, sigStruct[:sn], nil, mlPr.Signature) {
		return errCode(ErrReceiptSignature, "hybrid mldsa signature invalid")
	}
	path := edPr.Consistency.Path[:edPr.Consistency.PathLen]
	return VerifyConsistency(edPr.Consistency.OldSize, edPr.Consistency.NewSize, oldRoot, newRoot, path)
}

// VerifyInclusionBatch verifies many inclusion receipts against one log key
// with a memoized internal-node cache (SPEC-007 §3.4). Each item is verified
// independently; the cache deduplicates shared internal nodes.
func VerifyInclusionBatch(entryCBORs [][]byte, receiptBytes [][]byte, pub ed25519.PublicKey, policy SuitePolicy) ([][32]byte, *Error) {
	if len(entryCBORs) != len(receiptBytes) {
		return nil, errCode(ErrInvalidArgument, "batch length mismatch")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errCode(ErrInvalidArgument, "batch verify key")
	}
	out := make([][32]byte, len(entryCBORs))
	cache := make(map[batchHashKey][32]byte)
	for i := range entryCBORs {
		root, err := verifyInclusionMemo(entryCBORs[i], receiptBytes[i], pub, policy, cache)
		if err != nil {
			return nil, err
		}
		out[i] = root
	}
	return out, nil
}

type batchHashKey struct {
	left  [32]byte
	right [32]byte
}

func hashNodeMemo(left, right [32]byte, cache map[batchHashKey][32]byte) [32]byte {
	k := batchHashKey{left: left, right: right}
	if h, ok := cache[k]; ok {
		return h
	}
	h := hashNode(left, right)
	cache[k] = h
	return h
}

// verifyInclusionMemo mirrors VerifyInclusionReceipt but memoizes parent-node
// hashes across the batch.
func verifyInclusionMemo(entryCBOR, receiptBytes []byte, pub ed25519.PublicKey, policy SuitePolicy, cache map[batchHashKey][32]byte) ([32]byte, *Error) {
	var zero [32]byte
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
	root, err := computeInclusionRootMemo(leaf, pr.Inclusion.LeafIndex, pr.Inclusion.TreeSize, pr.Inclusion.Path[:pr.Inclusion.PathLen], cache)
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

// computeInclusionRootMemo is the RFC 9162 algorithm of ComputeInclusionRoot
// with a parent-node hash cache.
func computeInclusionRootMemo(leafHash [32]byte, leafIndex, treeSize uint64, path [][32]byte, cache map[batchHashKey][32]byte) ([32]byte, *Error) {
	if treeSize == 0 || leafIndex >= treeSize {
		return [32]byte{}, errCode(ErrReceiptProof, "inclusion index out of range")
	}
	if len(path) > MaxProofHashes || len(path) > ceilLog2(treeSize)+1 {
		return [32]byte{}, errCode(ErrReceiptProof, "inclusion path length invalid")
	}
	fn := leafIndex
	sn := treeSize - 1
	r := leafHash
	for i := 0; i < len(path); i++ {
		if sn == 0 {
			return [32]byte{}, errCode(ErrReceiptProof, "inclusion path extra hashes")
		}
		p := path[i]
		if fn&1 == 1 || fn == sn {
			r = hashNodeMemo(p, r, cache)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = hashNodeMemo(r, p, cache)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return [32]byte{}, errCode(ErrReceiptProof, "inclusion path incomplete")
	}
	return r, nil
}
