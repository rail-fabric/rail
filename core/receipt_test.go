// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestReceiptEntryCanonical(t *testing.T) {
	e := testEntry(1, [32]byte{}, 1, 1)
	raw, err := EncodeReceiptEntryAlloc(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > ReceiptEntryMaxBytes {
		t.Fatalf("entry size %d", len(raw))
	}
	if raw[0] != 0x8a || raw[1] != 0x01 || raw[2] != 0x58 || raw[3] != 0x20 {
		t.Fatalf("unexpected canonical prefix: %s", hex.EncodeToString(raw[:8]))
	}
	dec, derr := DecodeReceiptEntry(raw)
	if derr != nil {
		t.Fatalf("decode: %v", derr)
	}
	if dec.Sequence != 1 || dec.FencingToken != 1 || dec.OutcomeCode != OutcomeCommitted ||
		dec.ActionDigest != e.ActionDigest || dec.PolicyHash != e.PolicyHash || dec.IdempotencyKey != e.IdempotencyKey {
		t.Fatalf("decoded entry mismatch: %+v", dec)
	}
	raw2, err := EncodeReceiptEntryAlloc(&dec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatal("re-encode not byte-identical")
	}
	// Max-value entry stays within 256 bytes.
	big := *e
	big.Sequence = 1<<63 - 1
	big.FencingToken = ^uint64(0)
	big.AuthorityEpoch = ^uint64(0)
	big.OutcomeCode = OutcomeAborted
	bigRaw, err := EncodeReceiptEntryAlloc(&big)
	if err != nil {
		t.Fatal(err)
	}
	if len(bigRaw) > ReceiptEntryMaxBytes {
		t.Fatalf("max entry size %d", len(bigRaw))
	}
	if _, derr := DecodeReceiptEntry(bigRaw); derr != nil {
		t.Fatalf("max entry decode: %v", derr)
	}
}

func TestReceiptEntryRejections(t *testing.T) {
	e := testEntry(1, [32]byte{}, 1, 1)
	raw, _ := EncodeReceiptEntryAlloc(e)
	if _, err := DecodeReceiptEntry(nil); err == nil {
		t.Fatal("empty accepted")
	}
	if _, err := DecodeReceiptEntry(append(append([]byte(nil), raw...), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	if _, err := DecodeReceiptEntry(append(append([]byte(nil), raw...), make([]byte, 300)...)); err == nil {
		t.Fatal("oversized entry accepted")
	}
	// Wrong array length: change 0x8a to 0x89.
	bad := append([]byte(nil), raw...)
	bad[0] = 0x89
	if _, err := DecodeReceiptEntry(bad); err == nil {
		t.Fatal("wrong array length accepted")
	}
	// Wrong version: second byte 1 -> 2.
	bad = append([]byte(nil), raw...)
	bad[1] = 0x02
	if _, err := DecodeReceiptEntry(bad); err == nil {
		t.Fatal("wrong version accepted")
	}
	// Sequence zero: locate sequence encoding after 0x8a 0x01 0x58 0x20 <32>.
	bad = append([]byte(nil), raw...)
	bad[36] = 0x00
	if _, err := DecodeReceiptEntry(bad); err == nil {
		t.Fatal("sequence zero accepted")
	}
	// Non-canonical integer: encode array length as 0x98 0x0a.
	bad = append([]byte{0x98, 0x0a}, raw[1:]...)
	if _, err := DecodeReceiptEntry(bad); err == nil {
		t.Fatal("non-canonical array length accepted")
	}
	// Outcome out of range: last byte set to 6 (5 is EPOCH_CONFIG_CHANGE).
	bad = append([]byte(nil), raw...)
	bad[len(bad)-1] = 0x06
	if _, err := DecodeReceiptEntry(bad); err == nil {
		t.Fatal("outcome 6 accepted")
	}
	// Field encode errors.
	badEntry := *e
	badEntry.Sequence = 0
	var buf [ReceiptEntryMaxBytes]byte
	if _, err := EncodeReceiptEntry(&badEntry, buf[:]); err == nil {
		t.Fatal("sequence zero encoded")
	}
	badEntry = *e
	badEntry.OutcomeCode = 6
	if _, err := EncodeReceiptEntry(&badEntry, buf[:]); err == nil {
		t.Fatal("outcome 6 encoded")
	}
	// Buffer too small.
	if _, err := EncodeReceiptEntry(e, make([]byte, 4)); err == nil {
		t.Fatal("small buffer accepted")
	}
}

type coseParts struct {
	protected   []byte
	unprotected []byte
	payloadRaw  []byte
}

func buildCraftReceipt(t *testing.T, parts coseParts, sigPayload []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	var sigStruct [256]byte
	sn, err := encodeSigStructure(parts.protected, sigPayload, sigStruct[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, sigStruct[:sn])
	out := make([]byte, 8192)
	w := newCBORWriter(out)
	ok := w.Tag(COSETagSign1) && w.ArrayHeader(4) && w.Bstr(parts.protected) &&
		w.Raw(parts.unprotected) && w.Raw(parts.payloadRaw) && w.Bstr(sig)
	if !ok {
		t.Fatal("craft receipt encode")
	}
	res := make([]byte, w.off)
	copy(res, out[:w.off])
	return res
}

func standardInclusionParts(t *testing.T, alg int64, vds int64, treeSize, leafIndex uint64, path [][32]byte) (coseParts, [32]byte) {
	t.Helper()
	// protected map {1: alg, 395: vds}
	var prot [32]byte
	pw := newCBORWriter(prot[:])
	if !pw.MapHeader(2) || !pw.Int(1) || !pw.Int(alg) || !pw.Int(395) || !pw.Int(vds) {
		t.Fatal("protected encode")
	}
	ip := InclusionProof{TreeSize: treeSize, LeafIndex: leafIndex, PathLen: len(path)}
	for i := range path {
		ip.Path[i] = path[i]
	}
	var content [2304]byte
	cn, err := encodeInclusionProofContent(&ip, content[:])
	if err != nil {
		t.Fatal(err)
	}
	var unprot [2400]byte
	uw := newCBORWriter(unprot[:])
	if !uw.MapHeader(1) || !uw.Int(396) || !uw.MapHeader(1) || !uw.Int(-1) || !uw.ArrayHeader(1) || !uw.Bstr(content[:cn]) {
		t.Fatal("unprotected encode")
	}
	// Compute root from an arbitrary leaf hash for signature payload.
	root := hashNode([32]byte{1}, [32]byte{2})
	return coseParts{
		protected:   append([]byte(nil), prot[:pw.off]...),
		unprotected: append([]byte(nil), unprot[:uw.off]...),
		payloadRaw:  []byte{0xf6},
	}, root
}

func buildTestTree(t *testing.T, n int) (*MerkleTree, [][]byte, [][32]byte) {
	t.Helper()
	tree := NewMerkleTree()
	entries := make([][]byte, n)
	leaves := make([][32]byte, n)
	for i := 0; i < n; i++ {
		e := testEntry(uint64(i+1), [32]byte{}, uint64(i+1), byte(i+1))
		raw, err := EncodeReceiptEntryAlloc(e)
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = raw
		leaves[i] = LeafHash(raw)
		tree.AppendLeaf(leaves[i])
	}
	return tree, entries, leaves
}

func TestInclusionReceiptValidAndTamper(t *testing.T) {
	priv, pub := testKeys(7, 1)
	tree, entries, _ := buildTestTree(t, 100)
	root := tree.Root()
	idx := uint64(37)
	var path [MaxProofHashes][32]byte
	plen, err := tree.InclusionPath(idx, &path)
	if err != nil {
		t.Fatal(err)
	}
	p := path[:plen]
	receipt, rerr := BuildInclusionReceipt(entries[idx], 100, idx, p, EmitAlg, priv[0])
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(receipt) > ReceiptTypicalBytes {
		t.Fatalf("receipt size %d exceeds typical", len(receipt))
	}
	if receipt[0] != 0xd2 {
		t.Fatalf("receipt does not start with tag 18: %x", receipt[0])
	}
	gotRoot, verr := VerifyInclusionReceipt(receipt, entries[idx], pub[0], DefaultSuitePolicy())
	if verr != nil || gotRoot != root {
		t.Fatalf("verify: root=%x err=%v", gotRoot, verr)
	}
	// Wrong entry -> recomputed root differs -> signature invalid.
	gotRoot, verr = VerifyInclusionReceipt(receipt, entries[idx+1], pub[0], DefaultSuitePolicy())
	if verr == nil {
		t.Fatal("wrong entry accepted")
	}
	if verr.Code != ErrReceiptSignature {
		t.Fatalf("wrong entry code %s", verr.Code)
	}
	_ = gotRoot
	// Tampered signature.
	tampered := append([]byte(nil), receipt...)
	tampered[len(tampered)-1] ^= 0x01
	if _, verr := VerifyInclusionReceipt(tampered, entries[idx], pub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptSignature {
		t.Fatalf("tampered signature: %v", verr)
	}
	// Flipping bytes at representative offsets must fail closed.
	for _, off := range []int{0, 1, 2, 5, 10, 20, 40, len(receipt) / 2, len(receipt) - 2} {
		mod := append([]byte(nil), receipt...)
		mod[off] ^= 0x01
		if _, verr := VerifyInclusionReceipt(mod, entries[idx], pub[0], DefaultSuitePolicy()); verr == nil {
			t.Errorf("tamper offset %d accepted", off)
		}
	}
	// Wrong public key.
	otherPriv, otherPub := testKeys(99, 1)
	_ = otherPriv
	if _, verr := VerifyInclusionReceipt(receipt, entries[idx], otherPub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptSignature {
		t.Fatalf("wrong key: %v", verr)
	}
	// Alg -19 accepted as equivalent suite when allowed, rejected when not.
	r19, err := BuildInclusionReceipt(entries[idx], 100, idx, p, COSEAlgEd25519, priv[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := VerifyInclusionReceipt(r19, entries[idx], pub[0], DefaultSuitePolicy()); verr != nil {
		t.Fatalf("-19 with default suite: %v", verr)
	}
	if _, verr := VerifyInclusionReceipt(r19, entries[idx], pub[0], SuitePolicy{AllowAlg8: true}); verr == nil || verr.Code != ErrAlgorithmUnsupported {
		t.Fatalf("-19 with alg8-only policy: %v", verr)
	}
	r8, err := BuildInclusionReceipt(entries[idx], 100, idx, p, COSEAlgEdDSA, priv[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := VerifyInclusionReceipt(r8, entries[idx], pub[0], SuitePolicy{AllowAlg19: true}); verr == nil || verr.Code != ErrAlgorithmUnsupported {
		t.Fatalf("-8 with alg19-only policy: %v", verr)
	}
}

func TestConsistencyReceiptValidAndTamper(t *testing.T) {
	priv, pub := testKeys(11, 1)
	tree, _, _ := buildTestTree(t, 100)
	newRoot := tree.Root()
	oldSize := uint64(37)
	oldRoot, err := tree.RootAt(oldSize)
	if err != nil {
		t.Fatal(err)
	}
	var path [MaxProofHashes][32]byte
	plen, err := tree.ConsistencyPath(oldSize, &path)
	if err != nil {
		t.Fatal(err)
	}
	p := path[:plen]
	receipt, rerr := BuildConsistencyReceipt(oldSize, 100, oldRoot, newRoot, p, EmitAlg, priv[0])
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(receipt) > ReceiptTypicalBytes {
		t.Fatalf("consistency receipt size %d", len(receipt))
	}
	if verr := VerifyConsistencyReceipt(receipt, oldRoot, newRoot, pub[0], DefaultSuitePolicy()); verr != nil {
		t.Fatalf("verify consistency: %v", verr)
	}
	// Wrong old root: signature over new root is valid, proof fails.
	if verr := VerifyConsistencyReceipt(receipt, [32]byte{9}, newRoot, pub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptProof {
		t.Fatalf("wrong old root: %v", verr)
	}
	// Wrong new root: signature verification happens first.
	if verr := VerifyConsistencyReceipt(receipt, oldRoot, [32]byte{9}, pub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptSignature {
		t.Fatalf("wrong new root: %v", verr)
	}
	// Tampered signature.
	mod := append([]byte(nil), receipt...)
	mod[len(mod)-1] ^= 0x01
	if verr := VerifyConsistencyReceipt(mod, oldRoot, newRoot, pub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptSignature {
		t.Fatalf("tampered sig: %v", verr)
	}
	// Build with inconsistent proof must fail.
	if _, err := BuildConsistencyReceipt(oldSize, 100, [32]byte{9}, newRoot, p, EmitAlg, priv[0]); err == nil {
		t.Fatal("build with wrong old root accepted")
	}
	// Passing an inclusion receipt to consistency verifier fails.
	tree2, entries2, _ := buildTestTree(t, 10)
	var p2 [MaxProofHashes][32]byte
	pl2, _ := tree2.InclusionPath(3, &p2)
	inc, _ := BuildInclusionReceipt(entries2[3], 10, 3, p2[:pl2], EmitAlg, priv[0])
	if verr := VerifyConsistencyReceipt(inc, oldRoot, newRoot, pub[0], DefaultSuitePolicy()); verr == nil || verr.Code != ErrReceiptMalformed {
		t.Fatalf("inclusion passed to consistency verifier: %v", verr)
	}
}

func TestCOSEHeaderAndStructureAttacks(t *testing.T) {
	priv, pub := testKeys(13, 1)
	_, entry := func() (int, []byte) {
		tree, entries, _ := buildTestTree(t, 4)
		var p [MaxProofHashes][32]byte
		n, _ := tree.InclusionPath(0, &p)
		_ = n
		return 0, entries[0]
	}()
	path := [][32]byte{{1}, {2}}
	root := hashNode([32]byte{1}, [32]byte{2})

	// alg -49 (ML-DSA-65) is rejected by a policy that does not allow it, and
	// an Ed25519-sized signature under -49 is rejected as malformed.
	parts, _ := standardInclusionParts(t, COSEAlgMLDSA65, 1, 4, 0, path)
	r := buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], SuitePolicy{AllowAlg8: true, AllowAlg19: true}); err == nil || err.Code != ErrAlgorithmUnsupported {
		t.Fatalf("alg -49 with alg49-disabled policy: %v", err)
	}
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("alg -49 with short signature: %v", err)
	}
	// Unknown alg.
	parts, _ = standardInclusionParts(t, -999, 1, 4, 0, path)
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrAlgorithmUnsupported {
		t.Fatalf("unknown alg: %v", err)
	}
	// Wrong vds.
	parts, _ = standardInclusionParts(t, EmitAlg, 2, 4, 0, path)
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("vds 2: %v", err)
	}
	// Attached payload instead of detached null.
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	parts.payloadRaw = []byte{0x41, 0x00}
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("attached payload: %v", err)
	}
	// Extra unprotected key: {396: {-1: [...]}, 1: 0} sorted keys 1 then 396 -> build map len 2.
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	var extra [2600]byte
	w := newCBORWriter(extra[:])
	// Reuse valid unprotected proof bytes by decoding not needed: construct minimal extra map around existing value.
	// Simply take valid unprotected map bytes and change map header from 0xa1 to 0xa2 with a trailing key 0x02 0x00 (sorted after? key 396 is 0x19... > 0x02, so must come first).
	// Easier: craft {1: 0, 396: {-1: [...]}} by parsing content from parts.unprotected is complex; use key 397 appended (0x19 0x01 0x8d > 0x19 0x01 0x8c).
	orig := parts.unprotected
	// orig starts with 0xa1; change to 0xa2 and append key 397 -> 0.
	mod := make([]byte, 0, len(orig)+3)
	mod = append(mod, 0xa2)
	mod = append(mod, orig[1:]...)
	mod = append(mod, 0x19, 0x01, 0x8d, 0x00)
	_ = w
	parts.unprotected = mod
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("extra unprotected key: %v", err)
	}
	// Extra protected key (map len 3).
	protExtra := mustHex(t, "a3012719018b010200")
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	parts.protected = protExtra
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("extra protected key: %v", err)
	}
	// Unsorted protected keys (395 then 1).
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	parts.protected = mustHex(t, "a219018b010127")
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("unsorted protected map: %v", err)
	}
	// Duplicate protected keys.
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	parts.protected = mustHex(t, "a201270127")
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("duplicate protected key: %v", err)
	}
	// Wrong tag (17).
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	r[0] = 0xd1
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("wrong tag: %v", err)
	}
	// Trailing bytes.
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	r = append(buildCraftReceipt(t, parts, root[:], priv[0]), 0x00)
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("trailing bytes: %v", err)
	}
	// Wrong proof type in vdp map.
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	// Replace key -1 (0x20) with -3 (0x22) inside unprotected map: locate pattern a1 20 81.
	idx := bytes.Index(parts.unprotected, []byte{0xa1, 0x20, 0x81})
	if idx < 0 {
		t.Fatal("could not locate vdp key")
	}
	mod = append([]byte(nil), parts.unprotected...)
	mod[idx+1] = 0x22
	parts.unprotected = mod
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("proof type -3: %v", err)
	}
	// Non-canonical unprotected map key (396 encoded as 0x19 0x01 0x8c is canonical; craft 0x1a...).
	parts, _ = standardInclusionParts(t, EmitAlg, 1, 4, 0, path)
	// Replace map header key 0x19 0x01 0x8c with non-preferred 0x1a 0x00 0x00 0x01 0x8c.
	u := parts.unprotected
	if len(u) < 3 || u[0] != 0xa1 || u[1] != 0x19 {
		t.Fatal("unexpected unprotected encoding")
	}
	nc := append([]byte{0xa1, 0x1a, 0x00, 0x00, 0x01, 0x8c}, u[3:]...)
	parts.unprotected = nc
	r = buildCraftReceipt(t, parts, root[:], priv[0])
	if _, err := VerifyInclusionReceipt(r, entry, pub[0], DefaultSuitePolicy()); err == nil || err.Code != ErrReceiptMalformed {
		t.Fatalf("non-canonical unprotected key: %v", err)
	}
}

func TestCheckpointBundleAndChain(t *testing.T) {
	logPrivs, logPubs := testKeys(21, 1)
	wPrivs, wPubs := testKeys(61, 4)
	logPriv, logPub := logPrivs[0], logPubs[0]
	witnesses := wPubs[:3]
	body1, err := EncodeCheckpointBody(&CheckpointBody{TreeSize: 10, RootHash: [32]byte{1}, LogTimestamp: 1000})
	if err != nil {
		t.Fatal(err)
	}
	bundle1, err := BuildCheckpointBundle(body1, EmitAlg, logPriv, wPrivs[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpointBundle(bundle1, body1, logPub, witnesses, DefaultSuitePolicy()); err != nil {
		t.Fatalf("bundle1 verify: %v", err)
	}
	var state CheckpointState
	if err := state.VerifyAndAdvance(bundle1, body1, logPub, witnesses, DefaultSuitePolicy()); err != nil {
		t.Fatalf("genesis advance: %v", err)
	}
	if !state.Initialized || state.TreeSize != 10 || state.RootHash != [32]byte{1} {
		t.Fatal("state after genesis mismatch")
	}
	// Second checkpoint chains by prev hash.
	body2, _ := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 20, RootHash: [32]byte{2}, LogTimestamp: 2000, PrevCheckpointHash: CheckpointHash(body1),
	})
	bundle2, _ := BuildCheckpointBundle(body2, EmitAlg, logPriv, wPrivs[:3])
	if err := state.VerifyAndAdvance(bundle2, body2, logPub, witnesses, DefaultSuitePolicy()); err != nil {
		t.Fatalf("second advance: %v", err)
	}
	if state.TreeSize != 20 {
		t.Fatal("state tree size mismatch")
	}
	// Fork at same size different root.
	bodyFork, _ := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 20, RootHash: [32]byte{3}, LogTimestamp: 3000, PrevCheckpointHash: CheckpointHash(body2),
	})
	bundleFork, _ := BuildCheckpointBundle(bodyFork, EmitAlg, logPriv, wPrivs[:2])
	if err := state.VerifyAndAdvance(bundleFork, bodyFork, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrLogFork {
		t.Fatalf("fork: %v", err)
	}
	// Regression in tree size.
	bodyReg, _ := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 15, RootHash: [32]byte{4}, LogTimestamp: 3000, PrevCheckpointHash: CheckpointHash(body2),
	})
	bundleReg, _ := BuildCheckpointBundle(bodyReg, EmitAlg, logPriv, wPrivs[:2])
	if err := state.VerifyAndAdvance(bundleReg, bodyReg, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("regression: %v", err)
	}
	// Same size same root is not strictly greater.
	bodySame, _ := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 20, RootHash: [32]byte{2}, LogTimestamp: 3000, PrevCheckpointHash: CheckpointHash(body2),
	})
	bundleSame, _ := BuildCheckpointBundle(bodySame, EmitAlg, logPriv, wPrivs[:2])
	if err := state.VerifyAndAdvance(bundleSame, bodySame, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("same size same root: %v", err)
	}
	// Wrong prev hash.
	bodyWrongPrev, _ := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 30, RootHash: [32]byte{5}, LogTimestamp: 3000, PrevCheckpointHash: [32]byte{9},
	})
	bundleWrongPrev, _ := BuildCheckpointBundle(bodyWrongPrev, EmitAlg, logPriv, wPrivs[:2])
	if err := state.VerifyAndAdvance(bundleWrongPrev, bodyWrongPrev, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("wrong prev: %v", err)
	}
	// Genesis with nonzero prev.
	var fresh CheckpointState
	bodyBadGen, _ := EncodeCheckpointBody(&CheckpointBody{TreeSize: 5, RootHash: [32]byte{1}, PrevCheckpointHash: [32]byte{7}})
	bundleBadGen, _ := BuildCheckpointBundle(bodyBadGen, EmitAlg, logPriv, wPrivs[:2])
	if err := fresh.VerifyAndAdvance(bundleBadGen, bodyBadGen, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("genesis nonzero prev: %v", err)
	}
	// Quorum failures and witness attacks.
	oneWitness, _ := BuildCheckpointBundle(body1, EmitAlg, logPriv, wPrivs[:1])
	if err := VerifyCheckpointBundle(oneWitness, body1, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("one witness: %v", err)
	}
	// Duplicate witness signature.
	wsig, _ := EncodeCheckpointCOSESign1(body1, EmitAlg, wPrivs[0])
	lsig, _ := EncodeCheckpointCOSESign1(body1, EmitAlg, logPriv)
	dupBundle, _ := EncodeCheckpointBundle(lsig, [][]byte{wsig, wsig})
	if err := VerifyCheckpointBundle(dupBundle, body1, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("duplicate witness: %v", err)
	}
	// Unknown witness key.
	unknownSig, _ := EncodeCheckpointCOSESign1(body1, EmitAlg, wPrivs[3])
	unkBundle, _ := EncodeCheckpointBundle(lsig, [][]byte{wsig, unknownSig})
	if err := VerifyCheckpointBundle(unkBundle, body1, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("unknown witness: %v", err)
	}
	// Tampered log signature.
	tamperedLog := append([]byte(nil), lsig...)
	tamperedLog[len(tamperedLog)-1] ^= 0x01
	tamperedBundle, _ := EncodeCheckpointBundle(tamperedLog, [][]byte{wsig, mustWitnessSig(t, body1, wPrivs[1])})
	if err := VerifyCheckpointBundle(tamperedBundle, body1, logPub, witnesses, DefaultSuitePolicy()); err == nil || err.Code != ErrCheckpointInvalid {
		t.Fatalf("tampered log sig: %v", err)
	}
	// Witness with alg -49 must fail ALGORITHM_UNSUPPORTED.
	badWitness := craftCheckpointCOSE(t, body1, COSEAlgMLDSA65, wPrivs[0])
	badAlgBundle, _ := EncodeCheckpointBundle(lsig, [][]byte{badWitness, mustWitnessSig(t, body1, wPrivs[1])})
	if err := VerifyCheckpointBundle(badAlgBundle, body1, logPub, witnesses, SuitePolicy{AllowAlg8: true, AllowAlg19: true}); err == nil || err.Code != ErrAlgorithmUnsupported {
		t.Fatalf("witness alg -49: %v", err)
	}
	// Witness alg -19 accepted.
	w19 := craftCheckpointCOSE(t, body1, COSEAlgEd25519, wPrivs[0])
	b19, _ := EncodeCheckpointBundle(lsig, [][]byte{w19, mustWitnessSig(t, body1, wPrivs[1])})
	if err := VerifyCheckpointBundle(b19, body1, logPub, witnesses, DefaultSuitePolicy()); err != nil {
		t.Fatalf("witness alg -19: %v", err)
	}
	// Bundle malformed forms.
	if err := VerifyCheckpointBundle([]byte{0x81, 0x00}, body1, logPub, witnesses, DefaultSuitePolicy()); err == nil {
		t.Fatal("malformed bundle accepted")
	}
	if _, err := EncodeCheckpointBundle(lsig, nil); err == nil {
		t.Fatal("empty witness bundle encoded")
	}
	// Body malformed forms.
	badBody := append([]byte(nil), body1...)
	badBody[0] = 0x84
	if _, err := DecodeCheckpointBody(badBody); err == nil {
		t.Fatal("malformed body accepted")
	}
	if _, err := EncodeCheckpointBody(&CheckpointBody{TreeSize: 0}); err == nil {
		t.Fatal("zero tree size body encoded")
	}
}

func mustWitnessSig(t *testing.T, body []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	sig, err := EncodeCheckpointCOSESign1(body, EmitAlg, priv)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func craftCheckpointCOSE(t *testing.T, body []byte, alg int64, priv ed25519.PrivateKey) []byte {
	t.Helper()
	var prot [16]byte
	w := newCBORWriter(prot[:])
	if !w.MapHeader(1) || !w.Int(1) || !w.Int(alg) {
		t.Fatal("protected encode")
	}
	var sigStruct [768]byte
	sn, err := encodeSigStructure(prot[:w.off], body, sigStruct[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, sigStruct[:sn])
	out := make([]byte, 1024)
	ow := newCBORWriter(out)
	if !ow.Tag(COSETagSign1) || !ow.ArrayHeader(4) || !ow.Bstr(prot[:w.off]) || !ow.MapHeader(0) || !ow.Bstr(body) || !ow.Bstr(sig) {
		t.Fatal("checkpoint cose encode")
	}
	res := make([]byte, ow.off)
	copy(res, out[:ow.off])
	return res
}

func TestCheckpointBodyCanonical(t *testing.T) {
	b := &CheckpointBody{TreeSize: 123, RootHash: [32]byte{1, 2}, LogTimestamp: 456, PrevCheckpointHash: [32]byte{3}}
	raw, err := EncodeCheckpointBody(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MaxCheckpointBodySize {
		t.Fatalf("body size %d", len(raw))
	}
	dec, err := DecodeCheckpointBody(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.TreeSize != 123 || dec.LogTimestamp != 456 || dec.RootHash != b.RootHash || dec.PrevCheckpointHash != b.PrevCheckpointHash {
		t.Fatalf("decoded body mismatch: %+v", dec)
	}
	// Non-canonical encoding rejected.
	nc := append([]byte{0x98, 0x05}, raw[1:]...)
	if _, err := DecodeCheckpointBody(nc); err == nil {
		t.Fatal("non-canonical body accepted")
	}
	// Trailing byte rejected.
	if _, err := DecodeCheckpointBody(append(append([]byte(nil), raw...), 0)); err == nil {
		t.Fatal("trailing body byte accepted")
	}
	_ = binary.LittleEndian
}
