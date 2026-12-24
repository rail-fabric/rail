// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"math/bits"
)

// RFC 9162 §2.1 Merkle Tree Hash, inclusion proofs, and consistency proofs.

func EmptyRoot() [32]byte {
	return sha256.Sum256(nil)
}

// LeafHash returns SHA-256(0x00 || entry).
func LeafHash(entry []byte) [32]byte {
	if len(entry) <= 512 {
		var buf [1 + 512]byte
		buf[0] = 0x00
		n := 1 + copy(buf[1:], entry)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(entry)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hashNode(left, right [32]byte) [32]byte {
	var buf [1 + 32 + 32]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

// MerkleTree stores leaves and complete aligned subtree hashes.
type MerkleTree struct {
	levels [][][32]byte
}

func NewMerkleTree() *MerkleTree {
	return &MerkleTree{levels: [][][32]byte{nil}}
}

// NewMerkleTreeCap preallocates levels for exactly n leaves.
func NewMerkleTreeCap(n uint64) *MerkleTree {
	if n == 0 {
		return NewMerkleTree()
	}
	levels := make([][][32]byte, 0, bits.Len64(n)+1)
	for size := n; size > 0; size >>= 1 {
		levels = append(levels, make([][32]byte, 0, size))
	}
	return &MerkleTree{levels: levels}
}

func (t *MerkleTree) AppendLeaf(leaf [32]byte) {
	t.levels[0] = append(t.levels[0], leaf)
	idx := len(t.levels[0]) - 1
	level := 0
	for idx%2 == 1 {
		left := t.levels[level][idx-1]
		right := t.levels[level][idx]
		parent := hashNode(left, right)
		level++
		if level >= len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		t.levels[level] = append(t.levels[level], parent)
		idx = len(t.levels[level]) - 1
	}
}

func (t *MerkleTree) Size() uint64 { return uint64(len(t.levels[0])) }

func (t *MerkleTree) LeafHash(index uint64) ([32]byte, *Error) {
	if index >= t.Size() {
		return [32]byte{}, errCode(ErrInvalidArgument, "leaf index out of range")
	}
	return t.levels[0][index], nil
}

// node returns MTH over the aligned range [start, start+count).
func (t *MerkleTree) node(start, count uint64) [32]byte {
	if count == 0 {
		return EmptyRoot()
	}
	if count&(count-1) == 0 {
		k := bits.TrailingZeros64(count)
		idx := start >> uint(k)
		if k < len(t.levels) && idx < uint64(len(t.levels[k])) {
			return t.levels[k][idx]
		}
		// Fallback for unaligned range (should not occur for RFC 9162 calls).
		half := count >> 1
		return hashNode(t.node(start, half), t.node(start+half, half))
	}
	k := uint64(1) << uint(bits.Len64(count-1)-1)
	return hashNode(t.node(start, k), t.node(start+k, count-k))
}

// RootAt returns the RFC 9162 Merkle Tree Hash of the first size leaves.
func (t *MerkleTree) RootAt(size uint64) ([32]byte, *Error) {
	if size > t.Size() {
		return [32]byte{}, errCode(ErrInvalidArgument, "root size exceeds tree size")
	}
	if size == 0 {
		return EmptyRoot(), nil
	}
	return t.node(0, size), nil
}

func (t *MerkleTree) Root() [32]byte {
	n := t.Size()
	if n == 0 {
		return EmptyRoot()
	}
	return t.node(0, n)
}

func (t *MerkleTree) buildInclusion(start, count, index uint64, out *[MaxProofHashes][32]byte, n *int) *Error {
	if count == 1 {
		return nil
	}
	k := uint64(1) << uint(bits.Len64(count-1)-1)
	if index < k {
		if err := t.buildInclusion(start, k, index, out, n); err != nil {
			return err
		}
		if *n >= MaxProofHashes {
			return errCode(ErrResourceExhausted, "proof path too long")
		}
		out[*n] = t.node(start+k, count-k)
		*n++
	} else {
		if err := t.buildInclusion(start+k, count-k, index-k, out, n); err != nil {
			return err
		}
		if *n >= MaxProofHashes {
			return errCode(ErrResourceExhausted, "proof path too long")
		}
		out[*n] = t.node(start, k)
		*n++
	}
	return nil
}

// InclusionPath builds the RFC 9162 inclusion path for leaf index, bottom-up.
func (t *MerkleTree) InclusionPath(index uint64, out *[MaxProofHashes][32]byte) (int, *Error) {
	n := t.Size()
	if n == 0 || index >= n {
		return 0, errCode(ErrInvalidArgument, "leaf index out of range")
	}
	count := 0
	if err := t.buildInclusion(0, n, index, out, &count); err != nil {
		return 0, err
	}
	return count, nil
}

func (t *MerkleTree) buildConsistency(start, count, m uint64, complete bool, out *[MaxProofHashes][32]byte, n *int) *Error {
	if m == count {
		if !complete {
			if *n >= MaxProofHashes {
				return errCode(ErrResourceExhausted, "proof path too long")
			}
			out[*n] = t.node(start, count)
			*n++
		}
		return nil
	}
	k := uint64(1) << uint(bits.Len64(count-1)-1)
	if m <= k {
		if err := t.buildConsistency(start, k, m, complete, out, n); err != nil {
			return err
		}
		if *n >= MaxProofHashes {
			return errCode(ErrResourceExhausted, "proof path too long")
		}
		out[*n] = t.node(start+k, count-k)
		*n++
	} else {
		if err := t.buildConsistency(start+k, count-k, m-k, false, out, n); err != nil {
			return err
		}
		if *n >= MaxProofHashes {
			return errCode(ErrResourceExhausted, "proof path too long")
		}
		out[*n] = t.node(start, k)
		*n++
	}
	return nil
}

// ConsistencyPath builds the RFC 9162 consistency proof from oldSize to current size.
func (t *MerkleTree) ConsistencyPath(oldSize uint64, out *[MaxProofHashes][32]byte) (int, *Error) {
	n := t.Size()
	if oldSize == 0 || oldSize >= n {
		return 0, errCode(ErrInvalidArgument, "consistency size out of range")
	}
	count := 0
	if err := t.buildConsistency(0, n, oldSize, true, out, &count); err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, errCode(ErrInvalidArgument, "empty consistency path")
	}
	return count, nil
}

func ceilLog2(n uint64) int {
	if n <= 1 {
		return 0
	}
	return bits.Len64(n - 1)
}

// ComputeInclusionRoot recomputes the root from a leaf hash and RFC 9162 path.
func ComputeInclusionRoot(leafHash [32]byte, leafIndex, treeSize uint64, path [][32]byte) ([32]byte, *Error) {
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
			r = hashNode(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = hashNode(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return [32]byte{}, errCode(ErrReceiptProof, "inclusion path incomplete")
	}
	return r, nil
}

// VerifyInclusion verifies an RFC 9162 inclusion proof against root.
func VerifyInclusion(leafHash [32]byte, leafIndex, treeSize uint64, path [][32]byte, root [32]byte) *Error {
	got, err := ComputeInclusionRoot(leafHash, leafIndex, treeSize, path)
	if err != nil {
		return err
	}
	if got != root {
		return errCode(ErrReceiptRoot, "inclusion root mismatch")
	}
	return nil
}

// VerifyConsistency verifies an RFC 9162 consistency proof between two roots.
func VerifyConsistency(oldSize, newSize uint64, oldRoot, newRoot [32]byte, path [][32]byte) *Error {
	if oldSize == 0 || newSize <= oldSize {
		return errCode(ErrReceiptProof, "consistency sizes invalid")
	}
	if len(path) == 0 {
		return errCode(ErrReceiptProof, "consistency path empty")
	}
	if len(path) > MaxProofHashes || len(path) > ceilLog2(newSize)+1 {
		return errCode(ErrReceiptProof, "consistency path length invalid")
	}
	var buf [MaxProofHashes + 1][32]byte
	plen := 0
	if oldSize&(oldSize-1) == 0 {
		buf[0] = oldRoot
		plen = 1
	}
	for i := 0; i < len(path); i++ {
		buf[plen] = path[i]
		plen++
	}
	if plen == 0 {
		return errCode(ErrReceiptProof, "consistency path empty")
	}
	fn := oldSize - 1
	sn := newSize - 1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr := buf[0]
	sr := buf[0]
	for i := 1; i < plen; i++ {
		if sn == 0 {
			return errCode(ErrReceiptProof, "consistency path extra hashes")
		}
		c := buf[i]
		if fn&1 == 1 || fn == sn {
			fr = hashNode(c, fr)
			sr = hashNode(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = hashNode(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if fr != oldRoot || sr != newRoot || sn != 0 {
		return errCode(ErrReceiptProof, "consistency proof mismatch")
	}
	return nil
}
