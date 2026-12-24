// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func refMTH(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256(nil)
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return hashNode(refMTH(leaves[:k]), refMTH(leaves[k:]))
}

func smallEntry(i int) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(i))
	return b[:]
}

func TestMerkleEmptyRoot(t *testing.T) {
	got := EmptyRoot()
	want := sha256.Sum256(nil)
	if got != want {
		t.Fatalf("empty root mismatch: %x", got)
	}
	tree := NewMerkleTree()
	if tree.Size() != 0 || tree.Root() != want {
		t.Fatal("empty tree root mismatch")
	}
	if _, err := tree.RootAt(0); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.RootAt(1); err == nil {
		t.Fatal("RootAt beyond size accepted")
	}
}

func TestMerkleAllSizesRootsAndInclusion(t *testing.T) {
	tree := NewMerkleTree()
	var leaves [][32]byte
	for n := 1; n <= 128; n++ {
		entry := smallEntry(n - 1)
		lh := LeafHash(entry)
		leaves = append(leaves, lh)
		tree.AppendLeaf(lh)
		root := tree.Root()
		wantRoot := refMTH(leaves)
		if root != wantRoot {
			t.Fatalf("n=%d root mismatch", n)
		}
		if tree.Size() != uint64(n) {
			t.Fatalf("n=%d size %d", n, tree.Size())
		}
		for s := 1; s <= n; s++ {
			r, err := tree.RootAt(uint64(s))
			if err != nil {
				t.Fatalf("n=%d RootAt(%d): %v", n, s, err)
			}
			if r != refMTH(leaves[:s]) {
				t.Fatalf("n=%d RootAt(%d) mismatch", n, s)
			}
		}
		for idx := 0; idx < n; idx++ {
			var path [MaxProofHashes][32]byte
			plen, err := tree.InclusionPath(uint64(idx), &path)
			if err != nil {
				t.Fatalf("n=%d idx=%d path: %v", n, idx, err)
			}
			if plen > ceilLog2(uint64(n))+1 || plen > MaxProofHashes {
				t.Fatalf("n=%d idx=%d path length %d out of bound", n, idx, plen)
			}
			p := path[:plen]
			if err := VerifyInclusion(leaves[idx], uint64(idx), uint64(n), p, root); err != nil {
				t.Fatalf("n=%d idx=%d verify: %v", n, idx, err)
			}
			if len(p) > 0 {
				bad := append([][32]byte(nil), p...)
				bad[0][0] ^= 0x01
				if VerifyInclusion(leaves[idx], uint64(idx), uint64(n), bad, root) == nil {
					t.Fatalf("n=%d idx=%d tampered path accepted", n, idx)
				}
			}
			// Wrong leaf hash must fail.
			wrongLeaf := leaves[idx]
			wrongLeaf[0] ^= 0x80
			if VerifyInclusion(wrongLeaf, uint64(idx), uint64(n), p, root) == nil {
				t.Fatalf("n=%d idx=%d wrong leaf accepted", n, idx)
			}
			// Extra path element must fail.
			extra := append(append([][32]byte(nil), p...), [32]byte{})
			if VerifyInclusion(leaves[idx], uint64(idx), uint64(n), extra, root) == nil {
				t.Fatalf("n=%d idx=%d extra path accepted", n, idx)
			}
			// Missing path element must fail when non-empty.
			if len(p) > 0 {
				if VerifyInclusion(leaves[idx], uint64(idx), uint64(n), p[:len(p)-1], root) == nil {
					t.Fatalf("n=%d idx=%d short path accepted", n, idx)
				}
			}
		}
	}
}

func TestMerkleAllConsistencyPairs(t *testing.T) {
	tree := NewMerkleTree()
	var leaves [][32]byte
	roots := make(map[uint64][32]byte)
	for n := 1; n <= 128; n++ {
		lh := LeafHash(smallEntry(n - 1))
		leaves = append(leaves, lh)
		tree.AppendLeaf(lh)
		roots[uint64(n)] = tree.Root()
		if n < 2 {
			continue
		}
		for old := uint64(1); old < uint64(n); old++ {
			var path [MaxProofHashes][32]byte
			plen, err := tree.ConsistencyPath(old, &path)
			if err != nil {
				t.Fatalf("n=%d old=%d path: %v", n, old, err)
			}
			if plen == 0 || plen > ceilLog2(uint64(n))+1 || plen > MaxProofHashes {
				t.Fatalf("n=%d old=%d path len %d", n, old, plen)
			}
			p := path[:plen]
			if err := VerifyConsistency(old, uint64(n), roots[old], roots[uint64(n)], p); err != nil {
				t.Fatalf("n=%d old=%d verify: %v", n, old, err)
			}
			bad := append([][32]byte(nil), p...)
			bad[0][0] ^= 0x01
			if VerifyConsistency(old, uint64(n), roots[old], roots[uint64(n)], bad) == nil {
				t.Fatalf("n=%d old=%d tampered path accepted", n, old)
			}
			wrongOld := roots[old]
			wrongOld[1] ^= 0x01
			if VerifyConsistency(old, uint64(n), wrongOld, roots[uint64(n)], p) == nil {
				t.Fatalf("n=%d old=%d wrong old root accepted", n, old)
			}
			wrongNew := roots[uint64(n)]
			wrongNew[1] ^= 0x01
			if VerifyConsistency(old, uint64(n), roots[old], wrongNew, p) == nil {
				t.Fatalf("n=%d old=%d wrong new root accepted", n, old)
			}
			if VerifyConsistency(old, uint64(n), roots[old], roots[uint64(n)], p[:plen-1]) == nil {
				t.Fatalf("n=%d old=%d truncated path accepted", n, old)
			}
		}
	}
}

func TestMerkleInvalidInputs(t *testing.T) {
	tree := NewMerkleTree()
	for i := 0; i < 8; i++ {
		tree.AppendLeaf(LeafHash(smallEntry(i)))
	}
	var path [MaxProofHashes][32]byte
	if _, err := tree.InclusionPath(8, &path); err == nil {
		t.Fatal("index equal to size accepted")
	}
	if _, err := tree.ConsistencyPath(0, &path); err == nil {
		t.Fatal("old size zero accepted")
	}
	if _, err := tree.ConsistencyPath(8, &path); err == nil {
		t.Fatal("old size equal to tree size accepted")
	}
	if _, err := tree.RootAt(9); err == nil {
		t.Fatal("RootAt beyond tree accepted")
	}
	root := tree.Root()
	leaf, _ := tree.LeafHash(0)
	if err := VerifyInclusion(leaf, 0, 0, nil, root); err == nil {
		t.Fatal("tree size zero accepted")
	}
	if err := VerifyInclusion(leaf, 8, 8, nil, root); err == nil {
		t.Fatal("leaf index equal size accepted")
	}
	long := make([][32]byte, 65)
	if err := VerifyInclusion(leaf, 0, 8, long, root); err == nil {
		t.Fatal("65-hash path accepted")
	}
	if err := VerifyConsistency(0, 8, root, root, [][32]byte{{1}}); err == nil {
		t.Fatal("old size zero consistency accepted")
	}
	if err := VerifyConsistency(8, 8, root, root, [][32]byte{{1}}); err == nil {
		t.Fatal("equal sizes consistency accepted")
	}
	if err := VerifyConsistency(2, 8, root, root, nil); err == nil {
		t.Fatal("empty consistency path accepted")
	}
	if err := VerifyConsistency(2, 8, root, root, make([][32]byte, 65)); err == nil {
		t.Fatal("65-hash consistency path accepted")
	}
}
