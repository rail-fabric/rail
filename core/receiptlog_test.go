// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"testing"
)

func newTestLog(t *testing.T, cfg ReceiptLogConfig) (*ReceiptLog, *MemorySink, []ed25519.PrivateKey) {
	t.Helper()
	logPrivs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	sink := &MemorySink{}
	if cfg.Sink == nil {
		cfg.Sink = sink
	}
	if len(cfg.LogSigner) == 0 {
		cfg.LogSigner = logPrivs[0]
	}
	if len(cfg.WitnessSigners) == 0 && len(cfg.WitnessPubs) == 0 {
		cfg.WitnessSigners = wPrivs
		cfg.WitnessPubs = wPubs
	}
	if cfg.Suite == (SuitePolicy{}) {
		cfg.Suite = DefaultSuitePolicy()
	}
	cfg.AllowLocalWitnesses = true
	l, err := NewReceiptLog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l, sink, wPrivs
}

func TestReceiptLogAppendAndProofs(t *testing.T) {
	l, sink, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 1000})
	var prev [32]byte
	leaves := make([][32]byte, 0, 10)
	for i := 1; i <= 10; i++ {
		e := testEntry(uint64(i), prev, uint64(i), byte(i))
		seq, err := l.AppendDurable(e)
		if err != nil || seq != uint64(i) {
			t.Fatalf("append %d: seq=%d err=%v", i, seq, err)
		}
		raw, _ := l.Entry(uint64(i))
		dec, derr := DecodeReceiptEntry(raw)
		if derr != nil {
			t.Fatal(derr)
		}
		if dec.Sequence != uint64(i) || dec.PrevEntryHash != prev {
			t.Fatalf("entry %d chain mismatch", i)
		}
		prev = LeafHash(raw)
		leaves = append(leaves, prev)
	}
	if l.Size() != 10 || sink.Len() != 10 {
		t.Fatal("size mismatch")
	}
	if l.NextSequence() != 11 || l.LastLeafHash() != prev {
		t.Fatal("next sequence/last leaf mismatch")
	}
	if l.Root() != refMTH(leaves) {
		t.Fatal("log root mismatch")
	}
	root := l.Root()
	for seq := uint64(1); seq <= 10; seq++ {
		proof, err := l.InclusionProof(seq)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := l.Entry(seq)
		if proof.TreeSize != 10 || proof.LeafIndex != seq-1 {
			t.Fatal("proof header mismatch")
		}
		if err := VerifyInclusion(LeafHash(raw), proof.LeafIndex, proof.TreeSize, proof.Path[:proof.PathLen], root); err != nil {
			t.Fatalf("inclusion %d: %v", seq, err)
		}
	}
	for old := uint64(1); old < 10; old++ {
		proof, err := l.ConsistencyProof(old)
		if err != nil {
			t.Fatal(err)
		}
		// Compute old root by rebuilding a tree with the first old leaves.
		mt := NewMerkleTree()
		for i := uint64(0); i < old; i++ {
			mt.AppendLeaf(leaves[i])
		}
		if err := VerifyConsistency(old, 10, mt.Root(), root, proof.Path[:proof.PathLen]); err != nil {
			t.Fatalf("consistency %d: %v", old, err)
		}
	}
	// FindEntry.
	e5, _ := l.Entry(5)
	dec5, _ := DecodeReceiptEntry(e5)
	if seq, ok := l.FindEntry(dec5.IdempotencyKey, dec5.ActionDigest, dec5.FencingToken); !ok || seq != 5 {
		t.Fatalf("FindEntry: seq=%d ok=%v", seq, ok)
	}
	if _, ok := l.FindEntry([16]byte{99}, dec5.ActionDigest, dec5.FencingToken); ok {
		t.Fatal("FindEntry matched wrong key")
	}
	// Entry copy isolation.
	raw, _ := l.Entry(1)
	raw[0] = 0xff
	again, _ := l.Entry(1)
	if again[0] == 0xff {
		t.Fatal("Entry returned aliased slice")
	}
	// Invalid append arguments.
	if _, err := l.AppendDurable(nil); err == nil {
		t.Fatal("nil entry accepted")
	}
	badSeq := testEntry(12, prev, 11, 11)
	if _, err := l.AppendDurable(badSeq); err == nil {
		t.Fatal("wrong sequence accepted")
	}
	badPrev := testEntry(11, [32]byte{9}, 11, 11)
	if _, err := l.AppendDurable(badPrev); err == nil {
		t.Fatal("wrong prev hash accepted")
	}
	if _, err := l.InclusionProof(0); err == nil {
		t.Fatal("inclusion seq 0 accepted")
	}
	if _, err := l.InclusionProof(11); err == nil {
		t.Fatal("inclusion seq beyond size accepted")
	}
	if _, err := l.ConsistencyProof(0); err == nil {
		t.Fatal("consistency old 0 accepted")
	}
	if _, err := l.ConsistencyProof(10); err == nil {
		t.Fatal("consistency old equal size accepted")
	}
	if _, err := l.Entry(11); err == nil {
		t.Fatal("entry beyond size accepted")
	}
}

func TestReceiptLogSinkFailureAndCaps(t *testing.T) {
	// Sink failure leaves state unchanged.
	l, sink, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 1000})
	sink.failAt = 1
	if _, err := l.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); err == nil || err.Code != ErrReceiptUnavailable {
		t.Fatalf("sink failure: %v", err)
	}
	if l.Size() != 0 || l.Root() != EmptyRoot() || l.LastLeafHash() != ([32]byte{}) {
		t.Fatal("sink failure changed log state")
	}
	if _, err := l.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); err != nil {
		t.Fatalf("retry after sink failure: %v", err)
	}
	// Entry cap.
	l2, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 1000, MaxEntries: 1})
	var prev [32]byte
	if _, err := l2.AppendDurable(testEntry(1, prev, 1, 1)); err != nil {
		t.Fatal(err)
	}
	raw, _ := l2.Entry(1)
	prev = LeafHash(raw)
	if _, err := l2.AppendDurable(testEntry(2, prev, 2, 2)); err == nil || err.Code != ErrQueueFull {
		t.Fatalf("entry cap: %v", err)
	}
	// Byte cap.
	l3, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 1000, MaxBytes: 200})
	if _, err := l3.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); err != nil {
		t.Fatal(err)
	}
	raw3, _ := l3.Entry(1)
	prev = LeafHash(raw3)
	if _, err := l3.AppendDurable(testEntry(2, prev, 2, 2)); err == nil || err.Code != ErrQueueFull {
		t.Fatalf("byte cap: %v", err)
	}
}

func TestReceiptLogCheckpointsAndQuorum(t *testing.T) {
	l, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 4})
	var prev [32]byte
	for i := 1; i <= 4; i++ {
		if _, err := l.AppendDurable(testEntry(uint64(i), prev, uint64(i), byte(i))); err != nil {
			t.Fatal(err)
		}
		raw, _ := l.Entry(uint64(i))
		prev = LeafHash(raw)
	}
	// Fifth append blocked until checkpoint.
	if _, err := l.AppendDurable(testEntry(5, prev, 5, 5)); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("append before checkpoint: %v", err)
	}
	if !l.CheckpointDue(0) {
		t.Fatal("checkpoint not due at 4 entries")
	}
	bundle, err := l.Checkpoint(1000)
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := l.VerifyCheckpoint(bundle); err != nil {
		t.Fatalf("verify checkpoint: %v", err)
	}
	if l.CheckpointDue(1000) {
		t.Fatal("checkpoint still due after checkpoint")
	}
	// Now append succeeds and a second checkpoint chains.
	if _, err := l.AppendDurable(testEntry(5, prev, 5, 5)); err != nil {
		t.Fatalf("append after checkpoint: %v", err)
	}
	raw5, _ := l.Entry(5)
	prev = LeafHash(raw5)
	for i := 6; i <= 8; i++ {
		if _, err := l.AppendDurable(testEntry(uint64(i), prev, uint64(i), byte(i))); err != nil {
			t.Fatal(err)
		}
		raw, _ := l.Entry(uint64(i))
		prev = LeafHash(raw)
	}
	bundle2, err := l.Checkpoint(2000)
	if err != nil {
		t.Fatalf("checkpoint2: %v", err)
	}
	body1, bundle1, _ := l.LastCheckpoint()
	// Verify chain manually with checkpoint state: first body was overwritten in log,
	// so verify bundle2 against explicit body and check prev hash links to body1.
	if err := l.VerifyCheckpointBundleAt(bundle2, body1); err != nil {
		// body1 is the second checkpoint body (tree size 9); bundle2 matches it.
		t.Fatalf("verify second checkpoint: %v", err)
	}
	_ = bundle1
	// Idempotent checkpoint at same tree size returns same bytes.
	again, err := l.Checkpoint(3000)
	if err != nil || string(again) != string(bundle2) {
		t.Fatalf("idempotent checkpoint mismatch: %v", err)
	}
	// Tampered bundle rejected.
	bad := append([]byte(nil), bundle2...)
	bad[len(bad)-1] ^= 0x01
	if err := l.VerifyCheckpointBundleAt(bad, body1); err == nil {
		t.Fatal("tampered checkpoint accepted")
	}
	// No checkpoint stored.
	lEmpty, _, _ := newTestLog(t, ReceiptLogConfig{})
	if _, _, err := lEmpty.LastCheckpoint(); err == nil {
		t.Fatal("empty log checkpoint")
	}
	if _, err := lEmpty.Checkpoint(0); err == nil {
		t.Fatal("checkpoint empty log accepted")
	}

	// Only one witness signer -> quorum failure and append remains blocked.
	logPrivs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 1)
	sink := &MemorySink{}
	lq, err := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: logPrivs[0], WitnessSigners: wPrivs, WitnessPubs: wPubs,
		Suite: DefaultSuitePolicy(), CheckpointEntries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev = [32]byte{}
	for i := 1; i <= 2; i++ {
		if _, err := lq.AppendDurable(testEntry(uint64(i), prev, uint64(i), byte(i))); err != nil {
			t.Fatal(err)
		}
		raw, _ := lq.Entry(uint64(i))
		prev = LeafHash(raw)
	}
	if _, err := lq.Checkpoint(100); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("quorum failure: %v", err)
	}
	if _, err := lq.AppendDurable(testEntry(3, prev, 3, 3)); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("append after failed checkpoint: %v", err)
	}
	if lq.Size() != 2 {
		t.Fatal("failed checkpoint changed size")
	}
}

func TestReceiptLogCheckpointChainPrevHash(t *testing.T) {
	l, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 2})
	var prev [32]byte
	var bodies [][]byte
	var bundles [][]byte
	for round := 0; round < 3; round++ {
		for i := 0; i < 2; i++ {
			seq := l.Size() + 1
			if _, err := l.AppendDurable(testEntry(seq, prev, seq, byte(seq))); err != nil {
				t.Fatal(err)
			}
			raw, _ := l.Entry(seq)
			prev = LeafHash(raw)
		}
		b, err := l.Checkpoint(uint64((round + 1) * 1000))
		if err != nil {
			t.Fatal(err)
		}
		body, _, _ := l.LastCheckpoint()
		bodies = append(bodies, body)
		bundles = append(bundles, b)
	}
	var state CheckpointState
	logPub := l.cfg.LogPub
	for i := range bodies {
		body, _ := DecodeCheckpointBody(bodies[i])
		if i == 0 {
			if body.PrevCheckpointHash != ([32]byte{}) {
				t.Fatal("genesis prev not zero")
			}
		} else {
			if body.PrevCheckpointHash != CheckpointHash(bodies[i-1]) {
				t.Fatalf("checkpoint %d prev hash mismatch", i)
			}
			if body.TreeSize <= func() uint64 { b, _ := DecodeCheckpointBody(bodies[i-1]); return b.TreeSize }() {
				t.Fatal("checkpoint tree size not increasing")
			}
		}
		if err := state.VerifyAndAdvance(bundles[i], bodies[i], logPub, l.cfg.WitnessPubs, DefaultSuitePolicy()); err != nil {
			t.Fatalf("advance %d: %v", i, err)
		}
	}
	if state.TreeSize != 6 {
		t.Fatalf("final checkpoint tree size %d", state.TreeSize)
	}
}
