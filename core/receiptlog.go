// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"sync"
)

// DurableSink must durably persist the canonical entry bytes before returning nil.
type DurableSink interface {
	Append(entryCBOR []byte) error
}

// MemorySink is an in-memory durable sink for tests and benchmarks.
type MemorySink struct {
	mu      sync.Mutex
	entries [][]byte
	failAt  int // 1-based append call to fail; 0 disables
	calls   int
}

func (s *MemorySink) Append(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failAt > 0 && s.calls == s.failAt {
		return errSinkFailed
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	s.entries = append(s.entries, cp)
	return nil
}

func (s *MemorySink) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *MemorySink) Entry(i int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i < 0 || i >= len(s.entries) {
		return nil
	}
	return s.entries[i]
}

type sinkError string

func (e sinkError) Error() string { return string(e) }

const errSinkFailed = sinkError("sink append failed")

type ReceiptLogConfig struct {
	Sink              DurableSink
	LogSigner         ed25519.PrivateKey
	LogPub            ed25519.PublicKey
	WitnessSigners    []ed25519.PrivateKey
	WitnessPubs       []ed25519.PublicKey
	Suite             SuitePolicy
	MaxEntries        int
	MaxBytes          int
	CheckpointEntries uint64
	// RetentionEntries bounds in-memory entry retention (SPEC-007 §3.4).
	RetentionEntries int
	// AllowLocalWitnesses permits Checkpoint() to sign with locally held
	// witness keys. Development only; production uses external witnesses.
	AllowLocalWitnesses bool
}

type ReceiptLog struct {
	mu                 sync.Mutex
	cfg                ReceiptLogConfig
	tree               *MerkleTree
	entries            [][]byte
	firstSeq           uint64
	bytesUsed          int
	retention          int
	treeSize           uint64
	lastLeaf           [32]byte
	lastSeq            uint64
	lastCheckpointSize uint64
	lastCheckpointTick uint64
	lastBody           []byte
	lastBundle         []byte
	checkpointState    CheckpointState
	checkpointCount    uint64
}

func NewReceiptLog(cfg ReceiptLogConfig) (*ReceiptLog, *Error) {
	if cfg.Sink == nil {
		return nil, errCode(ErrInvalidArgument, "receipt log requires durable sink")
	}
	if len(cfg.LogSigner) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "receipt log requires log signer")
	}
	if len(cfg.LogPub) == 0 {
		pub, ok := cfg.LogSigner.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errCode(ErrInvalidArgument, "receipt log public key")
		}
		cfg.LogPub = pub
	}
	if len(cfg.LogPub) != ed25519.PublicKeySize {
		return nil, errCode(ErrInvalidArgument, "receipt log public key size")
	}
	if len(cfg.WitnessSigners) > 3 || len(cfg.WitnessPubs) > 3 {
		return nil, errCode(ErrInvalidArgument, "at most three witnesses")
	}
	if len(cfg.WitnessPubs) == 0 {
		for _, ws := range cfg.WitnessSigners {
			if len(ws) != ed25519.PrivateKeySize {
				return nil, errCode(ErrInvalidArgument, "witness signer size")
			}
			pub, ok := ws.Public().(ed25519.PublicKey)
			if !ok {
				return nil, errCode(ErrInvalidArgument, "witness public key")
			}
			cfg.WitnessPubs = append(cfg.WitnessPubs, pub)
		}
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 1 << 20
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 8 << 20
	}
	if cfg.RetentionEntries == 0 {
		cfg.RetentionEntries = 4096
	}
	if cfg.RetentionEntries < 1 {
		return nil, errCode(ErrInvalidArgument, "retention entries")
	}
	if cfg.CheckpointEntries == 0 {
		cfg.CheckpointEntries = 64
	}
	if cfg.Suite == (SuitePolicy{}) {
		cfg.Suite = DefaultSuitePolicy()
	}
	return &ReceiptLog{cfg: cfg, tree: NewMerkleTree(), firstSeq: 1, retention: cfg.RetentionEntries}, nil
}

func (l *ReceiptLog) NextSequence() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.treeSize + 1
}

func (l *ReceiptLog) LastLeafHash() [32]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastLeaf
}

func (l *ReceiptLog) Size() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.treeSize
}

func (l *ReceiptLog) Root() [32]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tree.Root()
}

func (l *ReceiptLog) Entry(seq uint64) ([]byte, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq == 0 || seq > l.treeSize || seq < l.firstSeq {
		return nil, errCode(ErrInvalidArgument, "entry sequence out of range")
	}
	src := l.entries[seq-l.firstSeq]
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

// AppendDurable validates, durably appends, and commits an entry to the log.
func (l *ReceiptLog) AppendDurable(e *ReceiptEntry) (uint64, *Error) {
	return l.AppendDurableWithSink(e, nil)
}

// AppendDurableWithSink behaves like AppendDurable but persists the canonical
// entry bytes through sink when non-nil. The log mutex is held across the sink
// call, preserving the durable-before-commit ordering contract.
func (l *ReceiptLog) AppendDurableWithSink(e *ReceiptEntry, sink DurableSink) (uint64, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e == nil {
		return 0, errCode(ErrInvalidArgument, "nil receipt entry")
	}
	if sink == nil {
		sink = l.cfg.Sink
	}
	if sink == nil {
		return 0, errCode(ErrInvalidArgument, "nil durable sink")
	}
	if l.treeSize-lastCheckpointSizeOf(l) >= l.cfg.CheckpointEntries {
		return 0, errCode(ErrCheckpointNoQuorum, "checkpoint due before next append")
	}
	if len(l.entries) >= l.cfg.MaxEntries {
		return 0, errCode(ErrQueueFull, "receipt queue entry cap")
	}
	var buf [ReceiptEntryMaxBytes]byte
	n, err := EncodeReceiptEntry(e, buf[:])
	if err != nil {
		return 0, err
	}
	if l.bytesUsed+n > l.cfg.MaxBytes {
		return 0, errCode(ErrQueueFull, "receipt queue byte cap")
	}
	wantSeq := l.treeSize + 1
	if e.Sequence != wantSeq {
		return 0, errCode(ErrInvalidArgument, "entry sequence not next")
	}
	if l.treeSize == 0 {
		var zero [32]byte
		if e.PrevEntryHash != zero {
			return 0, errCode(ErrInvalidArgument, "genesis prev hash must be zero")
		}
	} else if e.PrevEntryHash != l.lastLeaf {
		return 0, errCode(ErrInvalidArgument, "prev entry hash mismatch")
	}
	if err := sink.Append(buf[:n]); err != nil {
		return 0, errCode(ErrReceiptUnavailable, "durable sink append failed")
	}
	cp := make([]byte, n)
	copy(cp, buf[:n])
	l.entries = append(l.entries, cp)
	l.bytesUsed += n
	leaf := LeafHash(cp)
	l.tree.AppendLeaf(leaf)
	l.treeSize++
	l.lastSeq = wantSeq
	l.lastLeaf = leaf
	// Prune entries older than the retention window after their leaves are in
	// the tree; proofs and the root remain valid (SPEC-007 §3.4).
	if len(l.entries) > l.retention {
		drop := len(l.entries) - l.retention
		for i := 0; i < drop; i++ {
			l.bytesUsed -= len(l.entries[i])
		}
		l.entries = append(l.entries[:0], l.entries[drop:]...)
		l.firstSeq += uint64(drop)
	}
	return wantSeq, nil
}

func lastCheckpointSizeOf(l *ReceiptLog) uint64 { return l.lastCheckpointSize }

func (l *ReceiptLog) InclusionProof(seq uint64) (InclusionProof, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var p InclusionProof
	if seq == 0 || seq > l.treeSize {
		return p, errCode(ErrInvalidArgument, "inclusion sequence out of range")
	}
	idx := seq - 1
	var path [MaxProofHashes][32]byte
	n, err := l.tree.InclusionPath(idx, &path)
	if err != nil {
		return p, err
	}
	p.TreeSize = l.treeSize
	p.LeafIndex = idx
	p.PathLen = n
	p.Path = path
	return p, nil
}

func (l *ReceiptLog) ConsistencyProof(oldSize uint64) (ConsistencyProof, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var p ConsistencyProof
	if oldSize == 0 || oldSize >= l.treeSize {
		return p, errCode(ErrInvalidArgument, "consistency size out of range")
	}
	var path [MaxProofHashes][32]byte
	n, err := l.tree.ConsistencyPath(oldSize, &path)
	if err != nil {
		return p, err
	}
	p.OldSize = oldSize
	p.NewSize = l.treeSize
	p.PathLen = n
	p.Path = path
	return p, nil
}

// CheckpointDue reports whether a checkpoint is due by entry count or tick delta.
func (l *ReceiptLog) CheckpointDue(nowTick uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.treeSize == 0 || l.treeSize == l.lastCheckpointSize {
		return false
	}
	if l.treeSize-l.lastCheckpointSize >= l.cfg.CheckpointEntries {
		return true
	}
	if l.lastCheckpointTick != 0 && nowTick >= l.lastCheckpointTick && nowTick-l.lastCheckpointTick >= 1000 {
		return true
	}
	return false
}

// Checkpoint creates, witnesses, verifies, and stores a checkpoint at tree_size.
func (l *ReceiptLog) Checkpoint(nowTick uint64) ([]byte, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.treeSize == 0 {
		return nil, errCode(ErrCheckpointInvalid, "cannot checkpoint empty log")
	}
	if l.lastBody != nil && l.lastCheckpointSize == l.treeSize {
		out := make([]byte, len(l.lastBundle))
		copy(out, l.lastBundle)
		return out, nil
	}
	if len(l.cfg.WitnessSigners) < 2 {
		return nil, errCode(ErrCheckpointNoQuorum, "fewer than two witness signers configured")
	}
	if !l.cfg.AllowLocalWitnesses {
		return nil, errCode(ErrCheckpointNoQuorum, "local witness signing disabled; use external witnesses")
	}
	var prev [32]byte
	if l.lastBody != nil {
		prev = CheckpointHash(l.lastBody)
	}
	body := &CheckpointBody{
		TreeSize:           l.treeSize,
		RootHash:           l.tree.Root(),
		LogTimestamp:       nowTick,
		PrevCheckpointHash: prev,
	}
	bodyRaw, err := EncodeCheckpointBody(body)
	if err != nil {
		return nil, err
	}
	bundle, err := BuildCheckpointBundle(bodyRaw, EmitAlg, l.cfg.LogSigner, l.cfg.WitnessSigners)
	if err != nil {
		return nil, err
	}
	if err := l.checkpointState.VerifyAndAdvance(bundle, bodyRaw, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.Suite); err != nil {
		return nil, err
	}
	l.lastBody = bodyRaw
	l.lastBundle = bundle
	l.lastCheckpointSize = l.treeSize
	l.lastCheckpointTick = nowTick
	l.checkpointCount++
	out := make([]byte, len(bundle))
	copy(out, bundle)
	return out, nil
}

// InstallCheckpoint verifies a witness bundle and checkpoint body against the
// log's current tree, advances the checkpoint chain, and records the
// checkpoint. It rejects fork/rollback, wrong roots, and mismatched sizes.
func (l *ReceiptLog) InstallCheckpoint(body, bundle []byte) *Error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.treeSize == 0 {
		return errCode(ErrCheckpointInvalid, "cannot install checkpoint on empty log")
	}
	if len(l.cfg.WitnessPubs) == 0 {
		return errCode(ErrCheckpointInvalid, "no witness keys configured")
	}
	if err := VerifyCheckpointBundle(bundle, body, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.Suite); err != nil {
		return err
	}
	decoded, err := DecodeCheckpointBody(body)
	if err != nil {
		return err
	}
	if decoded.TreeSize != l.treeSize {
		return errCode(ErrCheckpointInvalid, "checkpoint tree size does not match log")
	}
	if decoded.RootHash != l.tree.Root() {
		return errCode(ErrCheckpointInvalid, "checkpoint root does not match log")
	}
	if err := l.checkpointState.VerifyAndAdvance(bundle, body, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.Suite); err != nil {
		return err
	}
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)
	bundleCopy := make([]byte, len(bundle))
	copy(bundleCopy, bundle)
	l.lastBody = bodyCopy
	l.lastBundle = bundleCopy
	l.lastCheckpointSize = decoded.TreeSize
	l.lastCheckpointTick = decoded.LogTimestamp
	l.checkpointCount++
	return nil
}

// VerifyCheckpoint verifies a bundle against the log's latest checkpoint body.
func (l *ReceiptLog) VerifyCheckpoint(bundle []byte) *Error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastBody == nil {
		return errCode(ErrCheckpointInvalid, "no checkpoint stored")
	}
	return VerifyCheckpointBundle(bundle, l.lastBody, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.Suite)
}

// LastCheckpoint returns the latest checkpoint body and bundle.
func (l *ReceiptLog) LastCheckpoint() ([]byte, []byte, *Error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastBody == nil {
		return nil, nil, errCode(ErrCheckpointInvalid, "no checkpoint stored")
	}
	body := make([]byte, len(l.lastBody))
	copy(body, l.lastBody)
	bundle := make([]byte, len(l.lastBundle))
	copy(bundle, l.lastBundle)
	return body, bundle, nil
}

// VerifyCheckpointBundleAt verifies a bundle against an explicit body.
func (l *ReceiptLog) VerifyCheckpointBundleAt(bundle, body []byte) *Error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return VerifyCheckpointBundle(bundle, body, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.Suite)
}

// FindEntry scans durable entries for a committed entry matching the triple.
func (l *ReceiptLog) FindEntry(idem [16]byte, actionDigest [32]byte, fencingToken uint64) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, raw := range l.entries {
		e, err := DecodeReceiptEntry(raw)
		if err != nil {
			continue
		}
		if e.OutcomeCode == OutcomeCommitted && e.IdempotencyKey == idem && e.ActionDigest == actionDigest && e.FencingToken == fencingToken {
			return e.Sequence, true
		}
	}
	return 0, false
}
