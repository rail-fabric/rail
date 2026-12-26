// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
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
	// WitnessQuorum is the minimum number of distinct witness cosignatures
	// (default 2, bounded by the configured witness count).
	WitnessQuorum int
	// MLDSASigner optionally enables hybrid Ed25519 + ML-DSA-65 clearing
	// receipts (SPEC-009). Receipt inclusion proofs remain Ed25519; the
	// hybrid signer is used for request-bound clearing receipts.
	MLDSASigner *mldsa65.PrivateKey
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
	epochs             []WitnessEpoch
	currentEpoch       uint64
}

// WitnessEpoch records one immutable witness configuration epoch
// (SPEC-007 §3.8). Historical checkpoints verify under the epoch recorded in
// their body.
type WitnessEpoch struct {
	Epoch       uint64
	WitnessPubs []ed25519.PublicKey
	Quorum      int
	ConfigHash  [32]byte
	StartSeq    uint64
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
	if cfg.WitnessQuorum == 0 {
		cfg.WitnessQuorum = 2
	}
	if cfg.WitnessQuorum < 2 || cfg.WitnessQuorum > 3 {
		return nil, errCode(ErrInvalidArgument, "receipt log witness quorum")
	}
	l := &ReceiptLog{cfg: cfg, tree: NewMerkleTree(), firstSeq: 1, retention: cfg.RetentionEntries, currentEpoch: 1}
	if len(cfg.WitnessPubs) > 0 {
		pubs := make([]ed25519.PublicKey, len(cfg.WitnessPubs))
		for i, p := range cfg.WitnessPubs {
			cp := make(ed25519.PublicKey, len(p))
			copy(cp, p)
			pubs[i] = cp
		}
		l.epochs = append(l.epochs, WitnessEpoch{
			Epoch: 1, WitnessPubs: pubs, Quorum: cfg.WitnessQuorum,
			ConfigHash: witnessConfigHash(1, pubs), StartSeq: 1,
		})
	}
	return l, nil
}

func witnessConfigHash(epoch uint64, pubs []ed25519.PublicKey) [32]byte {
	h := sha256.New()
	h.Write([]byte("RAIL-WITNESS-EPOCH-V1"))
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], epoch)
	h.Write(b[:])
	binary.LittleEndian.PutUint32(b[:4], uint32(len(pubs)))
	h.Write(b[:4])
	for _, p := range pubs {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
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
	return l.appendLocked(e, sink)
}

func (l *ReceiptLog) appendLocked(e *ReceiptEntry, sink DurableSink) (uint64, *Error) {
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
		Epoch:              l.currentEpoch,
	}
	bodyRaw, err := EncodeCheckpointBody(body)
	if err != nil {
		return nil, err
	}
	bundle, err := BuildCheckpointBundle(bodyRaw, EmitAlg, l.cfg.LogSigner, l.cfg.WitnessSigners)
	if err != nil {
		return nil, err
	}
	if err := l.checkpointState.VerifyAndAdvanceQuorum(bundle, bodyRaw, l.cfg.LogPub, l.cfg.WitnessPubs, l.cfg.WitnessQuorum, l.cfg.Suite); err != nil {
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
	decoded, err := DecodeCheckpointBody(body)
	if err != nil {
		return err
	}
	pubs, quorum, eerr := l.epochParamsLocked(decoded.Epoch)
	if eerr != nil {
		return eerr
	}
	if err := VerifyCheckpointBundleQuorum(bundle, body, l.cfg.LogPub, pubs, quorum, l.cfg.Suite); err != nil {
		return err
	}
	if decoded.TreeSize != l.treeSize {
		return errCode(ErrCheckpointInvalid, "checkpoint tree size does not match log")
	}
	if decoded.RootHash != l.tree.Root() {
		return errCode(ErrCheckpointInvalid, "checkpoint root does not match log")
	}
	if err := l.checkpointState.VerifyAndAdvanceQuorum(bundle, body, l.cfg.LogPub, pubs, quorum, l.cfg.Suite); err != nil {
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
	return l.verifyBundleAtLocked(bundle, l.lastBody)
}

func (l *ReceiptLog) verifyBundleAtLocked(bundle, body []byte) *Error {
	decoded, err := DecodeCheckpointBody(body)
	if err != nil {
		return err
	}
	pubs, quorum, eerr := l.epochParamsLocked(decoded.Epoch)
	if eerr != nil {
		return eerr
	}
	return VerifyCheckpointBundleQuorum(bundle, body, l.cfg.LogPub, pubs, quorum, l.cfg.Suite)
}

func (l *ReceiptLog) epochParamsLocked(epoch uint64) ([]ed25519.PublicKey, int, *Error) {
	if epoch == 0 {
		epoch = 1
	}
	for i := range l.epochs {
		if l.epochs[i].Epoch == epoch {
			return l.epochs[i].WitnessPubs, l.epochs[i].Quorum, nil
		}
	}
	return nil, 0, errCode(ErrCheckpointInvalid, "unknown witness epoch")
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
	return l.verifyBundleAtLocked(bundle, body)
}

// CurrentEpoch returns the active witness configuration epoch.
func (l *ReceiptLog) CurrentEpoch() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.currentEpoch
}

// Epochs returns a copy of all recorded witness epochs.
func (l *ReceiptLog) Epochs() []WitnessEpoch {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]WitnessEpoch, len(l.epochs))
	for i, e := range l.epochs {
		pubs := make([]ed25519.PublicKey, len(e.WitnessPubs))
		for j, p := range e.WitnessPubs {
			cp := make(ed25519.PublicKey, len(p))
			copy(cp, p)
			pubs[j] = cp
		}
		out[i] = WitnessEpoch{Epoch: e.Epoch, WitnessPubs: pubs, Quorum: e.Quorum, ConfigHash: e.ConfigHash, StartSeq: e.StartSeq}
	}
	return out
}

// RotateWitnesses appends a durable EPOCH_CONFIG_CHANGE entry and activates a
// new witness set and quorum. Historical checkpoints remain verifiable under
// the epoch recorded in their bodies (SPEC-007 §3.8).
func (l *ReceiptLog) RotateWitnesses(newPubs []ed25519.PublicKey, newSigners []ed25519.PrivateKey, quorum int, nowTick uint64) (uint64, *Error) {
	if len(newPubs) < 2 || len(newPubs) > 3 || quorum < 2 || quorum > len(newPubs) {
		return 0, errCode(ErrInvalidArgument, "witness rotation configuration")
	}
	if len(newSigners) > 0 {
		if len(newSigners) != len(newPubs) {
			return 0, errCode(ErrInvalidArgument, "witness rotation signer count")
		}
	}
	seen := make([]ed25519.PublicKey, len(newPubs))
	seenSigners := make([]ed25519.PrivateKey, len(newSigners))
	for i, p := range newPubs {
		if len(p) != ed25519.PublicKeySize {
			return 0, errCode(ErrInvalidArgument, "witness rotation key size")
		}
		for j := 0; j < i; j++ {
			if bytesEqual(p, seen[j]) {
				return 0, errCode(ErrInvalidArgument, "witness rotation duplicate key")
			}
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, p)
		seen[i] = cp
		if len(newSigners) > 0 {
			sk := newSigners[i]
			if len(sk) != ed25519.PrivateKeySize {
				return 0, errCode(ErrInvalidArgument, "witness rotation signer size")
			}
			pub, ok := sk.Public().(ed25519.PublicKey)
			if !ok || !bytesEqual(pub, p) {
				return 0, errCode(ErrInvalidArgument, "witness rotation signer mismatch")
			}
			skCopy := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
			copy(skCopy, sk)
			seenSigners[i] = skCopy
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.treeSize == 0 {
		return 0, errCode(ErrCheckpointInvalid, "cannot rotate witnesses on empty log")
	}
	if l.cfg.AllowLocalWitnesses && len(newSigners) == 0 {
		return 0, errCode(ErrInvalidArgument, "witness rotation requires local signers")
	}
	newEpoch := l.currentEpoch + 1
	oldHash := witnessConfigHash(l.currentEpoch, l.cfg.WitnessPubs)
	newHash := witnessConfigHash(newEpoch, seen)
	actionDigest := sha256.Sum256(append([]byte("RAIL-EPOCH-CONFIG-CHANGE-V1"), newHash[:]...))
	var decisionInput [80]byte
	binary.LittleEndian.PutUint64(decisionInput[0:8], l.currentEpoch)
	binary.LittleEndian.PutUint64(decisionInput[8:16], newEpoch)
	copy(decisionInput[16:48], oldHash[:])
	copy(decisionInput[48:80], newHash[:])
	decisionDigest := sha256.Sum256(decisionInput[:])
	var idem [16]byte
	copy(idem[:], newHash[:16])
	if idem == ([16]byte{}) {
		idem[0] = 1
	}
	e := &ReceiptEntry{
		PrevEntryHash:  l.lastLeaf,
		Sequence:       l.treeSize + 1,
		ActionDigest:   actionDigest,
		DecisionDigest: decisionDigest,
		PolicyHash:     newHash,
		FencingToken:   newEpoch,
		IdempotencyKey: idem,
		AuthorityEpoch: l.currentEpoch,
		OutcomeCode:    OutcomeConfigChange,
	}
	seq, err := l.appendLocked(e, l.cfg.Sink)
	if err != nil {
		return 0, err
	}
	l.epochs = append(l.epochs, WitnessEpoch{
		Epoch: newEpoch, WitnessPubs: seen, Quorum: quorum, ConfigHash: newHash, StartSeq: seq,
	})
	l.cfg.WitnessPubs = seen
	l.cfg.WitnessQuorum = quorum
	if len(seenSigners) > 0 {
		l.cfg.WitnessSigners = seenSigners
	}
	l.currentEpoch = newEpoch
	return seq, nil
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

// SignClearing signs a canonical clearing statement with the log key and the
// optional ML-DSA-65 key, producing a single Ed25519 COSE_Sign1 or a tag-399
// hybrid clearing receipt (SPEC-009).
func (l *ReceiptLog) SignClearing(statement []byte) ([]byte, *Error) {
	return l.SignClearingWithMode(statement, false)
}

// SignClearingWithMode signs a clearing statement with the explicit
// development allow-private host opt-in.
func (l *ReceiptLog) SignClearingWithMode(statement []byte, allowPrivate bool) ([]byte, *Error) {
	l.mu.Lock()
	ed := l.cfg.LogSigner
	ml := l.cfg.MLDSASigner
	l.mu.Unlock()
	return BuildClearingReceiptWithMode(statement, ed, ml, allowPrivate)
}

// LogPublicKey returns a copy of the receipt log Ed25519 public key.
func (l *ReceiptLog) LogPublicKey() ed25519.PublicKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(ed25519.PublicKey, len(l.cfg.LogPub))
	copy(out, l.cfg.LogPub)
	return out
}

// MLDSAPublicKey returns the raw ML-DSA-65 public key when a hybrid signer is
// configured, or nil otherwise.
func (l *ReceiptLog) MLDSAPublicKey() []byte {
	l.mu.Lock()
	ml := l.cfg.MLDSASigner
	l.mu.Unlock()
	if ml == nil {
		return nil
	}
	pub := ml.Public().(*mldsa65.PublicKey)
	raw := pub.Bytes()
	out := make([]byte, len(raw))
	copy(out, raw)
	return out
}
