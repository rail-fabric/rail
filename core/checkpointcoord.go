// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"crypto/ed25519"
	"sync"
	"time"
)

const (
	CheckpointMaxIntervalTicks uint64 = 1000
	CheckpointMaxEntries       uint64 = 64
	CheckpointWitnessTimeout   uint64 = 10000
	CheckpointDefaultQuorum    int    = 2
	CheckpointMaxWitnesses     int    = 3
)

// CheckpointWitness is a witness client that returns a COSE_Sign1 signature
// over the exact checkpoint body before deadlineTick.
type CheckpointWitness interface {
	Cosign(body []byte, deadlineTick uint64) ([]byte, *Error)
}

// ContextWitness is implemented by witnesses that honor context cancellation.
// The coordinator prefers it so a hung witness cannot outlive its timeout.
type ContextWitness interface {
	CosignContext(ctx context.Context, body []byte, deadlineTick uint64) ([]byte, *Error)
}

// LocalWitness is a local Ed25519 witness implementation for tests and
// single-process adapters. If Tick is non-nil it enforces the deadline.
type LocalWitness struct {
	priv ed25519.PrivateKey
	tick TickSource
}

func NewLocalWitness(priv ed25519.PrivateKey, tick TickSource) (*LocalWitness, *Error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "local witness key size")
	}
	cp := make(ed25519.PrivateKey, len(priv))
	copy(cp, priv)
	return &LocalWitness{priv: cp, tick: tick}, nil
}

func (w *LocalWitness) Cosign(body []byte, deadlineTick uint64) ([]byte, *Error) {
	return w.CosignContext(context.Background(), body, deadlineTick)
}

// CosignContext implements ContextWitness.
func (w *LocalWitness) CosignContext(ctx context.Context, body []byte, deadlineTick uint64) ([]byte, *Error) {
	if w == nil || len(w.priv) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "local witness")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, errCode(ErrWitnessTimeout, "witness context canceled")
	}
	if w.tick != nil && w.tick.NowTick() > deadlineTick {
		return nil, errCode(ErrWitnessTimeout, "witness deadline exceeded")
	}
	return EncodeCheckpointCOSESign1(body, EmitAlg, w.priv)
}

type CheckpointCoordinatorConfig struct {
	Log                 *ReceiptLog
	LogSigner           ed25519.PrivateKey
	Witnesses           []CheckpointWitness
	WitnessPubs         []ed25519.PublicKey
	MaxIntervalTicks    uint64
	MaxEntries          uint64
	WitnessTimeoutTicks uint64
	Quorum              int
}

type CheckpointCoordinatorStats struct {
	Attempts       uint64
	Checkpoints    uint64
	QuorumFailures uint64
	BlockedDenials uint64
	Timeouts       uint64
	LastTreeSize   uint64
	EntriesSince   uint64
	Blocked        bool
}

type CheckpointCoordinator struct {
	mu                 sync.Mutex
	cpMu               sync.Mutex // serializes checkpoint attempts
	log                *ReceiptLog
	logSigner          ed25519.PrivateKey
	logPub             ed25519.PublicKey
	suite              SuitePolicy
	witnesses          []CheckpointWitness
	pubs               []ed25519.PublicKey
	maxInterval        uint64
	maxEntries         uint64
	timeout            uint64
	quorum             int
	entriesSince       uint64
	windowStartTick    uint64
	blocked            bool
	lastBody           []byte
	lastCheckpointSize uint64
	stats              CheckpointCoordinatorStats
}

func NewCheckpointCoordinator(cfg CheckpointCoordinatorConfig) (*CheckpointCoordinator, *Error) {
	if cfg.Log == nil {
		return nil, errCode(ErrInvalidArgument, "coordinator requires receipt log")
	}
	if len(cfg.LogSigner) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "coordinator requires log signer")
	}
	derivedPub, ok := cfg.LogSigner.Public().(ed25519.PublicKey)
	if !ok || !bytesEqual(derivedPub, cfg.Log.cfg.LogPub) {
		return nil, errCode(ErrInvalidArgument, "coordinator log signer mismatch")
	}
	if len(cfg.Witnesses) != len(cfg.WitnessPubs) || len(cfg.Witnesses) < 2 || len(cfg.Witnesses) > CheckpointMaxWitnesses {
		return nil, errCode(ErrInvalidArgument, "coordinator witness configuration")
	}
	if len(cfg.Log.cfg.WitnessPubs) != len(cfg.WitnessPubs) {
		return nil, errCode(ErrInvalidArgument, "coordinator witness registry mismatch")
	}
	pubs := make([]ed25519.PublicKey, len(cfg.WitnessPubs))
	for i, p := range cfg.WitnessPubs {
		if len(p) != ed25519.PublicKeySize {
			return nil, errCode(ErrInvalidArgument, "coordinator witness key size")
		}
		if !bytesEqual(p, cfg.Log.cfg.WitnessPubs[i]) {
			return nil, errCode(ErrInvalidArgument, "coordinator witness key registry mismatch")
		}
		for j := 0; j < i; j++ {
			if bytesEqual(p, pubs[j]) {
				return nil, errCode(ErrInvalidArgument, "coordinator duplicate witness key")
			}
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, p)
		pubs[i] = cp
	}
	if cfg.MaxIntervalTicks == 0 {
		cfg.MaxIntervalTicks = CheckpointMaxIntervalTicks
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = CheckpointMaxEntries
	}
	if cfg.WitnessTimeoutTicks == 0 {
		cfg.WitnessTimeoutTicks = CheckpointWitnessTimeout
	}
	if cfg.Quorum == 0 {
		cfg.Quorum = CheckpointDefaultQuorum
	}
	if cfg.MaxIntervalTicks < 1 || cfg.MaxIntervalTicks > CheckpointMaxIntervalTicks {
		return nil, errCode(ErrInvalidArgument, "coordinator interval bound")
	}
	if cfg.MaxEntries < 1 || cfg.MaxEntries > CheckpointMaxEntries {
		return nil, errCode(ErrInvalidArgument, "coordinator entries bound")
	}
	if cfg.WitnessTimeoutTicks < 1 || cfg.WitnessTimeoutTicks > CheckpointWitnessTimeout {
		return nil, errCode(ErrInvalidArgument, "coordinator witness timeout bound")
	}
	if cfg.Quorum < 2 || cfg.Quorum > len(cfg.Witnesses) {
		return nil, errCode(ErrInvalidArgument, "coordinator quorum bound")
	}
	witnesses := make([]CheckpointWitness, len(cfg.Witnesses))
	copy(witnesses, cfg.Witnesses)
	c := &CheckpointCoordinator{
		log:         cfg.Log,
		logSigner:   cfg.LogSigner,
		logPub:      cfg.Log.cfg.LogPub,
		suite:       cfg.Log.cfg.Suite,
		witnesses:   witnesses,
		pubs:        pubs,
		maxInterval: cfg.MaxIntervalTicks,
		maxEntries:  cfg.MaxEntries,
		timeout:     cfg.WitnessTimeoutTicks,
		quorum:      cfg.Quorum,
	}
	if body, _, err := cfg.Log.LastCheckpoint(); err == nil {
		decoded, derr := DecodeCheckpointBody(body)
		if derr == nil {
			c.lastBody = body
			c.lastCheckpointSize = decoded.TreeSize
		}
	}
	if size := cfg.Log.Size(); size > c.lastCheckpointSize {
		c.entriesSince = size - c.lastCheckpointSize
	}
	return c, nil
}

func (c *CheckpointCoordinator) dueLocked(nowTick uint64) bool {
	if c.entriesSince == 0 {
		return false
	}
	if c.entriesSince >= c.maxEntries {
		return true
	}
	if c.windowStartTick == 0 {
		// Entries predate this coordinator (for example after a restart) and
		// the window start tick is unknown; fail closed and treat the
		// checkpoint as due rather than letting the window drift forever.
		return true
	}
	if nowTick < c.windowStartTick {
		return true
	}
	if nowTick-c.windowStartTick >= c.maxInterval {
		return true
	}
	return false
}

// Due reports whether a checkpoint is due by entry count or tick window.
func (c *CheckpointCoordinator) Due(nowTick uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dueLocked(nowTick)
}

// NotifyAppend records a committed receipt entry for checkpoint scheduling.
func (c *CheckpointCoordinator) NotifyAppend(nowTick uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entriesSince == 0 || c.windowStartTick == 0 {
		c.windowStartTick = nowTick
	}
	c.entriesSince++
}

// BeforeMutation denies mutation admission when a checkpoint is due or the
// coordinator is blocked waiting for witness quorum.
func (c *CheckpointCoordinator) BeforeMutation(nowTick uint64) *Error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.blocked {
		c.stats.BlockedDenials++
		return errCode(ErrCheckpointNoQuorum, "checkpoint coordinator blocked")
	}
	if c.dueLocked(nowTick) {
		c.stats.BlockedDenials++
		return errCode(ErrCheckpointNoQuorum, "checkpoint due before mutation")
	}
	return nil
}

// MaybeCheckpoint attempts a 2-of-3 witness checkpoint when due or blocked.
// The state mutex is released across witness RPCs; each call is bounded by
// WitnessTimeoutTicks and context cancellation (SPEC-007 §3.8).
func (c *CheckpointCoordinator) MaybeCheckpoint(nowTick uint64) ([]byte, *Error) {
	c.cpMu.Lock()
	defer c.cpMu.Unlock()

	c.mu.Lock()
	if !c.blocked && !c.dueLocked(nowTick) {
		c.mu.Unlock()
		return nil, nil
	}
	if c.log.Size() == 0 {
		c.blocked = true
		c.mu.Unlock()
		return nil, errCode(ErrCheckpointInvalid, "cannot checkpoint empty log")
	}
	if c.log.Size() <= c.lastCheckpointSize {
		c.blocked = true
		c.stats.QuorumFailures++
		c.mu.Unlock()
		return nil, errCode(ErrCheckpointNoQuorum, "no new entries since checkpoint")
	}
	c.stats.Attempts++
	treeSize := c.log.Size()
	root := c.log.Root()
	var prev [32]byte
	if c.lastBody != nil {
		prev = CheckpointHash(c.lastBody)
	}
	witnesses := c.witnesses
	pubs := c.pubs
	timeout := c.timeout
	quorum := c.quorum
	suite := c.suite
	logPub := c.logPub
	logSigner := c.logSigner
	c.mu.Unlock()

	body, err := EncodeCheckpointBody(&CheckpointBody{
		TreeSize:           treeSize,
		RootHash:           root,
		LogTimestamp:       nowTick,
		PrevCheckpointHash: prev,
		Epoch:              c.log.CurrentEpoch(),
	})
	if err != nil {
		c.failBlocked()
		return nil, err
	}
	logSig, err := EncodeCheckpointCOSESign1(body, EmitAlg, logSigner)
	if err != nil {
		c.failBlocked()
		return nil, err
	}
	deadline := nowTick + timeout
	if deadline < nowTick {
		deadline = ^uint64(0)
	}
	type witnessResult struct {
		sig []byte
		err *Error
	}
	resCh := make([]chan witnessResult, len(witnesses))
	for i := range witnesses {
		resCh[i] = make(chan witnessResult, 1)
		w := witnesses[i]
		if w == nil {
			resCh[i] <- witnessResult{err: errCode(ErrInvalidArgument, "nil witness")}
			continue
		}
		go func(ch chan witnessResult, w CheckpointWitness) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Millisecond)
			defer cancel()
			if cw, ok := w.(ContextWitness); ok {
				sig, werr := cw.CosignContext(ctx, body, deadline)
				ch <- witnessResult{sig: sig, err: werr}
				return
			}
			done := make(chan witnessResult, 1)
			go func() {
				sig, werr := w.Cosign(body, deadline)
				done <- witnessResult{sig: sig, err: werr}
			}()
			select {
			case r := <-done:
				ch <- r
			case <-ctx.Done():
				ch <- witnessResult{err: errCode(ErrWitnessTimeout, "witness timeout")}
			}
		}(resCh[i], w)
	}
	validSigs := make([][]byte, 0, len(witnesses))
	sawTimeout := false
	for i := range witnesses {
		r := <-resCh[i]
		if r.err != nil {
			if r.err.Code == ErrWitnessTimeout {
				sawTimeout = true
			}
			continue
		}
		if VerifyCheckpointCOSESign1(r.sig, body, pubs[i], suite) != nil {
			continue
		}
		validSigs = append(validSigs, r.sig)
	}
	if len(validSigs) < quorum {
		c.mu.Lock()
		c.blocked = true
		c.stats.QuorumFailures++
		if sawTimeout {
			c.stats.Timeouts++
		}
		c.mu.Unlock()
		if sawTimeout {
			return nil, errCode(ErrWitnessTimeout, "witness quorum timed out")
		}
		return nil, errCode(ErrCheckpointNoQuorum, "witness quorum not reached")
	}
	bundle, err := EncodeCheckpointBundle(logSig, validSigs)
	if err != nil {
		c.failBlocked()
		return nil, err
	}
	if err := VerifyCheckpointBundleQuorum(bundle, body, logPub, pubs, quorum, suite); err != nil {
		c.failBlocked()
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.log.Size() != treeSize {
		// The log advanced while witnesses were signing; abort and retry on the
		// next call rather than installing a stale checkpoint.
		return nil, nil
	}
	if err := c.log.InstallCheckpoint(body, bundle); err != nil {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, err
	}
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)
	c.lastBody = bodyCopy
	c.lastCheckpointSize = treeSize
	c.entriesSince = 0
	c.windowStartTick = 0
	c.blocked = false
	c.stats.Checkpoints++
	c.stats.LastTreeSize = treeSize
	out := make([]byte, len(bundle))
	copy(out, bundle)
	return out, nil
}

// UpdateWitnesses activates a rotated witness set and quorum after the
// receipt log has committed the corresponding EPOCH_CONFIG_CHANGE entry.
// Historical checkpoints remain verifiable through the log's epoch table.
func (c *CheckpointCoordinator) UpdateWitnesses(witnesses []CheckpointWitness, pubs []ed25519.PublicKey, quorum int) *Error {
	if len(witnesses) != len(pubs) || len(witnesses) < 2 || len(witnesses) > CheckpointMaxWitnesses {
		return errCode(ErrInvalidArgument, "coordinator witness configuration")
	}
	if quorum < 2 || quorum > len(witnesses) {
		return errCode(ErrInvalidArgument, "coordinator quorum bound")
	}
	c.cpMu.Lock()
	defer c.cpMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entriesSince != 0 {
		return errCode(ErrCheckpointNoQuorum, "checkpoint required before witness rotation")
	}
	nextPubs := make([]ed25519.PublicKey, len(pubs))
	for i, p := range pubs {
		if len(p) != ed25519.PublicKeySize {
			return errCode(ErrInvalidArgument, "coordinator witness key size")
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, p)
		nextPubs[i] = cp
	}
	nextWitnesses := make([]CheckpointWitness, len(witnesses))
	copy(nextWitnesses, witnesses)
	c.witnesses = nextWitnesses
	c.pubs = nextPubs
	c.quorum = quorum
	return nil
}

func (c *CheckpointCoordinator) failBlocked() {
	c.mu.Lock()
	c.blocked = true
	c.stats.QuorumFailures++
	c.mu.Unlock()
}

func (c *CheckpointCoordinator) Stats() CheckpointCoordinatorStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.EntriesSince = c.entriesSince
	s.Blocked = c.blocked
	return s
}

func (c *CheckpointCoordinator) Blocked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.blocked
}

func (c *CheckpointCoordinator) EntriesSince() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entriesSince
}
