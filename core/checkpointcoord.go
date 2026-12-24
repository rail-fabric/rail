// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"sync"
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
	if w == nil || len(w.priv) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "local witness")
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
	if c.windowStartTick != 0 {
		if nowTick < c.windowStartTick {
			return true
		}
		if nowTick-c.windowStartTick >= c.maxInterval {
			return true
		}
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
// It returns (nil, nil) when no checkpoint is due.
func (c *CheckpointCoordinator) MaybeCheckpoint(nowTick uint64) ([]byte, *Error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.blocked && !c.dueLocked(nowTick) {
		return nil, nil
	}
	if c.log.Size() == 0 {
		c.blocked = true
		return nil, errCode(ErrCheckpointInvalid, "cannot checkpoint empty log")
	}
	if c.log.Size() <= c.lastCheckpointSize {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, errCode(ErrCheckpointNoQuorum, "no new entries since checkpoint")
	}
	c.stats.Attempts++
	treeSize := c.log.Size()
	var prev [32]byte
	if c.lastBody != nil {
		prev = CheckpointHash(c.lastBody)
	}
	body, err := EncodeCheckpointBody(&CheckpointBody{
		TreeSize:           treeSize,
		RootHash:           c.log.Root(),
		LogTimestamp:       nowTick,
		PrevCheckpointHash: prev,
	})
	if err != nil {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, err
	}
	logSig, err := EncodeCheckpointCOSESign1(body, EmitAlg, c.logSigner)
	if err != nil {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, err
	}
	deadline := nowTick + c.timeout
	if deadline < nowTick {
		deadline = ^uint64(0)
	}
	validSigs := make([][]byte, 0, len(c.witnesses))
	sawTimeout := false
	for i, w := range c.witnesses {
		if w == nil {
			continue
		}
		sig, werr := w.Cosign(body, deadline)
		if werr != nil {
			if werr.Code == ErrWitnessTimeout {
				sawTimeout = true
				c.stats.Timeouts++
			}
			continue
		}
		if VerifyCheckpointCOSESign1(sig, body, c.pubs[i], c.suite) != nil {
			continue
		}
		validSigs = append(validSigs, sig)
	}
	if len(validSigs) < c.quorum {
		c.blocked = true
		c.stats.QuorumFailures++
		if sawTimeout {
			return nil, errCode(ErrWitnessTimeout, "witness quorum timed out")
		}
		return nil, errCode(ErrCheckpointNoQuorum, "witness quorum not reached")
	}
	bundle, err := EncodeCheckpointBundle(logSig, validSigs)
	if err != nil {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, err
	}
	if err := VerifyCheckpointBundle(bundle, body, c.logPub, c.pubs, c.suite); err != nil {
		c.blocked = true
		c.stats.QuorumFailures++
		return nil, err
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
