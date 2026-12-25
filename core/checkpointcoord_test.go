// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"sync"
	"testing"
)

type scriptedWitness struct {
	fn           func(body []byte, deadline uint64) ([]byte, *Error)
	mu           sync.Mutex
	lastDeadline uint64
	called       chan struct{}
	calledOnce   sync.Once
}

func (w *scriptedWitness) Cosign(body []byte, deadlineTick uint64) ([]byte, *Error) {
	w.mu.Lock()
	w.lastDeadline = deadlineTick
	w.mu.Unlock()
	if w.called != nil {
		w.calledOnce.Do(func() { close(w.called) })
	}
	return w.fn(body, deadlineTick)
}

func (w *scriptedWitness) deadline() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastDeadline
}

func (w *scriptedWitness) waitDeadline() uint64 {
	if w.called != nil {
		<-w.called
	}
	return w.deadline()
}

func cpWitnesses(t *testing.T, wPrivs []ed25519.PrivateKey, tick TickSource) []CheckpointWitness {
	t.Helper()
	out := make([]CheckpointWitness, len(wPrivs))
	for i, priv := range wPrivs {
		lw, err := NewLocalWitness(priv, tick)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = lw
	}
	return out
}

func cpAppend(t *testing.T, l *ReceiptLog, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		seq := l.NextSequence()
		e := testEntry(seq, l.LastLeafHash(), seq, byte(seq))
		if _, err := l.AppendDurable(e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointCoordinatorConfigValidation(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	goodW := cpWitnesses(t, wPrivs, nil)

	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("nil log accepted")
	}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, Witnesses: goodW, WitnessPubs: wPubs}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("missing signer accepted")
	}
	otherPriv := testPriv(0x77)
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: otherPriv, Witnesses: goodW, WitnessPubs: wPubs}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("mismatched signer accepted")
	}
	base := CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW, WitnessPubs: wPubs}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW[:1], WitnessPubs: wPubs[:1]}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("one witness accepted")
	}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: append(append([]CheckpointWitness{}, goodW...), goodW[0]), WitnessPubs: append(append([]ed25519.PublicKey{}, wPubs...), wPubs[0])}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("four witnesses accepted")
	}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW, WitnessPubs: wPubs[:2]}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("witness/pub count mismatch accepted")
	}
	dupPubs := []ed25519.PublicKey{wPubs[0], wPubs[1], wPubs[1]}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW, WitnessPubs: dupPubs}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("duplicate witness keys accepted")
	}
	badPub := append([]ed25519.PublicKey{}, wPubs...)
	badPub[2] = testPriv(0x78).Public().(ed25519.PublicKey)
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW, WitnessPubs: badPub}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("unregistered witness key accepted")
	}
	shortPub := append([]ed25519.PublicKey{}, wPubs...)
	shortPub[2] = ed25519.PublicKey{1, 2, 3}
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l, LogSigner: logPrivs[0], Witnesses: goodW, WitnessPubs: shortPub}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("short witness key accepted")
	}
	for _, mutate := range []func(*CheckpointCoordinatorConfig){
		func(c *CheckpointCoordinatorConfig) { c.MaxIntervalTicks = CheckpointMaxIntervalTicks + 1 },
		func(c *CheckpointCoordinatorConfig) { c.MaxEntries = CheckpointMaxEntries + 1 },
		func(c *CheckpointCoordinatorConfig) { c.WitnessTimeoutTicks = CheckpointWitnessTimeout + 1 },
		func(c *CheckpointCoordinatorConfig) { c.Quorum = 1 },
		func(c *CheckpointCoordinatorConfig) { c.Quorum = 4 },
	} {
		cfg := base
		mutate(&cfg)
		if _, err := NewCheckpointCoordinator(cfg); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad coordinator config accepted: %+v", cfg)
		}
	}
	c, err := NewCheckpointCoordinator(base)
	if err != nil {
		t.Fatal(err)
	}
	if c.maxInterval != CheckpointMaxIntervalTicks || c.maxEntries != CheckpointMaxEntries ||
		c.timeout != CheckpointWitnessTimeout || c.quorum != CheckpointDefaultQuorum {
		t.Fatalf("defaults not applied: %+v", c)
	}
	// Nil witness slots are allowed; quorum still enforced.
	l2, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64, WitnessPubs: wPubs[:2]})
	if _, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{Log: l2, LogSigner: logPrivs[0], Witnesses: []CheckpointWitness{goodW[0], nil}, WitnessPubs: wPubs[:2]}); err != nil {
		t.Fatalf("nil witness slot: %v", err)
	}
}

func TestCheckpointCoordinatorScheduleAndQuorum(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	// Only two of three witnesses are available; quorum is two.
	ws := []CheckpointWitness{cpWitnesses(t, wPrivs[:1], nil)[0], cpWitnesses(t, wPrivs[1:2], nil)[0], nil}
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0], Witnesses: ws, WitnessPubs: wPubs, MaxEntries: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Due(1000) {
		t.Fatal("due with no entries")
	}
	if bundle, merr := c.MaybeCheckpoint(1000); bundle != nil || merr != nil {
		t.Fatalf("checkpoint attempted while idle: %v", merr)
	}
	cpAppend(t, l, 3)
	for i := 0; i < 3; i++ {
		c.NotifyAppend(1000)
	}
	if c.Due(1000) {
		t.Fatal("due before entry threshold")
	}
	if err := c.BeforeMutation(1000); err != nil {
		t.Fatalf("mutation denied before due: %v", err)
	}
	cpAppend(t, l, 1)
	c.NotifyAppend(1000)
	if !c.Due(1000) || c.EntriesSince() != 4 {
		t.Fatalf("not due at threshold: entries=%d", c.EntriesSince())
	}
	if err := c.BeforeMutation(1000); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("due mutation not denied: %v", err)
	}
	bundle, merr := c.MaybeCheckpoint(1000)
	if merr != nil {
		t.Fatal(merr)
	}
	if len(bundle) == 0 {
		t.Fatal("empty checkpoint bundle")
	}
	body, installed, lerr := l.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	if string(installed) != string(bundle) {
		t.Fatal("installed bundle mismatch")
	}
	decoded, derr := DecodeCheckpointBody(body)
	if derr != nil {
		t.Fatal(derr)
	}
	if decoded.TreeSize != 4 || decoded.RootHash != l.Root() || decoded.LogTimestamp != 1000 || decoded.PrevCheckpointHash != ([32]byte{}) {
		t.Fatalf("checkpoint body: %+v", decoded)
	}
	if verr := VerifyCheckpointBundle(bundle, body, l.cfg.LogPub, wPubs, l.cfg.Suite); verr != nil {
		t.Fatalf("bundle verify: %v", verr)
	}
	if c.EntriesSince() != 0 || c.Blocked() {
		t.Fatalf("coordinator not reset: entries=%d blocked=%v", c.EntriesSince(), c.Blocked())
	}
	if err := c.BeforeMutation(1000); err != nil {
		t.Fatalf("mutation denied after checkpoint: %v", err)
	}
	st := c.Stats()
	if st.Checkpoints != 1 || st.Attempts != 1 || st.LastTreeSize != 4 || st.QuorumFailures != 0 || st.BlockedDenials != 1 {
		t.Fatalf("stats: %+v", st)
	}
	// Second checkpoint chains to the first by previous checkpoint hash.
	cpAppend(t, l, 4)
	for i := 0; i < 4; i++ {
		c.NotifyAppend(2000)
	}
	bundle2, merr2 := c.MaybeCheckpoint(2000)
	if merr2 != nil {
		t.Fatal(merr2)
	}
	body2, _, _ := l.LastCheckpoint()
	decoded2, derr2 := DecodeCheckpointBody(body2)
	if derr2 != nil {
		t.Fatal(derr2)
	}
	if decoded2.TreeSize != 8 || decoded2.PrevCheckpointHash != CheckpointHash(body) {
		t.Fatalf("checkpoint chain: %+v", decoded2)
	}
	if len(bundle2) == 0 || VerifyCheckpointBundle(bundle2, body2, l.cfg.LogPub, wPubs, l.cfg.Suite) != nil {
		t.Fatal("second bundle invalid")
	}
	// A fresh coordinator constructed over the same log resumes from the
	// installed checkpoint without re-checkpointing old entries.
	c2, err2 := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0], Witnesses: ws, WitnessPubs: wPubs, MaxEntries: 4,
	})
	if err2 != nil {
		t.Fatal(err2)
	}
	if c2.EntriesSince() != 0 || c2.Due(3000) {
		t.Fatalf("resumed coordinator state: entries=%d", c2.EntriesSince())
	}
}

func TestCheckpointCoordinatorWindowSchedule(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	ws := cpWitnesses(t, wPrivs, nil)
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0], Witnesses: ws, WitnessPubs: wPubs,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l, 1)
	c.NotifyAppend(5000)
	if c.Due(5999) {
		t.Fatal("due before interval window")
	}
	if c.Due(6000) != true {
		t.Fatal("not due at interval window")
	}
	if _, merr := c.MaybeCheckpoint(6000); merr != nil {
		t.Fatal(merr)
	}
	body, _, _ := l.LastCheckpoint()
	dec, _ := DecodeCheckpointBody(body)
	if dec.TreeSize != 1 || dec.LogTimestamp != 6000 {
		t.Fatalf("window checkpoint: %+v", dec)
	}
	// Clock regression treats the window as due.
	cpAppend(t, l, 1)
	c.NotifyAppend(7000)
	if !c.Due(6500) {
		t.Fatal("clock regression not treated as due")
	}
}

func TestCheckpointCoordinatorQuorumFailuresAndRecovery(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	good, _ := NewLocalWitness(wPrivs[0], nil)
	timeout := &scriptedWitness{
		fn: func([]byte, uint64) ([]byte, *Error) {
			return nil, errCode(ErrWitnessTimeout, "witness timed out")
		},
		called: make(chan struct{}),
	}
	unavailable := &scriptedWitness{fn: func([]byte, uint64) ([]byte, *Error) {
		return nil, errCode(ErrCustodianDenied, "witness unavailable")
	}}
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0],
		Witnesses:   []CheckpointWitness{good, timeout, unavailable},
		WitnessPubs: wPubs, MaxEntries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l, 1)
	c.NotifyAppend(1000)
	if !c.Due(1000) {
		t.Fatal("not due")
	}
	bundle, merr := c.MaybeCheckpoint(1000)
	if merr == nil || merr.Code != ErrWitnessTimeout {
		t.Fatalf("timeout quorum: %v", merr)
	}
	if bundle != nil {
		t.Fatal("bundle returned on quorum failure")
	}
	if got := timeout.waitDeadline(); got != 1000+CheckpointWitnessTimeout {
		t.Fatalf("deadline %d", got)
	}
	if !c.Blocked() {
		t.Fatal("coordinator not blocked after quorum failure")
	}
	if _, _, lerr := l.LastCheckpoint(); lerr == nil {
		t.Fatal("checkpoint installed despite quorum failure")
	}
	st := c.Stats()
	if st.Attempts != 1 || st.QuorumFailures != 1 || st.Timeouts != 1 || st.Checkpoints != 0 {
		t.Fatalf("stats after timeout: %+v", st)
	}
	// Blocked coordinator denies live mutations.
	if err := c.BeforeMutation(1001); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("blocked mutation not denied: %v", err)
	}
	if err := c.BeforeMutation(1002); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("blocked mutation not denied: %v", err)
	}
	if st := c.Stats(); st.BlockedDenials != 2 {
		t.Fatalf("blocked denials %d", st.BlockedDenials)
	}

	// Witnesses recover; a new entry arrives and the next attempt succeeds.
	recovered := &scriptedWitness{fn: func(body []byte, _ uint64) ([]byte, *Error) {
		return EncodeCheckpointCOSESign1(body, EmitAlg, wPrivs[1])
	}}
	c.mu.Lock()
	c.witnesses[1] = recovered
	c.mu.Unlock()
	cpAppend(t, l, 1)
	c.NotifyAppend(1010)
	bundle, merr = c.MaybeCheckpoint(1010)
	if merr != nil {
		t.Fatalf("recovery checkpoint: %v", merr)
	}
	if c.Blocked() {
		t.Fatal("still blocked after successful checkpoint")
	}
	if err := c.BeforeMutation(1011); err != nil {
		t.Fatalf("mutation denied after recovery: %v", err)
	}
	body, _, _ := l.LastCheckpoint()
	dec, _ := DecodeCheckpointBody(body)
	if dec.TreeSize != 2 {
		t.Fatalf("recovery tree size %d", dec.TreeSize)
	}
	if VerifyCheckpointBundle(bundle, body, l.cfg.LogPub, wPubs, l.cfg.Suite) != nil {
		t.Fatal("recovery bundle invalid")
	}
	st = c.Stats()
	if st.Checkpoints != 1 || st.QuorumFailures != 1 || st.Attempts != 2 {
		t.Fatalf("stats after recovery: %+v", st)
	}
}

func TestCheckpointCoordinatorInvalidAndDuplicateSignatures(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	good, _ := NewLocalWitness(wPrivs[0], nil)
	// Equivocating witness signs a different body.
	equivocator := &scriptedWitness{fn: func(body []byte, _ uint64) ([]byte, *Error) {
		other := append([]byte(nil), body...)
		other[len(other)-1] ^= 0x01
		return EncodeCheckpointCOSESign1(other, EmitAlg, wPrivs[1])
	}}
	unavailable := &scriptedWitness{fn: func([]byte, uint64) ([]byte, *Error) {
		return nil, errCode(ErrCustodianDenied, "witness unavailable")
	}}
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0],
		Witnesses:   []CheckpointWitness{good, equivocator, unavailable},
		WitnessPubs: wPubs, MaxEntries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l, 1)
	c.NotifyAppend(1000)
	if _, merr := c.MaybeCheckpoint(1000); merr == nil || merr.Code != ErrCheckpointNoQuorum {
		t.Fatalf("equivocation counted toward quorum: %v", merr)
	}
	if !c.Blocked() {
		t.Fatal("not blocked after equivocation")
	}

	// Duplicate signature: witness 1 replays witness 0's signature, which does
	// not verify under witness 1's registered key.
	l2, _, _ := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	firstSig := make(chan []byte, 1)
	var firstSigOnce sync.Once
	first := &scriptedWitness{fn: func(body []byte, _ uint64) ([]byte, *Error) {
		sig, serr := EncodeCheckpointCOSESign1(body, EmitAlg, wPrivs[0])
		firstSigOnce.Do(func() { firstSig <- append([]byte(nil), sig...) })
		return sig, serr
	}}
	replayer := &scriptedWitness{fn: func([]byte, uint64) ([]byte, *Error) {
		return <-firstSig, nil
	}}
	c2, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l2, LogSigner: logPrivs[0],
		Witnesses:   []CheckpointWitness{first, replayer, unavailable},
		WitnessPubs: wPubs, MaxEntries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l2, 1)
	c2.NotifyAppend(1000)
	if _, merr := c2.MaybeCheckpoint(1000); merr == nil || merr.Code != ErrCheckpointNoQuorum {
		t.Fatalf("duplicate signature counted toward quorum: %v", merr)
	}

	// LocalWitness enforces its deadline.
	ticks := uint64(5000)
	lw, lwerr := NewLocalWitness(wPrivs[0], FuncTick(func() uint64 { return ticks }))
	if lwerr != nil {
		t.Fatal(lwerr)
	}
	if _, cerr := lw.Cosign([]byte("body"), 4999); cerr == nil || cerr.Code != ErrWitnessTimeout {
		t.Fatalf("local witness deadline: %v", cerr)
	}
	if _, cerr := lw.Cosign([]byte("body"), 5000); cerr != nil {
		t.Fatalf("local witness at deadline: %v", cerr)
	}
	if _, werr := NewLocalWitness([]byte{1, 2, 3}, nil); werr == nil || werr.Code != ErrInvalidArgument {
		t.Fatal("short witness key accepted")
	}
	var nilWitness *LocalWitness
	if _, cerr := nilWitness.Cosign([]byte("body"), 1); cerr == nil || cerr.Code != ErrInvalidArgument {
		t.Fatal("nil witness accepted")
	}
}

func TestCheckpointCoordinatorForkAndRollbackRejection(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	ws := cpWitnesses(t, wPrivs, nil)
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0], Witnesses: ws, WitnessPubs: wPubs, MaxEntries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l, 2)
	c.NotifyAppend(1000)
	c.NotifyAppend(1000)
	firstBundle, merr := c.MaybeCheckpoint(1000)
	if merr != nil {
		t.Fatal(merr)
	}
	firstBody, _, _ := l.LastCheckpoint()
	// Reinstalling the same checkpoint (same size, same root) must be rejected
	// as a rollback/invalid advance.
	if ierr := l.InstallCheckpoint(firstBody, firstBundle); ierr == nil {
		t.Fatal("same-size checkpoint reinstall accepted")
	}
	// A bundle over a body with a conflicting root at the same tree size is a
	// fork and must be rejected.
	forkBody, ferr := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: 2, RootHash: [32]byte{0xde, 0xad}, LogTimestamp: 1001,
		PrevCheckpointHash: CheckpointHash(firstBody),
	})
	if ferr != nil {
		t.Fatal(ferr)
	}
	logSig, lserr := EncodeCheckpointCOSESign1(forkBody, EmitAlg, logPrivs[0])
	if lserr != nil {
		t.Fatal(lserr)
	}
	sigs := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		sig, serr := EncodeCheckpointCOSESign1(forkBody, EmitAlg, wPrivs[i])
		if serr != nil {
			t.Fatal(serr)
		}
		sigs = append(sigs, sig)
	}
	forkBundle, berr := EncodeCheckpointBundle(logSig, sigs)
	if berr != nil {
		t.Fatal(berr)
	}
	if verr := l.InstallCheckpoint(forkBody, forkBundle); verr == nil {
		t.Fatal("fork checkpoint accepted")
	}
	// Rollback to an older tree size is rejected.
	cpAppend(t, l, 2)
	c.NotifyAppend(2000)
	c.NotifyAppend(2000)
	if _, merr := c.MaybeCheckpoint(2000); merr != nil {
		t.Fatal(merr)
	}
	secondBody, _, _ := l.LastCheckpoint()
	dec, _ := DecodeCheckpointBody(secondBody)
	if dec.TreeSize != 4 || dec.PrevCheckpointHash != CheckpointHash(firstBody) {
		t.Fatalf("second checkpoint body: %+v", dec)
	}
	if ierr := l.InstallCheckpoint(firstBody, firstBundle); ierr == nil {
		t.Fatal("rollback checkpoint accepted")
	}
}
