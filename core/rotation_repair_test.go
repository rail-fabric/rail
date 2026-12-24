// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func appendN(t *testing.T, l *ReceiptLog, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		seq := l.NextSequence()
		if _, err := l.AppendDurable(testEntry(seq, l.LastLeafHash(), seq, byte(seq))); err != nil {
			t.Fatalf("append %d: %v", seq, err)
		}
	}
}

func TestWitnessRotationAndHistoricalVerification(t *testing.T) {
	l, _, oldPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 1000})
	oldPubs := make([]ed25519.PublicKey, len(oldPrivs))
	for i, k := range oldPrivs {
		oldPubs[i] = k.Public().(ed25519.PublicKey)
	}
	appendN(t, l, 3)
	bundle1, err := l.Checkpoint(1000)
	if err != nil {
		t.Fatalf("checkpoint 1: %v", err)
	}
	body1, _, lerr := l.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	dec1, derr := DecodeCheckpointBody(body1)
	if derr != nil || dec1.Epoch != 1 || dec1.TreeSize != 3 {
		t.Fatalf("checkpoint 1 body: %+v err=%v", dec1, derr)
	}
	if l.CurrentEpoch() != 1 || len(l.Epochs()) != 1 {
		t.Fatal("initial epoch state")
	}

	newPrivs, newPubs := testKeys(0x91, 3)
	seq, rerr := l.RotateWitnesses(newPubs, newPrivs, 3, 1100)
	if rerr != nil {
		t.Fatalf("rotate: %v", rerr)
	}
	if seq != 4 || l.CurrentEpoch() != 2 {
		t.Fatalf("rotation seq=%d epoch=%d", seq, l.CurrentEpoch())
	}
	raw, gerr := l.Entry(4)
	if gerr != nil {
		t.Fatal(gerr)
	}
	entry, derr := DecodeReceiptEntry(raw)
	if derr != nil {
		t.Fatal(derr)
	}
	if entry.OutcomeCode != OutcomeConfigChange || entry.FencingToken != 2 || entry.AuthorityEpoch != 1 {
		t.Fatalf("config change entry: %+v", entry)
	}
	epochs := l.Epochs()
	if len(epochs) != 2 || epochs[1].Epoch != 2 || epochs[1].Quorum != 3 || epochs[1].StartSeq != 4 {
		t.Fatalf("epochs: %+v", epochs)
	}
	if epochs[0].ConfigHash == epochs[1].ConfigHash {
		t.Fatal("epoch config hashes equal")
	}
	appendN(t, l, 2)
	bundle2, err := l.Checkpoint(1200)
	if err != nil {
		t.Fatalf("checkpoint 2: %v", err)
	}
	body2, _, lerr := l.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	dec2, derr := DecodeCheckpointBody(body2)
	if derr != nil || dec2.Epoch != 2 || dec2.TreeSize != 6 || dec2.PrevCheckpointHash != CheckpointHash(body1) {
		t.Fatalf("checkpoint 2 body: %+v err=%v", dec2, derr)
	}
	if len(bundle1) == 0 || len(bundle2) == 0 {
		t.Fatal("empty bundles")
	}
	// New checkpoint verifies under the epoch table.
	if err := l.VerifyCheckpointBundleAt(bundle2, body2); err != nil {
		t.Fatalf("verify epoch 2 bundle: %v", err)
	}
	// Historical epoch 1 checkpoint still verifies offline.
	if err := l.VerifyCheckpointBundleAt(bundle1, body1); err != nil {
		t.Fatalf("verify historical epoch 1 bundle: %v", err)
	}
	if err := VerifyCheckpointBundleQuorum(bundle1, body1, l.cfg.LogPub, oldPubs, 2, DefaultSuitePolicy()); err != nil {
		t.Fatalf("standalone epoch 1 verify: %v", err)
	}
	// Epoch 2 checkpoint fails under epoch 1 keys and vice versa.
	if err := VerifyCheckpointBundleQuorum(bundle2, body2, l.cfg.LogPub, oldPubs, 2, DefaultSuitePolicy()); err == nil {
		t.Fatal("epoch 2 checkpoint accepted with old witness keys")
	}
	if err := VerifyCheckpointBundleQuorum(bundle1, body1, l.cfg.LogPub, newPubs, 2, DefaultSuitePolicy()); err == nil {
		t.Fatal("epoch 1 checkpoint accepted with new witness keys")
	}
	// Body epoch tamper is rejected by the epoch table.
	badBody := append([]byte(nil), body2...)
	// Epoch 2 is encoded in the 6th array element (last byte for small values).
	badBody[len(badBody)-1] = 1
	if err := l.VerifyCheckpointBundleAt(bundle2, badBody); err == nil {
		t.Fatal("tampered epoch body accepted")
	}
	// Quorum threshold change: 2-of-3 epoch-3 config.
	newPrivs3, newPubs3 := testKeys(0xA1, 3)
	appendN(t, l, 1)
	if _, err := l.RotateWitnesses(newPubs3, newPrivs3, 2, 1300); err != nil {
		t.Fatalf("rotate 3: %v", err)
	}
	if l.CurrentEpoch() != 3 {
		t.Fatalf("epoch %d", l.CurrentEpoch())
	}
	appendN(t, l, 1)
	// Build a checkpoint body at epoch 3 and a 2-of-3 witness bundle manually.
	root := l.Root()
	body3, berr := EncodeCheckpointBody(&CheckpointBody{
		TreeSize: l.Size(), RootHash: root, LogTimestamp: 1400,
		PrevCheckpointHash: CheckpointHash(body2), Epoch: 3,
	})
	if berr != nil {
		t.Fatal(berr)
	}
	bundle3, bberr := BuildCheckpointBundle(body3, EmitAlg, l.cfg.LogSigner, newPrivs3[:2])
	if bberr != nil {
		t.Fatal(bberr)
	}
	if err := l.InstallCheckpoint(body3, bundle3); err != nil {
		t.Fatalf("install 2-of-3 epoch 3: %v", err)
	}
	if err := VerifyCheckpointBundleQuorum(bundle3, body3, l.cfg.LogPub, newPubs3, 2, DefaultSuitePolicy()); err != nil {
		t.Fatalf("2-of-3 verify: %v", err)
	}
	if err := VerifyCheckpointBundleQuorum(bundle3, body3, l.cfg.LogPub, newPubs3, 3, DefaultSuitePolicy()); err == nil {
		t.Fatal("2 signatures accepted for quorum 3")
	}
	// Rotation validation failures.
	if _, err := l.RotateWitnesses(newPubs3[:1], newPrivs3[:1], 1, 1500); err == nil {
		t.Fatal("single witness rotation accepted")
	}
	if _, err := l.RotateWitnesses(newPubs3, nil, 2, 1500); err == nil {
		t.Fatal("local rotation without signers accepted")
	}
	if _, err := l.RotateWitnesses(newPubs3, newPrivs3, 4, 1500); err == nil {
		t.Fatal("quorum > witnesses accepted")
	}
	dup := []ed25519.PublicKey{newPubs3[0], newPubs3[0], newPubs3[1]}
	dupPrivs := []ed25519.PrivateKey{newPrivs3[0], newPrivs3[0], newPrivs3[1]}
	if _, err := l.RotateWitnesses(dup, dupPrivs, 2, 1500); err == nil {
		t.Fatal("duplicate witness rotation accepted")
	}
	mismatch := []ed25519.PrivateKey{newPrivs3[1], newPrivs3[0], newPrivs3[2]}
	if _, err := l.RotateWitnesses(newPubs3, mismatch, 2, 1500); err == nil {
		t.Fatal("mismatched signer rotation accepted")
	}
	if _, err := l.RotateWitnesses(newPubs3, newPrivs3[:2], 2, 1500); err == nil {
		t.Fatal("short signer rotation accepted")
	}
}

func TestCoordinatorUpdateWitnessesAfterRotation(t *testing.T) {
	l, _, wPrivs := newTestLog(t, ReceiptLogConfig{CheckpointEntries: 64})
	logPrivs, _ := testKeys(31, 1)
	_, wPubs := testKeys(71, 3)
	now := uint64(1000)
	tick := FuncTick(func() uint64 { return now })
	witnesses := cpWitnesses(t, wPrivs, tick)
	c, err := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: l, LogSigner: logPrivs[0], Witnesses: witnesses, WitnessPubs: wPubs, MaxEntries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	cpAppend(t, l, 3)
	for i := 0; i < 3; i++ {
		c.NotifyAppend(now)
	}
	if b, err := c.MaybeCheckpoint(1000); err != nil || len(b) == 0 {
		t.Fatalf("checkpoint epoch 1: %v", err)
	}
	newPrivs, newPubs := testKeys(0xB1, 3)
	if _, err := l.RotateWitnesses(newPubs, newPrivs, 2, 1100); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	newWitnesses := cpWitnesses(t, newPrivs, tick)
	if err := c.UpdateWitnesses(newWitnesses, newPubs, 2); err != nil {
		t.Fatalf("update witnesses: %v", err)
	}
	// UpdateWitnesses rejects invalid configurations.
	if err := c.UpdateWitnesses(newWitnesses[:1], newPubs[:1], 2); err == nil {
		t.Fatal("short witness update accepted")
	}
	if err := c.UpdateWitnesses(newWitnesses, newPubs, 4); err == nil {
		t.Fatal("bad quorum update accepted")
	}
	cpAppend(t, l, 2)
	c.NotifyAppend(1100)
	c.NotifyAppend(1100)
	bundle, cerr := c.MaybeCheckpoint(1200)
	if cerr != nil || len(bundle) == 0 {
		t.Fatalf("checkpoint epoch 2: %v", cerr)
	}
	body, _, lerr := l.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	dec, derr := DecodeCheckpointBody(body)
	if derr != nil || dec.Epoch != 2 {
		t.Fatalf("epoch 2 checkpoint: %+v err=%v", dec, derr)
	}
	if err := l.VerifyCheckpointBundleAt(bundle, body); err != nil {
		t.Fatalf("verify epoch 2 coordinator checkpoint: %v", err)
	}
}

func TestRepairWALCorruptedMidLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.wal")
	wal, _, err := OpenWAL(path, WALOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{
		testWALPayload(1, 40),
		testWALPayload(2, 40),
		testWALPayload(3, 40),
		testWALPayload(4, 40),
	}
	for _, p := range payloads {
		if aerr := wal.Append(p); aerr != nil {
			t.Fatal(aerr)
		}
	}
	if cerr := wal.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatal(rerr)
	}
	// Corrupt a byte inside record 3's payload (records 1 and 2 stay valid).
	frameLen := WALFrameHeaderSize + len(payloads[0]) + WALFrameTrailerSize
	corruptAt := 2*frameLen + WALFrameHeaderSize + 5
	raw[corruptAt] ^= 0x01
	// Append a torn tail as well.
	raw = append(raw, 0x52, 0x41, 0x49, 0x4c, 0x00, 0x01)
	if werr := os.WriteFile(path, raw, 0600); werr != nil {
		t.Fatal(werr)
	}
	quarantine := filepath.Join(dir, "quarantine.bin")
	rep, perr := RepairWAL(path, quarantine)
	if perr != nil {
		t.Fatalf("repair: %v", perr)
	}
	if !rep.Repaired || rep.ValidEntries != 2 || rep.ValidBytes != int64(2*frameLen) {
		t.Fatalf("repair report: %+v", rep)
	}
	if rep.RemovedBytes != int64(len(raw)-2*frameLen) || rep.QuarantineLen != rep.RemovedBytes {
		t.Fatalf("removed/quarantine lengths: %+v", rep)
	}
	wantSuffix := raw[2*frameLen:]
	if rep.QuarantineSHA != sha256.Sum256(wantSuffix) || rep.WALRepairDigest() != hexString(rep.QuarantineSHA[:]) {
		t.Fatal("quarantine digest mismatch")
	}
	qdata, qerr := os.ReadFile(quarantine)
	if qerr != nil || !bytes.Equal(qdata, wantSuffix) {
		t.Fatalf("quarantine contents mismatch: err=%v", qerr)
	}
	// Repaired WAL opens cleanly with the valid prefix.
	wal2, rec, oerr := OpenWAL(path, WALOptions{})
	if oerr != nil {
		t.Fatalf("reopen repaired wal: %v", oerr)
	}
	if rec.Entries != 2 || rec.TornTailBytes != 0 {
		t.Fatalf("reopen report: %+v", rec)
	}
	records, _, rrerr := wal2.ReadRecords()
	if rrerr != nil || len(records) != 2 || !bytes.Equal(records[0].Payload, payloads[0]) || !bytes.Equal(records[1].Payload, payloads[1]) {
		t.Fatalf("repaired records: n=%d err=%v", len(records), rrerr)
	}
	if cerr := wal2.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	// Idempotent on the repaired WAL.
	rep2, perr2 := RepairWAL(path, quarantine)
	if perr2 != nil || rep2.Repaired || rep2.ValidEntries != 2 || rep2.RemovedBytes != 0 {
		t.Fatalf("second repair: %+v err=%v", rep2, perr2)
	}
	// Quarantine optional: digest still reported without a quarantine path.
	// Rebuild corruption on a copy.
	path2 := filepath.Join(dir, "receipts2.wal")
	raw2 := append([]byte(nil), raw[:2*frameLen+frameLen/2]...)
	if werr := os.WriteFile(path2, raw2, 0600); werr != nil {
		t.Fatal(werr)
	}
	rep3, perr3 := RepairWAL(path2, "")
	if perr3 != nil || !rep3.Repaired || rep3.ValidEntries != 2 || rep3.QuarantinePath != "" || rep3.QuarantineSHA == ([32]byte{}) {
		t.Fatalf("no-quarantine repair: %+v err=%v", rep3, perr3)
	}
	// Error paths.
	if _, err := RepairWAL("", ""); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("empty path: %v", err)
	}
	if _, err := RepairWAL(filepath.Join(dir, "missing.wal"), ""); err == nil || err.Code != ErrWALIOError {
		t.Fatalf("missing wal: %v", err)
	}
	// Clean WAL is a no-op.
	path3 := filepath.Join(dir, "clean.wal")
	w3, _, oerr3 := OpenWAL(path3, WALOptions{})
	if oerr3 != nil {
		t.Fatal(oerr3)
	}
	if aerr := w3.Append(testWALPayload(9, 16)); aerr != nil {
		t.Fatal(aerr)
	}
	if cerr := w3.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	rep4, perr4 := RepairWAL(path3, "")
	if perr4 != nil || rep4.Repaired || rep4.ValidEntries != 1 {
		t.Fatalf("clean repair: %+v err=%v", rep4, perr4)
	}
}

func hexString(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0f]
	}
	return string(out)
}
