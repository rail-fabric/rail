// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func testWALPayload(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func buildWALImage(t *testing.T, payloads [][]byte) ([][]byte, [][32]byte) {
	t.Helper()
	frames := make([][]byte, 0, len(payloads))
	hashes := make([][32]byte, 0, len(payloads))
	var prev [32]byte
	for i, p := range payloads {
		frame, sum, err := encodeWALFrame(uint64(i+1), prev, p, WALMaxPayload)
		if err != nil {
			t.Fatalf("encode frame %d: %v", i, err)
		}
		frames = append(frames, frame)
		hashes = append(hashes, sum)
		prev = sum
	}
	return frames, hashes
}

func TestWALFrameLayoutAndRoundTrip(t *testing.T) {
	payload := testWALPayload(7, 3)
	frame, sum, err := encodeWALFrame(1, [32]byte{}, payload, WALMaxPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != WALFrameHeaderSize+3+WALFrameTrailerSize {
		t.Fatalf("frame length %d", len(frame))
	}
	if string(frame[0:8]) != WALFrameMagic || frame[8] != WALFrameVersion || frame[9] != WALFrameKindReceipt {
		t.Fatal("frame magic/version/kind")
	}
	if frame[10] != 0 || frame[11] != 0 || frame[60] != 0 || frame[61] != 0 || frame[62] != 0 || frame[63] != 0 {
		t.Fatal("frame flags or reserved nonzero")
	}
	if le32(frame[12:16]) != uint32(len(frame)) || le64(frame[16:24]) != 1 || le32(frame[56:60]) != 3 {
		t.Fatal("frame header fields")
	}
	for i := 24; i < 56; i++ {
		if frame[i] != 0 {
			t.Fatal("genesis prev hash nonzero")
		}
	}
	if !bytes.Equal(frame[64:67], payload) {
		t.Fatal("payload mismatch")
	}
	wantHash := walFrameHash(frame[:64], payload)
	if wantHash != sum || !bytes.Equal(frame[67:99], sum[:]) {
		t.Fatal("frame hash mismatch")
	}
	n, seq, gotPayload, gotHash, derr := DecodeWALFrame(frame, 1, [32]byte{}, WALMaxPayload)
	if derr != nil || n != len(frame) || seq != 1 || !bytes.Equal(gotPayload, payload) || gotHash != sum {
		t.Fatalf("decode mismatch: n=%d seq=%d err=%v", n, seq, derr)
	}
	// Wrong expected sequence and prev hash are corruption.
	if _, _, _, _, derr := DecodeWALFrame(frame, 2, [32]byte{}, WALMaxPayload); derr == nil || derr.Code != ErrWALCorrupt {
		t.Fatalf("wrong sequence: %v", derr)
	}
	if _, _, _, _, derr := DecodeWALFrame(frame, 1, [32]byte{1}, WALMaxPayload); derr == nil || derr.Code != ErrWALCorrupt {
		t.Fatalf("wrong prev: %v", derr)
	}
	// Truncated header and truncated frame are torn tails.
	if _, _, _, _, derr := DecodeWALFrame(frame[:63], 1, [32]byte{}, WALMaxPayload); derr == nil || derr.Code != ErrWALTornTail {
		t.Fatalf("short header: %v", derr)
	}
	if _, _, _, _, derr := DecodeWALFrame(frame[:98], 1, [32]byte{}, WALMaxPayload); derr == nil || derr.Code != ErrWALTornTail {
		t.Fatalf("short frame: %v", derr)
	}
	// Payload length bounds.
	if _, _, derr := encodeWALFrame(1, [32]byte{}, nil, WALMaxPayload); derr == nil {
		t.Fatal("empty payload accepted")
	}
	if _, _, derr := encodeWALFrame(1, [32]byte{}, make([]byte, WALMaxPayload+1), WALMaxPayload); derr == nil {
		t.Fatal("oversize payload accepted")
	}
	if _, _, derr := encodeWALFrame(1, [32]byte{}, make([]byte, 10), 5); derr == nil {
		t.Fatal("payload over maxPayload accepted")
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(b[i]) << (8 * i)
	}
	return v
}

func TestWALCorruptionMutations(t *testing.T) {
	payloads := [][]byte{testWALPayload(1, 20), testWALPayload(2, 40), testWALPayload(3, 10)}
	frames, _ := buildWALImage(t, payloads)
	image := bytes.Join(frames, nil)
	records, report, err := parseWALBytes(image, WALMaxPayload)
	if err != nil || len(records) != 3 || report.Entries != 3 || report.TornTailBytes != 0 || report.ValidBytes != int64(len(image)) {
		t.Fatalf("valid parse: records=%d report=%+v err=%v", len(records), report, err)
	}
	for i, rec := range records {
		if rec.Sequence != uint64(i+1) || !bytes.Equal(rec.Payload, payloads[i]) {
			t.Fatalf("record %d mismatch", i)
		}
	}
	if records[1].Offset != int64(len(frames[0])) || records[2].Offset != int64(len(frames[0])+len(frames[1])) {
		t.Fatal("record offsets")
	}

	mutations := []struct {
		name string
		off  int
		val  byte
	}{
		{"magic", 0, 'X'},
		{"version", 8, 2},
		{"kind", 9, 2},
		{"flags", 10, 1},
		{"frame_len", 12, 0xff},
		{"seq", 16, 9},
		{"prev", 24, 1},
		{"payload_len", 56, 0},
		{"reserved", 60, 1},
		{"payload", 64, 0xee},
		{"trailer", len(frames[0]) - 1, 0xaa},
		{"second_frame", len(frames[0]) + 64, 0x55},
	}
	for _, m := range mutations {
		mut := append([]byte(nil), image...)
		mut[m.off] ^= 0xff
		if m.val == 0 {
			mut[m.off] = 0
		}
		_, _, perr := parseWALBytes(mut, WALMaxPayload)
		if perr == nil || perr.Code != ErrWALCorrupt {
			t.Fatalf("mutation %s: expected WAL_CORRUPT, got %v", m.name, perr)
		}
	}
	// Genesis frame with nonzero prev is corruption.
	badGenesis, _, _ := encodeWALFrame(1, [32]byte{1}, payloads[0], WALMaxPayload)
	if _, _, perr := parseWALBytes(badGenesis, WALMaxPayload); perr == nil || perr.Code != ErrWALCorrupt {
		t.Fatalf("genesis prev: %v", perr)
	}
	// Sequence gap is corruption.
	_, sum1, _ := encodeWALFrame(1, [32]byte{}, payloads[0], WALMaxPayload)
	gapFrame, _, _ := encodeWALFrame(3, sum1, payloads[1], WALMaxPayload)
	gap := append(append([]byte{}, frames[0]...), gapFrame...)
	if _, _, perr := parseWALBytes(gap, WALMaxPayload); perr == nil || perr.Code != ErrWALCorrupt {
		t.Fatalf("sequence gap: %v", perr)
	}
	// Every truncation of a valid image is either a clean prefix or a torn tail, never corruption.
	for cut := 0; cut < len(image); cut++ {
		recs, rep, perr := parseWALBytes(image[:cut], WALMaxPayload)
		if perr != nil {
			t.Fatalf("truncation %d produced error %v", cut, perr)
		}
		if rep.TornTailBytes == 0 {
			if int64(cut) != rep.ValidBytes {
				t.Fatalf("truncation %d clean prefix mismatch %d", cut, rep.ValidBytes)
			}
		} else if int64(len(image[:cut]))-rep.ValidBytes != rep.TornTailBytes {
			t.Fatalf("truncation %d torn tail mismatch", cut)
		}
		for _, r := range recs {
			if r.Sequence == 0 {
				t.Fatal("zero sequence record")
			}
		}
	}
	// Full valid frame followed by garbage with enough bytes for an invalid header is corruption,
	// while a short garbage tail is a torn tail.
	shortTail := append(append([]byte{}, image...), make([]byte, 10)...)
	if _, rep, perr := parseWALBytes(shortTail, WALMaxPayload); perr != nil || rep.TornTailBytes != 10 {
		t.Fatalf("short tail: rep=%+v err=%v", rep, perr)
	}
	longGarbage := append(append([]byte{}, image...), bytes.Repeat([]byte{0xff}, 100)...)
	if _, _, perr := parseWALBytes(longGarbage, WALMaxPayload); perr == nil || perr.Code != ErrWALCorrupt {
		t.Fatalf("long garbage: %v", perr)
	}
}

func TestWALOpenRecoveryTornTailAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipt.wal")
	w, rep, err := OpenWAL(path, WALOptions{})
	if err != nil || rep.Entries != 0 || rep.ValidBytes != 0 {
		t.Fatalf("open empty: %+v %v", rep, err)
	}
	p1 := testWALPayload(1, 30)
	p2 := testWALPayload(2, 50)
	p3 := testWALPayload(3, 70)
	if n, aerr := w.AppendBatch([][]byte{p1, p2, p3}); aerr != nil || n != 3 {
		t.Fatalf("append batch: n=%d err=%v", n, aerr)
	}
	stats := w.Stats()
	if stats.Entries != 3 || stats.Failed {
		t.Fatalf("stats: %+v", stats)
	}
	validSize := stats.Bytes
	if cerr := w.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	// Append a torn frame tail: 70 bytes of a 120-byte payload frame.
	fullFrame, _, _ := encodeWALFrame(4, stats.LastHash, testWALPayload(4, 120), WALMaxPayload)
	torn := fullFrame[:70]
	f, oerr := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if _, werr := f.Write(torn); werr != nil {
		t.Fatal(werr)
	}
	f.Close()
	if _, _, rerr := ReadWALRecords(path); rerr == nil || rerr.Code != ErrWALTornTail {
		t.Fatalf("read torn: %v", rerr)
	}
	// KeepTornTail fails closed without truncating.
	if _, _, oerr := OpenWAL(path, WALOptions{KeepTornTail: true}); oerr == nil || oerr.Code != ErrWALTornTail {
		t.Fatalf("keep torn tail: %v", oerr)
	}
	if fi, _ := os.Stat(path); fi.Size() != validSize+70 {
		t.Fatalf("file modified despite KeepTornTail: %d", fi.Size())
	}
	// Default truncates and syncs, preserving valid prefix.
	w2, rep2, openErr := OpenWAL(path, WALOptions{})
	if openErr != nil || !rep2.Truncated || rep2.TornTailBytes != 70 || rep2.Entries != 3 || rep2.ValidBytes != validSize {
		if w2 != nil {
			w2.Close()
		}
		t.Fatalf("recover torn: rep=%+v validSize=%d err=%v", rep2, validSize, openErr)
	}
	if fi, _ := os.Stat(path); fi.Size() != validSize {
		t.Fatalf("file not truncated: %d", fi.Size())
	}
	recs, _, rerr := w2.ReadRecords()
	if rerr != nil || len(recs) != 3 || !bytes.Equal(recs[0].Payload, p1) || !bytes.Equal(recs[2].Payload, p3) {
		t.Fatalf("recovered records: %d %v", len(recs), rerr)
	}
	if aerr := w2.Append(testWALPayload(5, 20)); aerr != nil {
		t.Fatalf("append after recovery: %v", aerr)
	}
	if s := w2.Stats(); s.Entries != 4 {
		t.Fatalf("entries after recovery append: %d", s.Entries)
	}
	if cerr := w2.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	// Corruption fails closed and does not truncate.
	corruptPath := filepath.Join(dir, "corrupt.wal")
	w3, _, _ := OpenWAL(corruptPath, WALOptions{})
	_ = w3.Append(testWALPayload(9, 40))
	_ = w3.Append(testWALPayload(10, 40))
	_ = w3.Close()
	data, ferr := os.ReadFile(corruptPath)
	if ferr != nil {
		t.Fatal(ferr)
	}
	corruptSize := len(data)
	data[70] ^= 0xff
	if werr := os.WriteFile(corruptPath, data, 0600); werr != nil {
		t.Fatal(werr)
	}
	if _, _, oerr := OpenWAL(corruptPath, WALOptions{}); oerr == nil || oerr.Code != ErrWALCorrupt {
		t.Fatalf("corrupt open: %v", oerr)
	}
	if fi, _ := os.Stat(corruptPath); fi.Size() != int64(corruptSize) {
		t.Fatal("corrupt WAL was truncated")
	}
	if _, _, rerr := ReadWALRecords(filepath.Join(dir, "missing.wal")); rerr == nil || rerr.Code != ErrWALIOError {
		t.Fatalf("missing read: %v", rerr)
	}
}

func TestWALAppendBatchLimitsAndFaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fault.wal")
	w, _, err := OpenWAL(path, WALOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, aerr := w.AppendBatch(nil); aerr == nil {
		t.Fatal("empty batch accepted")
	}
	tooMany := make([][]byte, 65)
	for i := range tooMany {
		tooMany[i] = []byte{byte(i + 1)}
	}
	if _, aerr := w.AppendBatch(tooMany); aerr == nil {
		t.Fatal("oversize batch accepted")
	}
	if _, aerr := w.AppendBatch([][]byte{{}}); aerr == nil {
		t.Fatal("empty payload accepted")
	}
	_ = w.Close()

	// Fault stages.
	base := testWALPayload(1, 25)
	cases := []struct {
		stage         WALStage
		wantEntries   uint64
		durableOnDisk bool
	}{
		{WALStageBeforeWrite, 0, false},
		{WALStageAfterWriteBeforeSync, 0, false},
		{WALStageAfterSyncBeforeCommit, 1, true},
	}
	for _, c := range cases {
		fp := filepath.Join(dir, "fault-stage-"+string(rune('0'+c.stage))+".wal")
		hooked := false
		w, _, err := OpenWAL(fp, WALOptions{FaultHook: func(stage WALStage, offset int64) *Error {
			if stage == c.stage && !hooked {
				hooked = true
				return errCode(ErrWALIOError, "injected fault")
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		aerr := w.Append(base)
		if aerr == nil {
			t.Fatalf("stage %d: fault not surfaced", c.stage)
		}
		if !w.Stats().Failed {
			t.Fatalf("stage %d: WAL not failed", c.stage)
		}
		if aerr := w.Append(base); aerr == nil {
			t.Fatalf("stage %d: append after failure accepted", c.stage)
		}
		_ = w.Close()
		w2, rep, oerr := OpenWAL(fp, WALOptions{})
		if oerr != nil {
			t.Fatalf("stage %d reopen: %v", c.stage, oerr)
		}
		if rep.Entries != c.wantEntries {
			t.Fatalf("stage %d: reopened entries=%d want=%d", c.stage, rep.Entries, c.wantEntries)
		}
		if c.durableOnDisk && rep.ValidBytes == 0 {
			t.Fatalf("stage %d: expected durable frame", c.stage)
		}
		_ = w2.Close()
	}
}

func TestGroupCommitBoundedQueueAndValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewGroupCommitSink(GroupCommitConfig{}); err == nil {
		t.Fatal("nil WAL accepted")
	}
	w, _, _ := OpenWAL(filepath.Join(dir, "gc.wal"), WALOptions{})
	defer w.Close()
	if _, err := NewGroupCommitSink(GroupCommitConfig{WAL: w, LingerTicks: 2}); err == nil {
		t.Fatal("linger > 1 ms accepted")
	}
	if _, err := NewGroupCommitSink(GroupCommitConfig{WAL: w, BatchMax: 65}); err == nil {
		t.Fatal("batch max > 64 accepted")
	}
	if _, err := NewGroupCommitSink(GroupCommitConfig{WAL: w, MaxEntries: -1}); err == nil {
		t.Fatal("negative queue cap accepted")
	}
	// Queue saturation with tiny caps and delayed sync.
	w2, _, _ := OpenWAL(filepath.Join(dir, "gc2.wal"), WALOptions{SyncDelayTicks: 5})
	defer w2.Close()
	sink, err := NewGroupCommitSink(GroupCommitConfig{WAL: w2, MaxEntries: 2, MaxBytes: 64, BatchMax: 2})
	if err != nil {
		t.Fatal(err)
	}
	entry := testWALPayload(5, 16)
	const producers = 8
	var committed, denied, other atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			aerr := sink.Append(entry)
			if aerr == nil {
				committed.Add(1)
				return
			}
			if ce, ok := aerr.(*Error); ok && ce.Code == ErrResourceExhausted {
				denied.Add(1)
				return
			}
			other.Add(1)
		}()
	}
	close(start)
	wg.Wait()
	st := sink.Stats()
	if cerr := sink.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if other.Load() != 0 {
		t.Fatalf("unexpected errors: %d", other.Load())
	}
	if denied.Load() == 0 {
		t.Fatalf("expected saturation denials; stats=%+v", st)
	}
	if committed.Load()+denied.Load() != producers {
		t.Fatalf("committed+denied=%d", committed.Load()+denied.Load())
	}
	if st.QueueMaxEntries > 2 || st.QueueMaxBytes > 64 || st.MaxBatch > 2 {
		t.Fatalf("queue bounds exceeded: %+v", st)
	}
	if st.DeniedFull != uint64(denied.Load()) {
		t.Fatalf("denied stats mismatch: %d vs %d", st.DeniedFull, denied.Load())
	}
	walStats := w2.Stats()
	if walStats.Entries != uint64(committed.Load()) || st.Committed != uint64(committed.Load()) {
		t.Fatalf("durable entries mismatch: wal=%d committed=%d stats=%d", walStats.Entries, committed.Load(), st.Committed)
	}
	if aerr := sink.Append(entry); aerr == nil {
		t.Fatal("append after close accepted")
	}
	// Entry length validation.
	sink2, _ := NewGroupCommitSink(GroupCommitConfig{WAL: w})
	if aerr := sink2.Append(nil); aerr == nil {
		t.Fatal("empty entry accepted")
	}
	if aerr := sink2.Append(make([]byte, WALMaxPayload+1)); aerr == nil {
		t.Fatal("oversize entry accepted")
	}
	_ = sink2.Close()
}

func TestGroupCommitCoalescingAndFailurePropagation(t *testing.T) {
	dir := t.TempDir()
	w, _, _ := OpenWAL(filepath.Join(dir, "coalesce.wal"), WALOptions{SyncDelayTicks: 2})
	sink, err := NewGroupCommitSink(GroupCommitConfig{WAL: w, MaxEntries: 64, MaxBytes: 64 * 64, BatchMax: 8})
	if err != nil {
		t.Fatal(err)
	}
	const producers = 32
	entry := testWALPayload(3, 16)
	var okCount atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if aerr := sink.Append(entry); aerr == nil {
				okCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	st := sink.Stats()
	if cerr := sink.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if okCount.Load() != producers || st.Committed != producers || st.MaxBatch > 8 || st.Batches == 0 {
		t.Fatalf("coalescing: ok=%d stats=%+v", okCount.Load(), st)
	}
	if w.Stats().Entries != producers {
		t.Fatalf("wal entries %d", w.Stats().Entries)
	}
	_ = w.Close()

	// Failure propagation: WAL write fault fails waiters and sink closed.
	fp := filepath.Join(dir, "fail.wal")
	fw, _, _ := OpenWAL(fp, WALOptions{FaultHook: func(stage WALStage, offset int64) *Error {
		if stage == WALStageBeforeWrite {
			return errCode(ErrWALIOError, "injected")
		}
		return nil
	}})
	fsink, err := NewGroupCommitSink(GroupCommitConfig{WAL: fw})
	if err != nil {
		t.Fatal(err)
	}
	if aerr := fsink.Append(entry); aerr == nil {
		t.Fatal("faulted append succeeded")
	}
	if !fsink.Stats().Failed {
		t.Fatal("sink not failed")
	}
	if aerr := fsink.Append(entry); aerr == nil {
		t.Fatal("append after sink failure succeeded")
	}
	if cerr := fsink.Close(); cerr == nil {
		t.Fatal("close did not surface failure")
	}
	_ = fw.Close()
}
