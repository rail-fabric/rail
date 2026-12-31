// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"sync"
	"time"
)

// SPEC-003 WAL frame constants.
const (
	WALFrameMagic       = "RAILWAL1"
	WALFrameVersion     = 1
	WALFrameKindReceipt = 1
	WALFrameHeaderSize  = 64
	WALFrameTrailerSize = 32
	WALMaxPayload       = 4096
	WALMaxFrame         = WALFrameHeaderSize + WALMaxPayload + WALFrameTrailerSize
	WALMaxBatch         = 64
	WALFrameDomain      = "RAIL-WAL-FRAME-V1"
)

type WALStage int

const (
	WALStageBeforeWrite WALStage = iota + 1
	WALStageAfterWriteBeforeSync
	WALStageAfterSyncBeforeCommit
)

type WALOptions struct {
	Path string
	// MaxPayload defaults to WALMaxPayload and is capped at WALMaxPayload.
	MaxPayload int
	// TruncateTornTail defaults to true. KeepTornTail explicitly disables
	// truncation and makes torn tails fail closed with WAL_TORN_TAIL.
	TruncateTornTail bool
	KeepTornTail     bool
	// FaultHook is a test-only deterministic fault-injection hook. Production
	// callers MUST leave it nil.
	FaultHook func(stage WALStage, offset int64) *Error
	// SyncDelayTicks is benchmark/test instrumentation before durable sync.
	// Production callers MUST leave it zero.
	SyncDelayTicks uint64
	// RepairCorrupt enables mid-log corruption repair on OpenWAL: the valid
	// prefix is preserved, the corrupt suffix is quarantined when
	// QuarantinePath is set, and the WAL is truncated to the valid prefix.
	RepairCorrupt  bool
	QuarantinePath string
}

type RecoveryReport struct {
	Entries       uint64
	ValidBytes    int64
	TornTailBytes int64
	Truncated     bool
	// CorruptOffset is the byte offset of the first invalid frame when the WAL
	// has mid-log corruption (0 when no corruption was detected).
	CorruptOffset int64
}

type WALRecord struct {
	Sequence  uint64
	Payload   []byte
	FrameHash [32]byte
	Offset    int64
}

type WALStats struct {
	Entries       uint64
	Bytes         int64
	LastHash      [32]byte
	TornTailBytes int64
	Failed        bool
}

type WAL struct {
	mu            sync.Mutex
	path          string
	f             *os.File
	maxPayload    int
	truncateTorn  bool
	fault         func(WALStage, int64) *Error
	syncDelay     uint64
	size          int64
	entries       uint64
	lastHash      [32]byte
	tornTailBytes int64
	failed        bool
	failErr       *Error
	report        RecoveryReport
}

func walFrameHash(header, payload []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(WALFrameDomain))
	h.Write(header)
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func encodeWALFrame(seq uint64, prev [32]byte, payload []byte, maxPayload int) ([]byte, [32]byte, *Error) {
	var zero [32]byte
	if len(payload) == 0 || len(payload) > maxPayload || len(payload) > WALMaxPayload {
		return nil, zero, errCode(ErrInvalidArgument, "wal payload length")
	}
	frameLen := WALFrameHeaderSize + len(payload) + WALFrameTrailerSize
	if frameLen > WALMaxFrame {
		return nil, zero, errCode(ErrInvalidArgument, "wal frame length")
	}
	frame := make([]byte, frameLen)
	hdr := frame[:WALFrameHeaderSize]
	copy(hdr[0:8], WALFrameMagic)
	hdr[8] = WALFrameVersion
	hdr[9] = WALFrameKindReceipt
	binary.LittleEndian.PutUint16(hdr[10:12], 0)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(frameLen))
	binary.LittleEndian.PutUint64(hdr[16:24], seq)
	copy(hdr[24:56], prev[:])
	binary.LittleEndian.PutUint32(hdr[56:60], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[60:64], 0)
	copy(frame[WALFrameHeaderSize:], payload)
	sum := walFrameHash(hdr, payload)
	copy(frame[WALFrameHeaderSize+len(payload):], sum[:])
	return frame, sum, nil
}

// DecodeWALFrame validates and decodes one frame from b. It returns the frame
// length consumed, sequence, payload copy, and frame hash.
func DecodeWALFrame(b []byte, expectedSeq uint64, expectedPrev [32]byte, maxPayload int) (int, uint64, []byte, [32]byte, *Error) {
	var zero [32]byte
	if maxPayload <= 0 || maxPayload > WALMaxPayload {
		maxPayload = WALMaxPayload
	}
	if len(b) < WALFrameHeaderSize {
		return 0, 0, nil, zero, errCode(ErrWALTornTail, "wal header truncated")
	}
	hdr := b[:WALFrameHeaderSize]
	if string(hdr[0:8]) != WALFrameMagic {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal magic")
	}
	if hdr[8] != WALFrameVersion || hdr[9] != WALFrameKindReceipt {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal version or kind")
	}
	if binary.LittleEndian.Uint16(hdr[10:12]) != 0 || binary.LittleEndian.Uint32(hdr[60:64]) != 0 {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal flags or reserved")
	}
	frameLen := binary.LittleEndian.Uint32(hdr[12:16])
	payloadLen := binary.LittleEndian.Uint32(hdr[56:60])
	if payloadLen == 0 || payloadLen > uint32(maxPayload) || frameLen != uint32(WALFrameHeaderSize)+payloadLen+uint32(WALFrameTrailerSize) || frameLen > WALMaxFrame {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal frame length")
	}
	if len(b) < int(frameLen) {
		return 0, 0, nil, zero, errCode(ErrWALTornTail, "wal frame truncated")
	}
	seq := binary.LittleEndian.Uint64(hdr[16:24])
	if seq != expectedSeq {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal sequence")
	}
	var prev [32]byte
	copy(prev[:], hdr[24:56])
	if prev != expectedPrev {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal prev hash")
	}
	payload := b[WALFrameHeaderSize : WALFrameHeaderSize+int(payloadLen)]
	want := walFrameHash(hdr, payload)
	var got [32]byte
	copy(got[:], b[WALFrameHeaderSize+int(payloadLen):int(frameLen)])
	if got != want {
		return 0, 0, nil, zero, errCode(ErrWALCorrupt, "wal frame hash")
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	return int(frameLen), seq, out, want, nil
}

// parseWALBytes validates the full byte image and reports the valid prefix,
// torn-tail length, and decoded records. It never modifies storage.
func parseWALBytes(data []byte, maxPayload int) ([]WALRecord, RecoveryReport, *Error) {
	report := RecoveryReport{}
	records := make([]WALRecord, 0, 64)
	offset := 0
	expectedSeq := uint64(1)
	var prev [32]byte
	fail := func(code *Error) ([]WALRecord, RecoveryReport, *Error) {
		report.Entries = uint64(len(records))
		return records, report, code
	}
	for offset < len(data) {
		remaining := len(data) - offset
		if remaining < WALFrameHeaderSize {
			report.TornTailBytes = int64(remaining)
			break
		}
		hdr := data[offset : offset+WALFrameHeaderSize]
		if string(hdr[0:8]) != WALFrameMagic || hdr[8] != WALFrameVersion || hdr[9] != WALFrameKindReceipt {
			report.ValidBytes = int64(offset)
			report.CorruptOffset = int64(offset)
			return fail(errCode(ErrWALCorrupt, "wal header invalid"))
		}
		if binary.LittleEndian.Uint16(hdr[10:12]) != 0 || binary.LittleEndian.Uint32(hdr[60:64]) != 0 {
			report.ValidBytes = int64(offset)
			report.CorruptOffset = int64(offset)
			return fail(errCode(ErrWALCorrupt, "wal header flags"))
		}
		frameLen := binary.LittleEndian.Uint32(hdr[12:16])
		payloadLen := binary.LittleEndian.Uint32(hdr[56:60])
		if maxPayload <= 0 || maxPayload > WALMaxPayload {
			maxPayload = WALMaxPayload
		}
		if payloadLen == 0 || payloadLen > uint32(maxPayload) || frameLen != uint32(WALFrameHeaderSize)+payloadLen+uint32(WALFrameTrailerSize) || frameLen > WALMaxFrame {
			report.ValidBytes = int64(offset)
			report.CorruptOffset = int64(offset)
			return fail(errCode(ErrWALCorrupt, "wal header length"))
		}
		if remaining < int(frameLen) {
			report.TornTailBytes = int64(remaining)
			break
		}
		n, seq, payload, hash, err := DecodeWALFrame(data[offset:offset+int(frameLen)], expectedSeq, prev, maxPayload)
		if err != nil {
			report.ValidBytes = int64(offset)
			report.CorruptOffset = int64(offset)
			return fail(err)
		}
		if n != int(frameLen) {
			report.ValidBytes = int64(offset)
			report.CorruptOffset = int64(offset)
			return fail(errCode(ErrWALCorrupt, "wal frame size"))
		}
		records = append(records, WALRecord{Sequence: seq, Payload: payload, FrameHash: hash, Offset: int64(offset)})
		offset += n
		expectedSeq++
		prev = hash
	}
	report.Entries = uint64(len(records))
	report.ValidBytes = int64(offset)
	return records, report, nil
}

// ReadWALRecords performs a read-only validation and returns all valid records.
func ReadWALRecords(path string) ([]WALRecord, RecoveryReport, *Error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, RecoveryReport{}, errCode(ErrWALIOError, "wal read failed")
	}
	records, report, perr := parseWALBytes(data, WALMaxPayload)
	if perr != nil {
		return nil, report, perr
	}
	if report.TornTailBytes > 0 {
		return nil, report, errCode(ErrWALTornTail, "wal torn tail present")
	}
	return records, report, nil
}

// OpenWAL opens or creates the WAL, recovers its valid prefix, and truncates a
// torn tail unless KeepTornTail is set.
func OpenWAL(path string, opts WALOptions) (*WAL, RecoveryReport, *Error) {
	if path == "" {
		return nil, RecoveryReport{}, errCode(ErrInvalidArgument, "wal path required")
	}
	maxPayload := opts.MaxPayload
	if maxPayload == 0 {
		maxPayload = WALMaxPayload
	}
	if maxPayload < 1 || maxPayload > WALMaxPayload {
		return nil, RecoveryReport{}, errCode(ErrInvalidArgument, "wal max payload")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, RecoveryReport{}, errCode(ErrWALIOError, "wal open failed")
	}
	hardenFileHandle(f)
	data, err := io.ReadAll(f)
	if err != nil {
		f.Close()
		return nil, RecoveryReport{}, errCode(ErrWALIOError, "wal read failed")
	}
	records, report, perr := parseWALBytes(data, maxPayload)
	if perr != nil {
		f.Close()
		if opts.RepairCorrupt && report.CorruptOffset >= 0 && int(report.CorruptOffset) <= len(data) {
			if rerr := repairWALBytes(path, data, opts.QuarantinePath, maxPayload); rerr != nil {
				return nil, report, rerr
			}
			return OpenWAL(path, WALOptions{
				MaxPayload: opts.MaxPayload, TruncateTornTail: opts.TruncateTornTail,
				KeepTornTail: opts.KeepTornTail, FaultHook: opts.FaultHook,
				SyncDelayTicks: opts.SyncDelayTicks,
			})
		}
		return nil, report, perr
	}
	truncate := !opts.KeepTornTail
	if report.TornTailBytes > 0 && !truncate {
		f.Close()
		return nil, report, errCode(ErrWALTornTail, "wal torn tail")
	}
	if report.TornTailBytes > 0 && truncate {
		if err := f.Truncate(report.ValidBytes); err != nil {
			f.Close()
			return nil, report, errCode(ErrWALIOError, "wal truncate failed")
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, report, errCode(ErrWALIOError, "wal truncate sync failed")
		}
		report.Truncated = true
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, report, errCode(ErrWALIOError, "wal seek failed")
	}
	w := &WAL{
		path:          path,
		f:             f,
		maxPayload:    maxPayload,
		truncateTorn:  truncate,
		fault:         opts.FaultHook,
		syncDelay:     opts.SyncDelayTicks,
		size:          report.ValidBytes,
		entries:       report.Entries,
		tornTailBytes: report.TornTailBytes,
		report:        report,
	}
	if len(records) > 0 {
		w.lastHash = records[len(records)-1].FrameHash
	}
	return w, report, nil
}

// RecoveryReport returns the report produced when the WAL was opened.
func (w *WAL) RecoveryReport() RecoveryReport {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.report
}

// ReadRecords reads and validates the current durable WAL image from disk. It
// fails closed if a torn tail or corruption is present.
func (w *WAL) ReadRecords() ([]WALRecord, RecoveryReport, *Error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.path == "" {
		return nil, RecoveryReport{}, errCode(ErrInvalidArgument, "wal path missing")
	}
	data, err := os.ReadFile(w.path)
	if err != nil {
		return nil, RecoveryReport{}, errCode(ErrWALIOError, "wal read failed")
	}
	records, rep, perr := parseWALBytes(data, w.maxPayload)
	if perr != nil {
		return nil, rep, perr
	}
	if rep.TornTailBytes > 0 {
		return nil, rep, errCode(ErrWALTornTail, "wal torn tail present")
	}
	return records, rep, nil
}

func (w *WAL) failLocked(err *Error) {
	w.failed = true
	w.failErr = err
}

func (w *WAL) appendBatchLocked(entries [][]byte) *Error {
	if w.failed {
		if w.failErr != nil {
			return w.failErr
		}
		return errCode(ErrWALIOError, "wal failed")
	}
	if w.f == nil {
		return errCode(ErrWALIOError, "wal closed")
	}
	if len(entries) == 0 || len(entries) > WALMaxBatch {
		return errCode(ErrInvalidArgument, "wal batch size")
	}
	startOffset := w.size
	seq := w.entries + 1
	prev := w.lastHash
	frames := make([][]byte, 0, len(entries))
	total := 0
	for _, payload := range entries {
		frame, sum, err := encodeWALFrame(seq, prev, payload, w.maxPayload)
		if err != nil {
			return err
		}
		frames = append(frames, frame)
		total += len(frame)
		seq++
		prev = sum
	}
	buf := make([]byte, 0, total)
	for _, frame := range frames {
		buf = append(buf, frame...)
	}
	if w.fault != nil {
		if err := w.fault(WALStageBeforeWrite, startOffset); err != nil {
			w.failLocked(err)
			return err
		}
	}
	if err := writeAtAll(w.f, buf, startOffset); err != nil {
		_ = w.f.Truncate(startOffset)
		_ = w.f.Sync()
		w.failLocked(errCode(ErrWALIOError, "wal write failed"))
		return w.failErr
	}
	if w.fault != nil {
		if err := w.fault(WALStageAfterWriteBeforeSync, startOffset+int64(len(buf))); err != nil {
			_ = w.f.Truncate(startOffset)
			_ = w.f.Sync()
			w.failLocked(err)
			return err
		}
	}
	if w.syncDelay > 0 {
		time.Sleep(time.Duration(w.syncDelay) * time.Millisecond)
	}
	if err := w.f.Sync(); err != nil {
		_ = w.f.Truncate(startOffset)
		_ = w.f.Sync()
		w.failLocked(errCode(ErrWALIOError, "wal sync failed"))
		return w.failErr
	}
	if w.fault != nil {
		if err := w.fault(WALStageAfterSyncBeforeCommit, startOffset+int64(len(buf))); err != nil {
			// The bytes are durable on disk but in-memory state is not advanced;
			// fail closed so a reopen/recovery observes the durable frame.
			w.failLocked(err)
			return err
		}
	}
	w.size = startOffset + int64(len(buf))
	w.entries += uint64(len(entries))
	w.lastHash = prev
	return nil
}

func writeAtAll(f *os.File, b []byte, off int64) error {
	written := 0
	for written < len(b) {
		n, err := f.WriteAt(b[written:], off+int64(written))
		if n > 0 {
			written += n
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Append implements DurableSink: one frame, durable before return.
func (w *WAL) Append(entry []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.appendBatchLocked([][]byte{entry}); err != nil {
		return err.AsError()
	}
	return nil
}

// AppendBatch writes 1..64 frames and performs a single durable sync.
func (w *WAL) AppendBatch(entries [][]byte) (int, *Error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.appendBatchLocked(entries); err != nil {
		return 0, err
	}
	return len(entries), nil
}

func (w *WAL) Stats() WALStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return WALStats{
		Entries:       w.entries,
		Bytes:         w.size,
		LastHash:      w.lastHash,
		TornTailBytes: w.tornTailBytes,
		Failed:        w.failed,
	}
}

func (w *WAL) Close() *Error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	if !w.failed {
		if err := w.f.Sync(); err != nil {
			w.failLocked(errCode(ErrWALIOError, "wal close sync failed"))
		}
	}
	if err := w.f.Close(); err != nil {
		w.f = nil
		if w.failed && w.failErr != nil {
			return w.failErr
		}
		return errCode(ErrWALIOError, "wal close failed")
	}
	w.f = nil
	if w.failed {
		return w.failErr
	}
	return nil
}

// ---- Group commit ----

type GroupCommitConfig struct {
	WAL         *WAL
	MaxEntries  int
	MaxBytes    int
	BatchMax    int
	LingerTicks uint64
}

type GroupCommitStats struct {
	Committed       uint64
	Batches         uint64
	MaxBatch        int
	QueueMaxEntries int
	QueueMaxBytes   int
	DeniedFull      uint64
	Failed          bool
}

type gcRequest struct {
	data []byte
	done chan *Error
}

type GroupCommitSink struct {
	wal        *WAL
	maxEntries int
	maxBytes   int
	batchMax   int
	linger     time.Duration
	mu         sync.Mutex
	queue      []*gcRequest
	queueBytes int
	closed     bool
	failed     *Error
	stats      GroupCommitStats
	wake       chan struct{}
	done       chan struct{}
}

func NewGroupCommitSink(cfg GroupCommitConfig) (*GroupCommitSink, *Error) {
	if cfg.WAL == nil {
		return nil, errCode(ErrInvalidArgument, "group commit requires wal")
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 4096
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 8 << 20
	}
	if cfg.BatchMax == 0 {
		cfg.BatchMax = WALMaxBatch
	}
	if cfg.MaxEntries < 1 || cfg.MaxBytes < 1 || cfg.BatchMax < 1 || cfg.BatchMax > WALMaxBatch {
		return nil, errCode(ErrInvalidArgument, "group commit bounds")
	}
	if cfg.LingerTicks > 1 {
		return nil, errCode(ErrInvalidArgument, "group commit linger exceeds 1 ms")
	}
	g := &GroupCommitSink{
		wal:        cfg.WAL,
		maxEntries: cfg.MaxEntries,
		maxBytes:   cfg.MaxBytes,
		batchMax:   cfg.BatchMax,
		linger:     time.Duration(cfg.LingerTicks) * time.Millisecond,
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}),
	}
	go g.run()
	return g, nil
}

func (g *GroupCommitSink) signal() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

func (g *GroupCommitSink) Append(entry []byte) error {
	if len(entry) == 0 || len(entry) > WALMaxPayload {
		return errCode(ErrInvalidArgument, "group commit entry length").AsError()
	}
	req := &gcRequest{data: make([]byte, len(entry)), done: make(chan *Error, 1)}
	copy(req.data, entry)
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return errCode(ErrInvalidArgument, "group commit closed").AsError()
	}
	if g.failed != nil {
		err := g.failed
		g.mu.Unlock()
		return err.AsError()
	}
	if len(g.queue) >= g.maxEntries || g.queueBytes+len(entry) > g.maxBytes {
		g.stats.DeniedFull++
		g.mu.Unlock()
		return errCode(ErrResourceExhausted, "receipt queue full").AsError()
	}
	g.queue = append(g.queue, req)
	g.queueBytes += len(entry)
	if len(g.queue) > g.stats.QueueMaxEntries {
		g.stats.QueueMaxEntries = len(g.queue)
	}
	if g.queueBytes > g.stats.QueueMaxBytes {
		g.stats.QueueMaxBytes = g.queueBytes
	}
	g.mu.Unlock()
	g.signal()
	err := <-req.done
	return err.AsError()
}

func (g *GroupCommitSink) run() {
	defer close(g.done)
	for {
		g.mu.Lock()
		for len(g.queue) == 0 && !g.closed {
			g.mu.Unlock()
			<-g.wake
			g.mu.Lock()
		}
		if len(g.queue) == 0 && g.closed {
			g.mu.Unlock()
			return
		}
		if g.linger > 0 {
			deadline := time.Now().Add(g.linger)
			for len(g.queue) < g.batchMax && !g.closed {
				d := time.Until(deadline)
				if d <= 0 {
					break
				}
				g.mu.Unlock()
				select {
				case <-g.wake:
				case <-time.After(d):
				}
				g.mu.Lock()
			}
		}
		n := len(g.queue)
		if n > g.batchMax {
			n = g.batchMax
		}
		batch := make([]*gcRequest, n)
		copy(batch, g.queue[:n])
		g.queue = g.queue[n:]
		for _, r := range batch {
			g.queueBytes -= len(r.data)
		}
		if len(g.queue) == 0 {
			g.queue = nil
			g.queueBytes = 0
		}
		if g.failed != nil {
			err := g.failed
			g.mu.Unlock()
			for _, r := range batch {
				r.done <- err
			}
			continue
		}
		g.mu.Unlock()
		entries := make([][]byte, len(batch))
		for i, r := range batch {
			entries[i] = r.data
		}
		_, err := g.wal.AppendBatch(entries)
		if err != nil {
			g.mu.Lock()
			if g.failed == nil {
				g.failed = err
				g.stats.Failed = true
			}
			pending := g.queue
			g.queue = nil
			g.queueBytes = 0
			g.mu.Unlock()
			for _, r := range batch {
				r.done <- err
			}
			for _, r := range pending {
				r.done <- err
			}
			continue
		}
		g.mu.Lock()
		g.stats.Committed += uint64(len(batch))
		g.stats.Batches++
		if len(batch) > g.stats.MaxBatch {
			g.stats.MaxBatch = len(batch)
		}
		g.mu.Unlock()
		for _, r := range batch {
			r.done <- nil
		}
	}
}

// Close stops admission, flushes queued entries, and waits for the committer.
// It does not close the underlying WAL.
func (g *GroupCommitSink) Close() *Error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		<-g.done
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	g.signal()
	<-g.done
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed != nil {
		return g.failed
	}
	return nil
}

func (g *GroupCommitSink) Stats() GroupCommitStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}
