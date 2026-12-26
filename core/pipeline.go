// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"sync"
	"sync/atomic"
)

// EgressInjector is the custodian-side lease and JIT injection boundary.
type EgressInjector interface {
	ParseLease(token []byte) (*SecretLease, *Error)
	UseLease(token []byte, req *EgressRequest, sender EgressSender, nowTick uint64) (EgressResult, *Error)
}

// PipelineStep identifies deterministic crash-injection points.
type PipelineStep int

const (
	StepAfterFSync PipelineStep = iota + 1
	StepAfterEgressApply
	StepBeforeReceiptCommit
)

type EgressPipelineConfig struct {
	Log            *ReceiptLog
	WAL            *WAL
	Admission      *AdmissionController
	Injector       EgressInjector
	Sender         EgressSender
	StreamSender   StreamingSender
	Coordinator    *CheckpointCoordinator
	Tick           TickSource
	MaxIdempotency int
	// AllowPrivateHosts is an explicit development opt-in for loopback and
	// private egress destinations (rail serve --allow-private-hosts).
	AllowPrivateHosts bool
	// CrashHook is a deterministic test-only crash-injection hook. Production
	// callers MUST leave it nil.
	CrashHook func(step PipelineStep) *Error
}

// IdempotencyClass classifies an upstream mutation for crash recovery
// (SPEC-007 §3.7). A zero value is treated as IdempotentSafe for compatibility.
type IdempotencyClass uint8

const (
	IdempotencyClassIdempotentSafe       IdempotencyClass = 1
	IdempotencyClassNonIdempotentUnknown IdempotencyClass = 2
)

type PipelineRequest struct {
	WorkloadID       [16]byte
	SecretID         [16]byte
	IdempotencyKey   [16]byte
	RequestDigest    [32]byte
	ActionDigest     [32]byte
	DecisionDigest   [32]byte
	PolicyHash       [32]byte
	FencingToken     uint64
	PolicyEpoch      uint64
	AuthorityEpoch   uint64
	IdempotencyClass IdempotencyClass
	// Envelope optionally binds the request to the exact ActionEnvelope; when
	// present the pipeline recomputes ActionDigest and RequestDigest.
	Envelope   []byte
	LeaseToken []byte
	Egress     *EgressRequest
	// Stream carries a content-addressed large payload (SPEC-007 §3.6). When
	// set, Egress may be nil and the request is routed through UseLeaseStream.
	Stream *StreamEgressRequest
}

type PipelineResponse struct {
	ReceiptSequence uint64
	Egress          EgressResult
	Replayed        bool
	Reconciled      bool
}

type pipelineRecordState uint8

const (
	recordPending pipelineRecordState = iota + 1
	recordDurable
	recordCommitted
	recordAborted
	recordFailedClosed
)

type pipelineRecord struct {
	state          pipelineRecordState
	recovered      bool
	class          IdempotencyClass
	requestDigest  [32]byte
	actionDigest   [32]byte
	decisionDigest [32]byte
	policyHash     [32]byte
	fencingToken   uint64
	policyEpoch    uint64
	authorityEpoch uint64
	receiptSeq     uint64
	entry          []byte
	response       EgressResult
	responseSet    bool
}

type PipelineStats struct {
	Committed        uint64
	Aborted          uint64
	Replayed         uint64
	Reconciled       uint64
	AdmissionDenied  uint64
	CheckpointDenied uint64
	Failed           bool
	Records          int
}

type EgressPipeline struct {
	cfg EgressPipelineConfig
	mu  sync.Mutex

	records map[[16]byte]*pipelineRecord
	failed  bool
	failErr *Error
	closed  bool

	committed        atomic.Uint64
	aborted          atomic.Uint64
	replayed         atomic.Uint64
	reconciled       atomic.Uint64
	admissionDenied  atomic.Uint64
	checkpointDenied atomic.Uint64
}

func newPipeline(cfg EgressPipelineConfig) (*EgressPipeline, *Error) {
	if cfg.Log == nil || cfg.WAL == nil || cfg.Injector == nil || cfg.Sender == nil || cfg.Tick == nil {
		return nil, errCode(ErrInvalidArgument, "pipeline requires log, wal, injector, sender, tick")
	}
	if cfg.MaxIdempotency == 0 {
		cfg.MaxIdempotency = 4096
	}
	if cfg.MaxIdempotency < 1 || cfg.MaxIdempotency > 4096 {
		return nil, errCode(ErrInvalidArgument, "pipeline idempotency capacity")
	}
	return &EgressPipeline{cfg: cfg, records: make(map[[16]byte]*pipelineRecord)}, nil
}

// PipelineRequestBytes returns the deterministic admission cost of a request.
func PipelineRequestBytes(req *PipelineRequest) int {
	if req == nil {
		return 0
	}
	n := 512 + len(req.LeaseToken)
	if req.Egress != nil {
		n += len(req.Egress.Host) + len(req.Egress.Path) + len(req.Egress.Body)
		for _, h := range req.Egress.Headers {
			n += len(h.Name) + len(h.Value)
		}
	}
	if req.Stream != nil {
		n += len(req.Stream.Host) + len(req.Stream.Path) + len(req.Stream.Body)
		for _, h := range req.Stream.Headers {
			n += len(h.Name) + len(h.Value)
		}
	}
	return n
}

func validatePipelineRequest(req *PipelineRequest) *Error {
	return validatePipelineRequestWithMode(req, false)
}

func validatePipelineRequestWithMode(req *PipelineRequest, allowPrivate bool) *Error {
	if req == nil {
		return errCode(ErrInvalidArgument, "nil pipeline request")
	}
	if req.IdempotencyClass > IdempotencyClassNonIdempotentUnknown {
		return errCode(ErrInvalidArgument, "pipeline idempotency class")
	}
	if isZero16(req.WorkloadID) || isZero16(req.SecretID) || isZero16(req.IdempotencyKey) ||
		isZero32(req.RequestDigest) || isZero32(req.ActionDigest) || isZero32(req.DecisionDigest) || isZero32(req.PolicyHash) ||
		req.FencingToken == 0 || req.PolicyEpoch == 0 || req.AuthorityEpoch == 0 {
		return errCode(ErrInvalidArgument, "pipeline request fields")
	}
	if len(req.LeaseToken) != SecretLeaseSize {
		return errCode(ErrSecretLeaseInvalid, "pipeline lease token length")
	}
	if req.Stream != nil {
		if err := validateStreamRequestWithMode(req.Stream, allowPrivate); err != nil {
			return err
		}
		if req.Stream.WorkloadID != req.WorkloadID || req.Stream.SecretID != req.SecretID ||
			req.Stream.IdempotencyKey != req.IdempotencyKey || req.Stream.RequestDigest != req.RequestDigest ||
			!streamDigestBinds(req.Stream.BodyDigest, req.RequestDigest) {
			return errCode(ErrEgressRequestInvalid, "pipeline stream binding mismatch")
		}
		if req.Egress != nil {
			if req.Egress.Host != req.Stream.Host || req.Egress.Path != req.Stream.Path || req.Egress.Method != req.Stream.Method {
				return errCode(ErrEgressRequestInvalid, "pipeline stream/egress mismatch")
			}
		}
		return nil
	}
	if req.Egress == nil {
		return errCode(ErrEgressRequestInvalid, "pipeline egress request missing")
	}
	if req.Egress.WorkloadID != req.WorkloadID || req.Egress.SecretID != req.SecretID ||
		req.Egress.IdempotencyKey != req.IdempotencyKey || req.Egress.RequestDigest != req.RequestDigest {
		return errCode(ErrEgressRequestInvalid, "pipeline egress binding mismatch")
	}
	if err := validateEgressRequestWithMode(req.Egress, allowPrivate); err != nil {
		return err
	}
	return nil
}

// bindEnvelope verifies that the optional ActionEnvelope matches the digests
// and identity fields of the pipeline request (SPEC-007 §3.7).
func bindEnvelope(req *PipelineRequest) *Error {
	if len(req.Envelope) == 0 {
		return nil
	}
	v, code := ParseEnvelope(req.Envelope)
	if code != ReasonOK {
		return errCode(ErrMalformed, "pipeline envelope invalid")
	}
	if ActionDigest(req.Envelope) != req.ActionDigest || v.RequestDigest != req.RequestDigest {
		return errCode(ErrIdempotencyConflict, "pipeline envelope digest mismatch")
	}
	if v.IdempotencyKey != req.IdempotencyKey || v.WorkloadID != req.WorkloadID ||
		v.PolicyEpoch != req.PolicyEpoch {
		return errCode(ErrIdempotencyConflict, "pipeline envelope identity mismatch")
	}
	return nil
}

func (p *EgressPipeline) checkLeaseBinding(req *PipelineRequest) *Error {
	lease, err := p.cfg.Injector.ParseLease(req.LeaseToken)
	if err != nil {
		return err
	}
	if lease.WorkloadID != req.WorkloadID || lease.SecretID != req.SecretID ||
		lease.RequestDigest != req.RequestDigest || lease.IdempotencyKey != req.IdempotencyKey ||
		lease.FencingToken != req.FencingToken || lease.PolicyEpoch != req.PolicyEpoch ||
		lease.AuthorityEpoch != req.AuthorityEpoch {
		return errCode(ErrSecretLeaseInvalid, "pipeline lease binding mismatch")
	}
	return nil
}

func recordMatches(rec *pipelineRecord, req *PipelineRequest) bool {
	if rec.actionDigest != req.ActionDigest || rec.decisionDigest != req.DecisionDigest ||
		rec.policyHash != req.PolicyHash || rec.fencingToken != req.FencingToken ||
		rec.authorityEpoch != req.AuthorityEpoch {
		return false
	}
	if !rec.recovered {
		if rec.requestDigest != req.RequestDigest || rec.policyEpoch != req.PolicyEpoch {
			return false
		}
	}
	return true
}

func cloneEgressResult(in EgressResult) EgressResult {
	out := EgressResult{Status: in.Status}
	if len(in.Headers) > 0 {
		out.Headers = make([]EgressHeader, len(in.Headers))
		copy(out.Headers, in.Headers)
	}
	if len(in.Body) > 0 {
		out.Body = make([]byte, len(in.Body))
		copy(out.Body, in.Body)
	}
	if len(in.Encoded) > 0 {
		out.Encoded = make([]byte, len(in.Encoded))
		copy(out.Encoded, in.Encoded)
	}
	return out
}

func asCoreError(err error, defCode, defDetail string) *Error {
	if err == nil {
		return nil
	}
	if e, ok := err.(*Error); ok {
		return e
	}
	return errCode(defCode, defDetail)
}

func (p *EgressPipeline) failLocked(err *Error) {
	p.failed = true
	p.failErr = err
}

// Submit executes one mutation through admission, idempotency, checkpoint
// gating, durable WAL append+sync, JIT egress, and in-memory receipt commit.
func (p *EgressPipeline) Submit(req *PipelineRequest) (PipelineResponse, *Error) {
	var resp PipelineResponse
	if err := validatePipelineRequestWithMode(req, p.cfg.AllowPrivateHosts); err != nil {
		return resp, err
	}
	if err := bindEnvelope(req); err != nil {
		return resp, err
	}
	class := req.IdempotencyClass
	if class == 0 {
		class = IdempotencyClassIdempotentSafe
	}
	cost := PipelineRequestBytes(req)
	if p.cfg.Admission != nil {
		if err := p.cfg.Admission.TryAcquire(req.WorkloadID, cost); err != nil {
			p.admissionDenied.Add(1)
			return resp, err
		}
		defer p.cfg.Admission.Release(req.WorkloadID, cost)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return resp, errCode(ErrInvalidArgument, "pipeline closed")
	}
	if p.failed {
		return resp, p.failErr
	}
	nowTick := p.cfg.Tick.NowTick()
	if rec, ok := p.records[req.IdempotencyKey]; ok {
		if !recordMatches(rec, req) {
			return resp, errCode(ErrIdempotencyConflict, "pipeline idempotency conflict")
		}
		switch rec.state {
		case recordCommitted:
			p.replayed.Add(1)
			resp.ReceiptSequence = rec.receiptSeq
			resp.Egress = cloneEgressResult(rec.response)
			resp.Replayed = true
			return resp, nil
		case recordDurable:
			if rec.recovered && class == IdempotencyClassNonIdempotentUnknown {
				return resp, errCode(ErrIndeterminateHalt, "non-idempotent effect outcome unknown after recovery")
			}
			if err := p.checkLeaseBinding(req); err != nil {
				return resp, err
			}
			if p.cfg.Coordinator != nil {
				if p.cfg.Coordinator.Due(nowTick) {
					_, _ = p.cfg.Coordinator.MaybeCheckpoint(nowTick)
				}
				if err := p.cfg.Coordinator.BeforeMutation(nowTick); err != nil {
					p.checkpointDenied.Add(1)
					return resp, err
				}
			}
			result, err := p.applyEgress(req, nowTick)
			if err != nil {
				return resp, err
			}
			rec.state = recordCommitted
			rec.response = result
			rec.responseSet = true
			p.reconciled.Add(1)
			resp.ReceiptSequence = rec.receiptSeq
			resp.Egress = cloneEgressResult(result)
			resp.Replayed = true
			resp.Reconciled = true
			return resp, nil
		default:
			return resp, errCode(ErrCustodianDenied, "pipeline record state")
		}
	}
	if len(p.records) >= p.cfg.MaxIdempotency {
		return resp, errCode(ErrResourceExhausted, "idempotency table full")
	}
	if p.cfg.Coordinator != nil {
		if p.cfg.Coordinator.Due(nowTick) {
			_, _ = p.cfg.Coordinator.MaybeCheckpoint(nowTick)
		}
		if err := p.cfg.Coordinator.BeforeMutation(nowTick); err != nil {
			p.checkpointDenied.Add(1)
			return resp, err
		}
	}
	if err := p.checkLeaseBinding(req); err != nil {
		return resp, err
	}
	rec := &pipelineRecord{
		state:          recordPending,
		class:          class,
		requestDigest:  req.RequestDigest,
		actionDigest:   req.ActionDigest,
		decisionDigest: req.DecisionDigest,
		policyHash:     req.PolicyHash,
		fencingToken:   req.FencingToken,
		policyEpoch:    req.PolicyEpoch,
		authorityEpoch: req.AuthorityEpoch,
	}
	p.records[req.IdempotencyKey] = rec
	entry := &ReceiptEntry{
		PrevEntryHash:  p.cfg.Log.LastLeafHash(),
		Sequence:       p.cfg.Log.NextSequence(),
		ActionDigest:   req.ActionDigest,
		DecisionDigest: req.DecisionDigest,
		PolicyHash:     req.PolicyHash,
		FencingToken:   req.FencingToken,
		IdempotencyKey: req.IdempotencyKey,
		AuthorityEpoch: req.AuthorityEpoch,
		OutcomeCode:    OutcomeCommitted,
	}
	sink := &pipelineSink{p: p, req: req, rec: rec, nowTick: nowTick}
	seq, aerr := p.cfg.Log.AppendDurableWithSink(entry, sink)
	if aerr != nil {
		if rec.state == recordFailedClosed {
			if sink.err != nil {
				return resp, sink.err
			}
			return resp, aerr
		}
		delete(p.records, req.IdempotencyKey)
		p.aborted.Add(1)
		if sink.err != nil {
			return resp, sink.err
		}
		return resp, aerr
	}
	rec.state = recordCommitted
	rec.receiptSeq = seq
	rec.response = sink.egress
	rec.responseSet = true
	rec.entry = sink.entryBytes
	p.committed.Add(1)
	if p.cfg.Coordinator != nil {
		p.cfg.Coordinator.NotifyAppend(nowTick)
		if p.cfg.Coordinator.Due(nowTick) {
			_, _ = p.cfg.Coordinator.MaybeCheckpoint(nowTick)
		}
	}
	resp.ReceiptSequence = seq
	resp.Egress = cloneEgressResult(sink.egress)
	return resp, nil
}

func (p *EgressPipeline) applyEgress(req *PipelineRequest, nowTick uint64) (EgressResult, *Error) {
	if req.Stream != nil {
		si, ok := p.cfg.Injector.(StreamingEgressInjector)
		if !ok {
			return EgressResult{}, errCode(ErrUnsupportedSubstrate, "injector does not support streaming payloads")
		}
		var sender StreamingSender
		if p.cfg.StreamSender != nil {
			sender = p.cfg.StreamSender
		} else if ss, ok := p.cfg.Sender.(StreamingSender); ok {
			sender = ss
		} else {
			return EgressResult{}, errCode(ErrUnsupportedSubstrate, "sender does not support streaming payloads")
		}
		return si.UseLeaseStream(req.LeaseToken, req.Stream, sender, nowTick)
	}
	return p.cfg.Injector.UseLease(req.LeaseToken, req.Egress, p.cfg.Sender, nowTick)
}

type pipelineSink struct {
	p          *EgressPipeline
	req        *PipelineRequest
	rec        *pipelineRecord
	nowTick    uint64
	egress     EgressResult
	entryBytes []byte
	err        *Error
}

func (s *pipelineSink) runHook(step PipelineStep) *Error {
	if s.p.cfg.CrashHook == nil {
		return nil
	}
	return s.p.cfg.CrashHook(step)
}

func (s *pipelineSink) Append(entryCBOR []byte) error {
	if err := s.p.cfg.WAL.Append(entryCBOR); err != nil {
		werr := asCoreError(err, ErrWALIOError, "wal append failed")
		s.err = werr
		s.rec.state = recordAborted
		return err
	}
	s.rec.state = recordDurable
	cp := make([]byte, len(entryCBOR))
	copy(cp, entryCBOR)
	s.rec.entry = cp
	s.entryBytes = cp
	if err := s.runHook(StepAfterFSync); err != nil {
		s.err = err
		s.rec.state = recordFailedClosed
		s.p.failLocked(err)
		return err
	}
	result, uerr := s.p.applyEgress(s.req, s.nowTick)
	if uerr != nil {
		s.err = uerr
		s.rec.state = recordFailedClosed
		s.p.failLocked(uerr)
		return uerr
	}
	s.egress = result
	if err := s.runHook(StepAfterEgressApply); err != nil {
		s.err = err
		s.rec.state = recordFailedClosed
		s.p.failLocked(err)
		return err
	}
	if err := s.runHook(StepBeforeReceiptCommit); err != nil {
		s.err = err
		s.rec.state = recordFailedClosed
		s.p.failLocked(err)
		return err
	}
	return nil
}

type recoverySink struct{}

func (recoverySink) Append([]byte) error { return nil }

// OpenEgressPipeline opens the WAL's durable image, replays every valid
// receipt entry into the fresh receipt log without appending new frames, and
// rebuilds durable idempotency records for retry reconciliation.
func OpenEgressPipeline(cfg EgressPipelineConfig) (*EgressPipeline, *RecoveryReport, *Error) {
	p, err := newPipeline(cfg)
	if err != nil {
		return nil, &RecoveryReport{}, err
	}
	if cfg.Log.Size() != 0 {
		return nil, &RecoveryReport{}, errCode(ErrInvalidArgument, "pipeline recovery requires empty receipt log")
	}
	records, rep, rerr := cfg.WAL.ReadRecords()
	if rerr != nil {
		return nil, &rep, rerr
	}
	wr := cfg.WAL.RecoveryReport()
	rep.TornTailBytes = wr.TornTailBytes
	rep.Truncated = wr.Truncated
	if wr.ValidBytes > 0 {
		rep.ValidBytes = wr.ValidBytes
	}
	for _, record := range records {
		entry, derr := DecodeReceiptEntry(record.Payload)
		if derr != nil {
			return nil, &rep, errCode(ErrWALCorrupt, "wal receipt entry malformed")
		}
		if entry.Sequence != record.Sequence {
			return nil, &rep, errCode(ErrWALCorrupt, "wal receipt sequence mismatch")
		}
		if entry.OutcomeCode != OutcomeCommitted {
			return nil, &rep, errCode(ErrWALCorrupt, "wal receipt outcome not committed")
		}
		seq, aerr := cfg.Log.AppendDurableWithSink(&entry, recoverySink{})
		if aerr != nil || seq != record.Sequence {
			return nil, &rep, errCode(ErrWALCorrupt, "wal replay rejected")
		}
		if _, dup := p.records[entry.IdempotencyKey]; dup {
			return nil, &rep, errCode(ErrWALCorrupt, "wal duplicate idempotency key")
		}
		if len(p.records) >= p.cfg.MaxIdempotency {
			return nil, &rep, errCode(ErrResourceExhausted, "wal exceeds idempotency capacity")
		}
		entryCopy := make([]byte, len(record.Payload))
		copy(entryCopy, record.Payload)
		p.records[entry.IdempotencyKey] = &pipelineRecord{
			state:          recordDurable,
			recovered:      true,
			actionDigest:   entry.ActionDigest,
			decisionDigest: entry.DecisionDigest,
			policyHash:     entry.PolicyHash,
			fencingToken:   entry.FencingToken,
			authorityEpoch: entry.AuthorityEpoch,
			receiptSeq:     seq,
			entry:          entryCopy,
		}
	}
	rep.Entries = uint64(len(records))
	return p, &rep, nil
}

func (p *EgressPipeline) Stats() PipelineStats {
	p.mu.Lock()
	failed := p.failed
	records := len(p.records)
	p.mu.Unlock()
	return PipelineStats{
		Committed:        p.committed.Load(),
		Aborted:          p.aborted.Load(),
		Replayed:         p.replayed.Load(),
		Reconciled:       p.reconciled.Load(),
		AdmissionDenied:  p.admissionDenied.Load(),
		CheckpointDenied: p.checkpointDenied.Load(),
		Failed:           failed,
		Records:          records,
	}
}

func (p *EgressPipeline) Failed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failed
}

// Close marks the pipeline closed. It does not close the WAL or receipt log.
func (p *EgressPipeline) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
}

// SignClearing signs a canonical clearing statement with the receipt log key
// (and optional ML-DSA-65 key) for request-bound clearing receipts (SPEC-009).
func (p *EgressPipeline) SignClearing(statement []byte) ([]byte, *Error) {
	return p.SignClearingWithMode(statement, false)
}

// SignClearingWithMode signs a clearing statement with the explicit
// development allow-private host opt-in.
func (p *EgressPipeline) SignClearingWithMode(statement []byte, allowPrivate bool) ([]byte, *Error) {
	if p == nil || p.cfg.Log == nil {
		return nil, errCode(ErrInvalidArgument, "pipeline clearing signer")
	}
	return p.cfg.Log.SignClearingWithMode(statement, allowPrivate)
}
