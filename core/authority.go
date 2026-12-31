// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"sync"
	"sync/atomic"
)

// TickSource supplies the substrate's monotonic logical tick (1 ms unit).
type TickSource interface {
	NowTick() uint64
}

// FuncTick adapts a function to TickSource.
type FuncTick func() uint64

func (f FuncTick) NowTick() uint64 { return f() }

// ReceiptLogHandle is the interface the authority uses for durable receipts.
type ReceiptLogHandle interface {
	NextSequence() uint64
	LastLeafHash() [32]byte
	AppendDurable(*ReceiptEntry) (uint64, *Error)
	FindEntry(idem [16]byte, actionDigest [32]byte, fencingToken uint64) (uint64, bool)
}

type AuthorityConfig struct {
	Tick           TickSource
	Log            ReceiptLogHandle
	Approvers      map[[16]byte]ed25519.PublicKey
	MaxIdempotency int
	MaxEscrows     int
	RetentionTicks uint64
	// StatePath, when non-empty, enables durable state persistence for spend,
	// rate, escrow, idempotency, and fencing high-water marks. Corrupt or
	// truncated state fails closed at construction.
	StatePath string
	// OnCircuitTripped, when set, is invoked after a velocity circuit trip
	// (SPEC-025). It must not call back into the authority.
	OnCircuitTripped func(scope [16]byte, resourceID uint64, calls, spend uint64)
	// WorkspaceID and OperatorApprovalPubkey enable mandatory detached Ed25519
	// operator approval verification for escrow releases (SPEC-042 R2). When
	// OperatorApprovalPubkey is empty, legacy v0.2.x behavior is preserved.
	WorkspaceID            string
	OperatorApprovalPubkey ed25519.PublicKey
	// NowUnix supplies wall-clock seconds for operator approval freshness
	// checks. Defaults to time.Now().Unix().
	NowUnix func() int64
}

type IdemState uint8

const (
	IdemPendingCommit IdemState = 1
	IdemCommitted     IdemState = 2
	IdemEscrowPending IdemState = 3
	IdemEscrowExpired IdemState = 4
	IdemAborted       IdemState = 5
)

type EscrowState uint8

const (
	EscrowPending   EscrowState = 1
	EscrowApproved  EscrowState = 2
	EscrowCommitted EscrowState = 3
	EscrowExpired   EscrowState = 4
	EscrowAborted   EscrowState = 5
)

type idemRecord struct {
	Key             [16]byte
	RequestDigest   [32]byte
	ActionDigest    [32]byte
	State           IdemState
	FencingToken    uint64
	Response        DecisionResponse
	ReceiptSeq      uint64
	CreatedTick     uint64
	AmountMinor     int64
	ResourceID      uint64
	WorkloadID      [16]byte
	RequestSequence uint64
	PolicyEpoch     uint64
	AuthorityEpoch  uint64
	Applied         bool
	Envelope        []byte
}

type escrowRecord struct {
	RequestDigest   [32]byte
	IdempotencyKey  [16]byte
	FencingToken    uint64
	PolicyEpoch     uint64
	AuthorityEpoch  uint64
	ExpiresTick     uint64
	AmountMinor     int64
	ResourceID      uint64
	WorkloadID      [16]byte
	RequestSequence uint64
	ActionDigest    [32]byte
	State           EscrowState
	ApprovalDigest  [32]byte
	HasApproval     bool
	Response        DecisionResponse
}

type MutationAuthority struct {
	mu               sync.Mutex
	cfg              AuthorityConfig
	snap             atomic.Pointer[Snapshot]
	policy           *CompiledPolicy
	currentTick      uint64
	leaseExpiresTick uint64
	lastRenewTick    uint64
	highestToken     map[uint64]uint64
	idem             map[[16]byte]*idemRecord
	escrows          map[[16]byte]*escrowRecord
	pendingState     *authorityState
	persistErr       *Error
	circuit          *VelocityCircuit
}

func NewMutationAuthority(cfg AuthorityConfig) (*MutationAuthority, *Error) {
	if cfg.Tick == nil {
		return nil, errCode(ErrInvalidArgument, "authority requires tick source")
	}
	if cfg.Log == nil {
		return nil, errCode(ErrInvalidArgument, "authority requires receipt log")
	}
	if cfg.MaxIdempotency == 0 {
		cfg.MaxIdempotency = DefaultIdemCapacity
	}
	if cfg.MaxEscrows == 0 {
		cfg.MaxEscrows = DefaultEscrowCapacity
	}
	if cfg.RetentionTicks == 0 {
		cfg.RetentionTicks = DefaultRetention
	}
	if cfg.Approvers == nil {
		cfg.Approvers = map[[16]byte]ed25519.PublicKey{}
	}
	var pending *authorityState
	if cfg.StatePath != "" {
		st, err := loadAuthorityState(cfg.StatePath)
		if err != nil {
			return nil, err
		}
		pending = st
	}
	return &MutationAuthority{
		cfg:          cfg,
		highestToken: map[uint64]uint64{},
		idem:         map[[16]byte]*idemRecord{},
		escrows:      map[[16]byte]*escrowRecord{},
		pendingState: pending,
		circuit:      &VelocityCircuit{},
	}, nil
}

func (a *MutationAuthority) Snapshot() *Snapshot { return a.snap.Load() }

func (a *MutationAuthority) tickLocked() (uint64, *Error) {
	now := a.cfg.Tick.NowTick()
	if now < a.currentTick {
		return 0, errCode(ErrTickRegression, "monotonic tick regressed")
	}
	a.currentTick = now
	return now, nil
}

// ApplyPolicy validates and activates a compiled policy, advancing authority_epoch by 1.
func (a *MutationAuthority) ApplyPolicy(policyBytes []byte, nowTick uint64) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if nowTick < a.currentTick {
		return errCode(ErrTickRegression, "policy tick regressed")
	}
	p, err := ParsePolicy(policyBytes)
	if err != nil {
		return err
	}
	if a.policy == nil {
		if p.AuthorityEpoch != 1 {
			return errCode(ErrAuthorityEpoch, "initial authority epoch must be 1")
		}
	} else {
		if p.AuthorityEpoch != a.policy.AuthorityEpoch+1 {
			return errCode(ErrAuthorityEpoch, "authority epoch must increment by exactly 1")
		}
		if p.PolicyEpoch <= a.policy.PolicyEpoch {
			return errCode(ErrStaleEpoch, "policy epoch must increase")
		}
	}
	next := NewSnapshot(p, nowTick)
	if p.V2 != nil {
		a.circuit = NewVelocityCircuit(p.V2.Rules)
	} else {
		a.circuit = &VelocityCircuit{}
	}
	if old := a.snap.Load(); old != nil {
		next.WorkloadCount = old.WorkloadCount
		next.Workloads = old.Workloads
	}
	prevPolicy := a.policy
	a.policy = p
	if a.pendingState != nil {
		if rerr := a.restoreStateLocked(a.pendingState, next); rerr != nil {
			a.policy = prevPolicy
			return rerr
		}
		a.pendingState = nil
	}
	a.currentTick = nowTick
	a.leaseExpiresTick = nowTick + p.LeaseTTL
	a.lastRenewTick = nowTick
	a.snap.Store(next)
	if perr := a.persistLocked(); perr != nil {
		return perr
	}
	return nil
}

// RenewLease extends the authority lease from nowTick.
func (a *MutationAuthority) RenewLease(nowTick uint64) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if nowTick < a.currentTick {
		return errCode(ErrTickRegression, "renew tick regressed")
	}
	if a.policy == nil {
		return errCode(ErrPolicyUnavailable, "no policy active")
	}
	if nowTick >= a.leaseExpiresTick {
		return errCode(ErrLeaseExpired, "authority lease expired")
	}
	if nowTick-a.lastRenewTick < RenewMinInterval {
		return errCode(ErrLeaseRenewTooSoon, "renewal interval below 2000 ticks")
	}
	old := a.snap.Load()
	if old == nil {
		return errCode(ErrPolicyUnavailable, "no snapshot active")
	}
	next := *old
	next.CurrentTick = nowTick
	next.LeaseExpiresTick = nowTick + a.policy.LeaseTTL
	a.currentTick = nowTick
	a.leaseExpiresTick = next.LeaseExpiresTick
	a.lastRenewTick = nowTick
	a.snap.Store(&next)
	return nil
}

// CheckLease reports whether the authority can currently authorize mutations.
func (a *MutationAuthority) CheckLease(nowTick uint64) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	if a.policy == nil || a.snap.Load() == nil {
		return errCode(ErrPolicyUnavailable, "no policy active")
	}
	if nowTick < a.currentTick {
		return errCode(ErrTickRegression, "monotonic tick regressed")
	}
	if nowTick >= a.leaseExpiresTick {
		return errCode(ErrLeaseExpired, "authority lease expired")
	}
	return nil
}

// RecoverLease re-establishes a lapsed authority lease without resetting
// spend, rate, escrow, idempotency, or fencing high-water state. It is used
// after host suspend/stall clock jumps in long-lived serve processes.
func (a *MutationAuthority) RecoverLease(nowTick uint64) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	if a.policy == nil {
		return errCode(ErrPolicyUnavailable, "no policy active")
	}
	if nowTick < a.currentTick {
		return errCode(ErrTickRegression, "recover tick regressed")
	}
	old := a.snap.Load()
	if old == nil {
		return errCode(ErrPolicyUnavailable, "no snapshot active")
	}
	next := *old
	next.CurrentTick = nowTick
	next.LeaseExpiresTick = nowTick + a.policy.LeaseTTL
	a.currentTick = nowTick
	a.leaseExpiresTick = next.LeaseExpiresTick
	a.lastRenewTick = nowTick
	a.snap.Store(&next)
	return nil
}

func denyFor(req *EnvelopeView, snap *Snapshot, reason ReasonCode) DecisionResponse {
	var r DecisionResponse
	r.SetVersion(1)
	r.SetDecision(DecisionDeny)
	r.SetReason(reason)
	if req != nil {
		r.SetPolicyEpoch(req.PolicyEpoch)
		r.SetRequestDigest(req.RequestDigest)
	}
	if snap != nil {
		r.SetAuthorityEpoch(snap.AuthorityEpoch)
	}
	return r
}

func (a *MutationAuthority) nextTokenLocked(resourceID uint64) (uint64, *Error) {
	highest := a.highestToken[resourceID]
	if highest == math.MaxUint64 {
		return 0, errCode(ErrFencingExhausted, "fencing token space exhausted")
	}
	token := highest + 1
	// Tokens are consumed immediately and never reused, even on later denial.
	a.highestToken[resourceID] = token
	return token, nil
}

func snapshotWithSequence(snap *Snapshot, now uint64, workloadID [16]byte, sequence uint64) *Snapshot {
	next := *snap
	next.CurrentTick = now
	wi := next.findWorkload(workloadID)
	if wi >= 0 {
		next.Workloads[wi].LastSequence = sequence
	} else if next.WorkloadCount < MaxWorkloads {
		next.Workloads[next.WorkloadCount] = WorkloadState{WorkloadID: workloadID, LastSequence: sequence}
		next.WorkloadCount++
	}
	return &next
}

func snapshotWithCommit(snap *Snapshot, now uint64, resourceID uint64, amount int64, workloadID [16]byte, sequence uint64) *Snapshot {
	if snap.Rules2 != nil {
		next := withRuleUsage(snap, resourceID, amount)
		next.CurrentTick = now
		wi := next.findWorkload(workloadID)
		if wi >= 0 {
			next.Workloads[wi].LastSequence = sequence
		} else if next.WorkloadCount < MaxWorkloads {
			next.Workloads[next.WorkloadCount] = WorkloadState{WorkloadID: workloadID, LastSequence: sequence}
			next.WorkloadCount++
		}
		return next
	}
	next := *snap
	next.CurrentTick = now
	ri := next.findRule(resourceID)
	if ri >= 0 {
		next.Rules[ri].SpentMinor += amount
		next.Rules[ri].RateUsed++
	}
	wi := next.findWorkload(workloadID)
	if wi >= 0 {
		next.Workloads[wi].LastSequence = sequence
	} else if next.WorkloadCount < MaxWorkloads {
		next.Workloads[next.WorkloadCount] = WorkloadState{WorkloadID: workloadID, LastSequence: sequence}
		next.WorkloadCount++
	}
	return &next
}

// Submit processes an ActionEnvelope through idempotency, decision, fencing,
// durable receipt append, and snapshot publication.
func (a *MutationAuthority) Submit(env []byte) (DecisionResponse, *Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return denyFor(nil, a.snap.Load(), ReasonResourceExhausted), a.persistErr
	}
	now, err := a.tickLocked()
	if err != nil {
		return denyFor(nil, a.snap.Load(), ReasonLeaseExpired), err
	}
	snap := a.snap.Load()
	var req EnvelopeView
	if code := ParseEnvelopeInto(env, &req); code != ReasonOK {
		var resp DecisionResponse
		Decide(env, snap, &resp)
		return resp, nil
	}
	actionDigest := ActionDigest(env)

	if rec, exists := a.idem[req.IdempotencyKey]; exists {
		if rec.RequestDigest != req.RequestDigest {
			return denyFor(&req, snap, ReasonIdempotencyConflict), errCode(ErrIdempotencyConflict, "idempotency key bound to different digest")
		}
		proceed := false
		if rec.State == IdemEscrowPending && req.Opcode == OpcodeEscrowRelease {
			// A release intentionally shares the escrow key and request digest;
			// it is a state transition, not a duplicate of the escrow request.
			proceed = true
		}
		if !proceed {
			switch rec.State {
			case IdemCommitted:
				return rec.Response, nil
			case IdemPendingCommit:
				seq, found := a.cfg.Log.FindEntry(req.IdempotencyKey, rec.ActionDigest, rec.FencingToken)
				if found {
					a.finalizeCommitLocked(rec, seq, now)
					return rec.Response, nil
				}
				rec.State = IdemAborted
				delete(a.idem, req.IdempotencyKey)
			case IdemEscrowPending:
				esc := a.escrows[req.IdempotencyKey]
				if esc != nil && (esc.State == EscrowExpired || now >= esc.ExpiresTick) {
					if esc.State != EscrowExpired {
						esc.State = EscrowExpired
					}
					rec.State = IdemEscrowExpired
					return denyFor(&req, snap, ReasonEscrowExpired), errCode(ErrEscrowExpired, "escrow expired")
				}
				return rec.Response, nil
			case IdemEscrowExpired:
				return denyFor(&req, snap, ReasonEscrowExpired), errCode(ErrEscrowExpired, "escrow expired")
			case IdemAborted:
				delete(a.idem, req.IdempotencyKey)
			}
		}
	}

	var resp DecisionResponse
	Decide(env, snap, &resp)
	if resp.Decision() == DecisionDeny {
		return resp, nil
	}
	if a.circuit != nil && a.circuit.HasRules() && (req.Opcode == OpcodeAuthorizeMutation || req.Opcode == OpcodeEscrowRelease) {
		if a.circuit.Evaluate(req.WorkloadID, req.ResourceID, now, uint64(req.AmountMinor)) {
			deny := denyFor(&req, snap, ReasonVelocityTripped)
			if seq := a.cfg.Log.NextSequence(); seq != 0 && seq <= math.MaxInt64 {
				entry := ReceiptEntry{
					PrevEntryHash: a.cfg.Log.LastLeafHash(), Sequence: seq,
					ActionDigest: actionDigest, DecisionDigest: deny.DecisionDigest(),
					PolicyHash: snap.PolicyHash, FencingToken: 0, IdempotencyKey: req.IdempotencyKey,
					AuthorityEpoch: snap.AuthorityEpoch, OutcomeCode: OutcomeFailed,
				}
				if _, aerr := a.cfg.Log.AppendDurable(&entry); aerr == nil {
					deny.SetReceiptSeq(seq)
				}
			}
			if a.cfg.OnCircuitTripped != nil {
				a.cfg.OnCircuitTripped(req.WorkloadID, req.ResourceID, 0, 0)
			}
			_ = a.persistLocked()
			return deny, nil
		}
	}
	if now >= a.leaseExpiresTick || snap == nil || now >= snap.LeaseExpiresTick {
		return denyFor(&req, snap, ReasonLeaseExpired), nil
	}
	if len(a.idem) >= a.cfg.MaxIdempotency {
		return denyFor(&req, snap, ReasonResourceExhausted), errCode(ErrIdempotencyTableFull, "idempotency table full")
	}
	if snap.findWorkload(req.WorkloadID) < 0 && snap.WorkloadCount >= MaxWorkloads {
		return denyFor(&req, snap, ReasonResourceExhausted), errCode(ErrResourceExhausted, "workload table full")
	}

	var outResp DecisionResponse
	var outErr *Error
	switch req.Opcode {
	case OpcodeAuthorizeRead:
		return resp, nil
	case OpcodeEscrowRelease:
		outResp, outErr = a.handleReleaseLocked(&req, actionDigest, snap, now, resp)
	case OpcodeAuthorizeMutation:
		if resp.Decision() == DecisionEscrow {
			outResp, outErr = a.handleEscrowLocked(&req, actionDigest, snap, now, resp)
		} else {
			outResp, outErr = a.handleAllowLocked(&req, actionDigest, snap, now, resp)
		}
	default:
		return denyFor(&req, snap, ReasonUnknownOpcode), errCode(ErrMalformed, "unknown opcode")
	}
	if outErr == nil && outResp.Decision() != DecisionDeny {
		if rec := a.idem[req.IdempotencyKey]; rec != nil {
			rec.Envelope = append([]byte(nil), env...)
		}
		if perr := a.persistLocked(); perr != nil {
			return denyFor(&req, a.snap.Load(), ReasonResourceExhausted), perr
		}
	}
	return outResp, outErr
}

// EnvelopeFor returns a copy of the last committed ActionEnvelope bound to an
// idempotency key. It lets gateway and proxy paths replay the exact authority
// envelope through the egress pipeline without generating a conflicting one.
func (a *MutationAuthority) EnvelopeFor(idem [16]byte) ([]byte, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.idem[idem]
	if rec == nil || len(rec.Envelope) == 0 {
		return nil, false
	}
	return append([]byte(nil), rec.Envelope...), true
}

func (a *MutationAuthority) handleAllowLocked(req *EnvelopeView, actionDigest [32]byte, snap *Snapshot, now uint64, resp DecisionResponse) (DecisionResponse, *Error) {
	token, err := a.nextTokenLocked(req.ResourceID)
	if err != nil {
		return denyFor(req, snap, ReasonResourceExhausted), err
	}
	seq := a.cfg.Log.NextSequence()
	if seq == 0 || seq > math.MaxInt64 {
		return denyFor(req, snap, ReasonResourceExhausted), errCode(ErrResourceExhausted, "receipt sequence exhausted")
	}
	resp.SetFencingToken(token)
	resp.SetReceiptSeq(seq)
	rec := &idemRecord{
		Key:             req.IdempotencyKey,
		RequestDigest:   req.RequestDigest,
		ActionDigest:    actionDigest,
		State:           IdemPendingCommit,
		FencingToken:    token,
		Response:        resp,
		ReceiptSeq:      seq,
		CreatedTick:     now,
		AmountMinor:     req.AmountMinor,
		ResourceID:      req.ResourceID,
		WorkloadID:      req.WorkloadID,
		RequestSequence: req.Sequence,
		PolicyEpoch:     snap.PolicyEpoch,
		AuthorityEpoch:  snap.AuthorityEpoch,
	}
	a.idem[req.IdempotencyKey] = rec
	entry := ReceiptEntry{
		PrevEntryHash:  a.cfg.Log.LastLeafHash(),
		Sequence:       seq,
		ActionDigest:   actionDigest,
		DecisionDigest: resp.DecisionDigest(),
		PolicyHash:     snap.PolicyHash,
		FencingToken:   token,
		IdempotencyKey: req.IdempotencyKey,
		AuthorityEpoch: snap.AuthorityEpoch,
		OutcomeCode:    OutcomeCommitted,
	}
	appended, aerr := a.cfg.Log.AppendDurable(&entry)
	if aerr != nil {
		return denyFor(req, snap, reasonForAppendError(aerr)), aerr
	}
	if appended != seq {
		return denyFor(req, snap, ReasonReceiptMalformed), errCode(ErrReceiptUnavailable, "log sequence mismatch")
	}
	rec.State = IdemCommitted
	next := snapshotWithCommit(snap, now, req.ResourceID, req.AmountMinor, req.WorkloadID, req.Sequence)
	rec.Applied = true
	a.snap.Store(next)
	return resp, nil
}

func reasonForAppendError(err *Error) ReasonCode {
	if err == nil {
		return ReasonReceiptMalformed
	}
	switch err.Code {
	case ErrQueueFull:
		return ReasonQueueFull
	case ErrCheckpointNoQuorum:
		return ReasonCheckpointNoQuorum
	case ErrReceiptMalformed:
		return ReasonReceiptMalformed
	default:
		return ReasonResourceExhausted
	}
}

func (a *MutationAuthority) handleEscrowLocked(req *EnvelopeView, actionDigest [32]byte, snap *Snapshot, now uint64, resp DecisionResponse) (DecisionResponse, *Error) {
	if len(a.escrows) >= a.cfg.MaxEscrows {
		return denyFor(req, snap, ReasonResourceExhausted), errCode(ErrEscrowTableFull, "escrow table full")
	}
	if now > math.MaxUint64-snap.MaxEscrowTicks {
		return denyFor(req, snap, ReasonResourceExhausted), errCode(ErrResourceExhausted, "escrow expiry overflow")
	}
	token, err := a.nextTokenLocked(req.ResourceID)
	if err != nil {
		return denyFor(req, snap, ReasonResourceExhausted), err
	}
	expires := now + snap.MaxEscrowTicks
	resp.SetFencingToken(token)
	resp.SetReceiptSeq(0)
	rec := &idemRecord{
		Key:             req.IdempotencyKey,
		RequestDigest:   req.RequestDigest,
		ActionDigest:    actionDigest,
		State:           IdemEscrowPending,
		FencingToken:    token,
		Response:        resp,
		CreatedTick:     now,
		AmountMinor:     req.AmountMinor,
		ResourceID:      req.ResourceID,
		WorkloadID:      req.WorkloadID,
		RequestSequence: req.Sequence,
		PolicyEpoch:     snap.PolicyEpoch,
		AuthorityEpoch:  snap.AuthorityEpoch,
	}
	esc := &escrowRecord{
		RequestDigest:   req.RequestDigest,
		IdempotencyKey:  req.IdempotencyKey,
		FencingToken:    token,
		PolicyEpoch:     snap.PolicyEpoch,
		AuthorityEpoch:  snap.AuthorityEpoch,
		ExpiresTick:     expires,
		AmountMinor:     req.AmountMinor,
		ResourceID:      req.ResourceID,
		WorkloadID:      req.WorkloadID,
		RequestSequence: req.Sequence,
		ActionDigest:    actionDigest,
		State:           EscrowPending,
		Response:        resp,
	}
	a.idem[req.IdempotencyKey] = rec
	a.escrows[req.IdempotencyKey] = esc
	next := snapshotWithSequence(snap, now, req.WorkloadID, req.Sequence)
	a.snap.Store(next)
	return resp, nil
}

func (a *MutationAuthority) handleReleaseLocked(req *EnvelopeView, actionDigest [32]byte, snap *Snapshot, now uint64, resp DecisionResponse) (DecisionResponse, *Error) {
	if req.FencingToken == 0 {
		return denyFor(req, snap, ReasonFencingRegression), errCode(ErrFencingRegression, "release token zero")
	}
	esc := a.escrows[req.IdempotencyKey]
	if esc == nil {
		return denyFor(req, snap, ReasonEscrowInvalid), errCode(ErrEscrowNotFound, "escrow not found")
	}
	if esc.RequestDigest != req.RequestDigest ||
		esc.WorkloadID != req.WorkloadID ||
		esc.ResourceID != req.ResourceID ||
		esc.AmountMinor != req.AmountMinor ||
		esc.PolicyEpoch != req.PolicyEpoch ||
		esc.AuthorityEpoch != snap.AuthorityEpoch ||
		esc.FencingToken != req.FencingToken {
		return denyFor(req, snap, ReasonEscrowInvalid), errCode(ErrEscrowInvalid, "release does not match escrow")
	}
	switch esc.State {
	case EscrowExpired:
		return denyFor(req, snap, ReasonEscrowExpired), errCode(ErrEscrowExpired, "escrow expired")
	case EscrowApproved:
		if now >= esc.ExpiresTick {
			esc.State = EscrowExpired
			if rec := a.idem[req.IdempotencyKey]; rec != nil {
				rec.State = IdemEscrowExpired
			}
			return denyFor(req, snap, ReasonEscrowExpired), errCode(ErrEscrowExpired, "escrow expired")
		}
	case EscrowPending:
		if now >= esc.ExpiresTick {
			esc.State = EscrowExpired
			if rec := a.idem[req.IdempotencyKey]; rec != nil {
				rec.State = IdemEscrowExpired
			}
			return denyFor(req, snap, ReasonEscrowExpired), errCode(ErrEscrowExpired, "escrow expired")
		}
		return denyFor(req, snap, ReasonEscrowInvalid), errCode(ErrEscrowInvalid, "escrow not approved")
	default:
		return denyFor(req, snap, ReasonEscrowInvalid), errCode(ErrEscrowInvalid, "escrow not releasable")
	}
	if a.highestToken[req.ResourceID] != req.FencingToken {
		return denyFor(req, snap, ReasonFencingRegression), errCode(ErrFencingRegression, "stale fencing token")
	}
	seq := a.cfg.Log.NextSequence()
	if seq == 0 || seq > math.MaxInt64 {
		return denyFor(req, snap, ReasonResourceExhausted), errCode(ErrResourceExhausted, "receipt sequence exhausted")
	}
	resp.SetFencingToken(req.FencingToken)
	resp.SetReceiptSeq(seq)
	rec := a.idem[req.IdempotencyKey]
	if rec == nil {
		rec = &idemRecord{
			Key:             req.IdempotencyKey,
			RequestDigest:   req.RequestDigest,
			ActionDigest:    actionDigest,
			FencingToken:    req.FencingToken,
			CreatedTick:     now,
			AmountMinor:     req.AmountMinor,
			ResourceID:      req.ResourceID,
			WorkloadID:      req.WorkloadID,
			RequestSequence: req.Sequence,
			PolicyEpoch:     snap.PolicyEpoch,
			AuthorityEpoch:  snap.AuthorityEpoch,
		}
		a.idem[req.IdempotencyKey] = rec
	}
	rec.ActionDigest = actionDigest
	rec.State = IdemPendingCommit
	rec.Response = resp
	rec.ReceiptSeq = seq
	entry := ReceiptEntry{
		PrevEntryHash:  a.cfg.Log.LastLeafHash(),
		Sequence:       seq,
		ActionDigest:   actionDigest,
		DecisionDigest: resp.DecisionDigest(),
		PolicyHash:     snap.PolicyHash,
		FencingToken:   req.FencingToken,
		IdempotencyKey: req.IdempotencyKey,
		AuthorityEpoch: snap.AuthorityEpoch,
		OutcomeCode:    OutcomeCommitted,
	}
	appended, aerr := a.cfg.Log.AppendDurable(&entry)
	if aerr != nil {
		return denyFor(req, snap, reasonForAppendError(aerr)), aerr
	}
	if appended != seq {
		return denyFor(req, snap, ReasonReceiptMalformed), errCode(ErrReceiptUnavailable, "log sequence mismatch")
	}
	rec.State = IdemCommitted
	esc.State = EscrowCommitted
	next := snapshotWithCommit(snap, now, req.ResourceID, req.AmountMinor, req.WorkloadID, req.Sequence)
	rec.Applied = true
	a.snap.Store(next)
	return resp, nil
}

func (a *MutationAuthority) finalizeCommitLocked(rec *idemRecord, seq uint64, now uint64) {
	rec.State = IdemCommitted
	rec.ReceiptSeq = seq
	rec.Response.SetReceiptSeq(seq)
	if esc := a.escrows[rec.Key]; esc != nil {
		esc.State = EscrowCommitted
	}
	if !rec.Applied {
		if snap := a.snap.Load(); snap != nil {
			next := snapshotWithCommit(snap, now, rec.ResourceID, rec.AmountMinor, rec.WorkloadID, rec.RequestSequence)
			a.snap.Store(next)
			rec.Applied = true
		}
	}
}

// Approve verifies and binds a signed approval to a pending escrow.
func (a *MutationAuthority) Approve(approvalBytes []byte) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.approveLocked(approvalBytes)
}

// ApproveWithOperator verifies a detached Ed25519 operator approval
// (SPEC-042 R2) inside the custodian before binding the approver signature.
// Workspaces without an operator_approval_pubkey keep legacy behavior and
// must call Approve.
func (a *MutationAuthority) ApproveWithOperator(op *OperatorApproval, approvalBytes []byte) *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	if len(a.cfg.OperatorApprovalPubkey) != ed25519.PublicKeySize {
		return errCode(ErrApprovalInvalid, "operator approval key not configured")
	}
	appr, perr := ParseApproval(approvalBytes)
	if perr != nil {
		return errCode(ErrApprovalInvalid, "approval malformed")
	}
	nowUnix := int64(0)
	if a.cfg.NowUnix != nil {
		nowUnix = a.cfg.NowUnix()
	}
	if verr := VerifyOperatorApproval(a.cfg.OperatorApprovalPubkey, op, a.cfg.WorkspaceID,
		hex.EncodeToString(appr.IdempotencyKey[:]), appr.RequestDigest, nowUnix); verr != nil {
		return verr
	}
	return a.approveLocked(approvalBytes)
}

func (a *MutationAuthority) approveLocked(approvalBytes []byte) *Error {
	if a.persistErr != nil {
		return a.persistErr
	}
	now, err := a.tickLocked()
	if err != nil {
		return err
	}
	appr, perr := ParseApproval(approvalBytes)
	if perr != nil {
		return errCode(ErrApprovalInvalid, "approval malformed")
	}
	pub, ok := a.cfg.Approvers[appr.ApproverID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return errCode(ErrApprovalInvalid, "approver not registered")
	}
	if _, verr := VerifyApproval(approvalBytes, pub); verr != nil {
		return errCode(ErrApprovalInvalid, "approval signature invalid")
	}
	esc := a.escrows[appr.IdempotencyKey]
	if esc == nil {
		return errCode(ErrEscrowNotFound, "escrow not found")
	}
	digest := ApprovalDigest(approvalBytes)
	if esc.State == EscrowExpired || now >= esc.ExpiresTick {
		if esc.State != EscrowExpired {
			esc.State = EscrowExpired
			if rec := a.idem[appr.IdempotencyKey]; rec != nil {
				rec.State = IdemEscrowExpired
			}
		}
		return errCode(ErrEscrowExpired, "escrow expired")
	}
	if esc.State == EscrowApproved || esc.State == EscrowCommitted {
		if esc.HasApproval && esc.ApprovalDigest == digest {
			return nil
		}
		return errCode(ErrEscrowInvalid, "escrow already approved with different approval")
	}
	if esc.State != EscrowPending {
		return errCode(ErrEscrowInvalid, "escrow not pending")
	}
	if now >= appr.ExpiresTick {
		return errCode(ErrApprovalExpired, "approval expired")
	}
	if appr.RequestDigest != esc.RequestDigest ||
		appr.FencingToken != esc.FencingToken ||
		appr.PolicyEpoch != esc.PolicyEpoch ||
		appr.AuthorityEpoch != esc.AuthorityEpoch ||
		appr.ExpiresTick != esc.ExpiresTick {
		return errCode(ErrEscrowInvalid, "approval does not match escrow")
	}
	snap := a.snap.Load()
	if snap == nil || snap.PolicyEpoch != esc.PolicyEpoch || snap.AuthorityEpoch != esc.AuthorityEpoch {
		return errCode(ErrEscrowInvalid, "policy epoch changed since escrow")
	}
	esc.State = EscrowApproved
	esc.ApprovalDigest = digest
	esc.HasApproval = true
	if perr := a.persistLocked(); perr != nil {
		return perr
	}
	return nil
}

// AutoReleaseEscrow releases a pending or approved escrow without a human
// approval signature (SPEC-025 autonomous escrow ticket). It appends a durable
// committed receipt and updates spend/rate accounting exactly once.
func (a *MutationAuthority) AutoReleaseEscrow(idem [16]byte, now uint64) (DecisionResponse, *Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return DecisionResponse{}, a.persistErr
	}
	nowTick, err := a.tickLocked()
	if err != nil {
		return DecisionResponse{}, err
	}
	if nowTick > now {
		now = nowTick
	}
	esc := a.escrows[idem]
	if esc == nil {
		return DecisionResponse{}, errCode(ErrEscrowNotFound, "escrow not found")
	}
	rec := a.idem[idem]
	switch esc.State {
	case EscrowCommitted:
		if rec != nil {
			return rec.Response, nil
		}
		return DecisionResponse{}, errCode(ErrEscrowInvalid, "escrow already committed")
	case EscrowExpired:
		return DecisionResponse{}, errCode(ErrEscrowExpired, "escrow expired")
	case EscrowPending, EscrowApproved:
		if now >= esc.ExpiresTick {
			esc.State = EscrowExpired
			if rec != nil {
				rec.State = IdemEscrowExpired
			}
			_ = a.persistLocked()
			return DecisionResponse{}, errCode(ErrEscrowExpired, "escrow expired")
		}
	default:
		return DecisionResponse{}, errCode(ErrEscrowInvalid, "escrow not releasable")
	}
	if a.highestToken[esc.ResourceID] != esc.FencingToken {
		return DecisionResponse{}, errCode(ErrFencingRegression, "stale fencing token")
	}
	seq := a.cfg.Log.NextSequence()
	if seq == 0 || seq > math.MaxInt64 {
		return DecisionResponse{}, errCode(ErrResourceExhausted, "receipt sequence exhausted")
	}
	var resp DecisionResponse
	resp.SetVersion(1)
	resp.SetDecision(DecisionAllow)
	resp.SetReason(ReasonOK)
	resp.SetPolicyEpoch(esc.PolicyEpoch)
	resp.SetAuthorityEpoch(esc.AuthorityEpoch)
	resp.SetFencingToken(esc.FencingToken)
	resp.SetReceiptSeq(seq)
	resp.SetRequestDigest(esc.RequestDigest)
	if rec == nil {
		rec = &idemRecord{
			Key: idem, RequestDigest: esc.RequestDigest, ActionDigest: esc.ActionDigest,
			FencingToken: esc.FencingToken, CreatedTick: now, AmountMinor: esc.AmountMinor,
			ResourceID: esc.ResourceID, WorkloadID: esc.WorkloadID,
			RequestSequence: esc.RequestSequence, PolicyEpoch: esc.PolicyEpoch,
			AuthorityEpoch: esc.AuthorityEpoch,
		}
		a.idem[idem] = rec
	}
	entry := ReceiptEntry{
		PrevEntryHash: a.cfg.Log.LastLeafHash(), Sequence: seq,
		ActionDigest: esc.ActionDigest, DecisionDigest: resp.DecisionDigest(),
		PolicyHash: a.snap.Load().PolicyHash, FencingToken: esc.FencingToken,
		IdempotencyKey: idem, AuthorityEpoch: esc.AuthorityEpoch, OutcomeCode: OutcomeCommitted,
	}
	appended, aerr := a.cfg.Log.AppendDurable(&entry)
	if aerr != nil {
		return denyFor(nil, a.snap.Load(), reasonForAppendError(aerr)), aerr
	}
	if appended != seq {
		return denyFor(nil, a.snap.Load(), ReasonReceiptMalformed), errCode(ErrReceiptUnavailable, "log sequence mismatch")
	}
	esc.State = EscrowCommitted
	rec.State = IdemCommitted
	rec.Response = resp
	rec.ReceiptSeq = seq
	if snap := a.snap.Load(); snap != nil && !rec.Applied {
		next := snapshotWithCommit(snap, now, esc.ResourceID, esc.AmountMinor, esc.WorkloadID, esc.RequestSequence)
		a.snap.Store(next)
		rec.Applied = true
	}
	if perr := a.persistLocked(); perr != nil {
		return resp, perr
	}
	return resp, nil
}

// CircuitStatus returns the current velocity circuit status entries.
func (a *MutationAuthority) CircuitStatus() []CircuitStatusEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.circuit == nil {
		return nil
	}
	return a.circuit.Status()
}

// ResetCircuit clears the velocity circuit trip for a lease scope (32 hex
// chars) or all scopes when scopeHex is empty or "all".
func (a *MutationAuthority) ResetCircuit(scopeHex string) (bool, *Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return false, a.persistErr
	}
	if a.circuit == nil {
		return false, nil
	}
	if scopeHex == "" || scopeHex == "all" {
		a.circuit.ResetAll()
		return true, a.persistLocked()
	}
	raw, err := hexDecode16(scopeHex)
	if err != nil {
		return false, err
	}
	reset := a.circuit.ResetScope(raw)
	if reset {
		if perr := a.persistLocked(); perr != nil {
			return false, perr
		}
	}
	return reset, nil
}

func hexDecode16(s string) ([16]byte, *Error) {
	var out [16]byte
	if len(s) != 32 {
		return out, errCode(ErrInvalidArgument, "lease id must be 32 hex chars")
	}
	for i := 0; i < 16; i++ {
		hi, ok1 := hexNibble(s[i*2])
		lo, ok2 := hexNibble(s[i*2+1])
		if !ok1 || !ok2 {
			return out, errCode(ErrInvalidArgument, "lease id must be hex")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Recover reconciles PENDING_COMMIT records against the durable log and
// expires or aborts escrows that never committed.
func (a *MutationAuthority) Recover() *Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.persistErr != nil {
		return a.persistErr
	}
	now, err := a.tickLocked()
	if err != nil {
		return err
	}
	for key, rec := range a.idem {
		if rec.Key == ([16]byte{}) {
			rec.Key = key
		}
		switch rec.State {
		case IdemPendingCommit:
			seq, found := a.cfg.Log.FindEntry(key, rec.ActionDigest, rec.FencingToken)
			if found {
				a.finalizeCommitLocked(rec, seq, now)
			} else {
				rec.State = IdemAborted
			}
		case IdemEscrowPending:
			if esc := a.escrows[key]; esc != nil && (esc.State == EscrowPending || esc.State == EscrowApproved) {
				if esc.State != EscrowApproved {
					if now >= esc.ExpiresTick {
						esc.State = EscrowExpired
						rec.State = IdemEscrowExpired
					} else {
						esc.State = EscrowAborted
						rec.State = IdemAborted
					}
				} else {
					esc.State = EscrowAborted
					rec.State = IdemAborted
				}
			}
		}
	}
	for key, esc := range a.escrows {
		if esc.State == EscrowPending || esc.State == EscrowApproved {
			if now >= esc.ExpiresTick {
				esc.State = EscrowExpired
				if rec := a.idem[key]; rec != nil && rec.State == IdemEscrowPending {
					rec.State = IdemEscrowExpired
				}
			} else {
				esc.State = EscrowAborted
				if rec := a.idem[key]; rec != nil && rec.State == IdemEscrowPending {
					rec.State = IdemAborted
				}
			}
		}
	}
	// Purge terminal idempotency records past retention.
	for key, rec := range a.idem {
		terminal := rec.State == IdemCommitted || rec.State == IdemAborted || rec.State == IdemEscrowExpired
		if terminal && now >= rec.CreatedTick && now-rec.CreatedTick >= a.cfg.RetentionTicks {
			delete(a.idem, key)
		}
	}
	if perr := a.persistLocked(); perr != nil {
		return perr
	}
	return nil
}
