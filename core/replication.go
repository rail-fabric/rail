// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Multi-node fencing, idempotency, spend, and rate replication (SPEC-007 §3.9).
//
// The replication protocol is a deterministic, Raft-style replicated log over
// a finite state machine. Time is driven exclusively by BootTick values passed
// to Tick and Propose, so tests and model checks are deterministic. Network
// delivery is synchronous through ReplicaTransport; an in-memory transport
// with partition simulation is provided for tests and `rail selftest
// --multi-node`.
//
// Safety properties:
//   - At most one leader per term; a leader commits only entries replicated to
//     a majority of the configured replicas.
//   - Terms and fencing tokens are strictly monotonic; stale leaders and stale
//     worker nodes fail closed with FENCING_REGRESSION.
//   - Idempotency reservations are replicated before an effect may be
//     acknowledged; duplicate reservations with the same digest return the
//     existing state, conflicting digests return IDEMPOTENCY_CONFLICT.
//   - Spend and rate counters are applied deterministically in log order, so
//     all replicas converge to identical counters under retries and
//     partitions.

type ReplicaID uint64

type ReplicaRole uint8

const (
	RoleFollower  ReplicaRole = 0
	RoleCandidate ReplicaRole = 1
	RoleLeader    ReplicaRole = 2
)

// FrontierOpKind identifies replicated state-machine operations.
type FrontierOpKind uint8

const (
	OpNoop               FrontierOpKind = 0
	OpAcquireFencing     FrontierOpKind = 1
	OpReserveIdempotency FrontierOpKind = 2
	OpCommitIdempotency  FrontierOpKind = 3
	OpSpend              FrontierOpKind = 4
	OpRate               FrontierOpKind = 5
)

// FrontierOp is one deterministic state-machine command.
type FrontierOp struct {
	Kind       FrontierOpKind
	Shard      uint64
	Key        [16]byte
	Digest     [32]byte
	ResourceID uint64
	Amount     int64
	Limit      int64
	NodeID     ReplicaID
	Token      uint64
	Class      uint8
}

// ReplicaEntry is one log entry.
type ReplicaEntry struct {
	Index uint64
	Term  uint64
	Op    FrontierOp
}

// IdempotencyState is the replicated lifecycle of an idempotency key.
type IdempotencyState uint8

const (
	IdempotencyPending   IdempotencyState = 1
	IdempotencyCommitted IdempotencyState = 2
)

type FrontierIdemKey struct {
	Shard uint64
	Key   [16]byte
}

type FrontierIdemRecord struct {
	State  IdempotencyState
	Digest [32]byte
	Class  uint8
}

// FrontierState is the deterministic replicated state machine. Callers MUST
// treat snapshots returned by FrontierStateSnapshot as read-only.
type FrontierState struct {
	FencingToken map[uint64]uint64
	FencingOwner map[ReplicaID]uint64
	OwnerOfShard map[uint64]ReplicaID
	Idem         map[FrontierIdemKey]FrontierIdemRecord
	Spent        map[uint64]int64
	Rate         map[uint64]uint64
}

func newFrontierState() *FrontierState {
	return &FrontierState{
		FencingToken: map[uint64]uint64{},
		FencingOwner: map[ReplicaID]uint64{},
		OwnerOfShard: map[uint64]ReplicaID{},
		Idem:         map[FrontierIdemKey]FrontierIdemRecord{},
		Spent:        map[uint64]int64{},
		Rate:         map[uint64]uint64{},
	}
}

// Clone returns a deep copy suitable for read-only inspection.
func (s *FrontierState) Clone() *FrontierState {
	if s == nil {
		return newFrontierState()
	}
	c := newFrontierState()
	for k, v := range s.FencingToken {
		c.FencingToken[k] = v
	}
	for k, v := range s.FencingOwner {
		c.FencingOwner[k] = v
	}
	for k, v := range s.OwnerOfShard {
		c.OwnerOfShard[k] = v
	}
	for k, v := range s.Idem {
		c.Idem[k] = v
	}
	for k, v := range s.Spent {
		c.Spent[k] = v
	}
	for k, v := range s.Rate {
		c.Rate[k] = v
	}
	return c
}

// Apply executes one operation deterministically. The same log applied to
// identical initial states yields identical states and errors on every
// replica.
func (s *FrontierState) Apply(op FrontierOp) *Error {
	switch op.Kind {
	case OpNoop:
		return nil
	case OpAcquireFencing:
		if op.Token == 0 || op.NodeID == 0 {
			return errCode(ErrInvalidArgument, "fencing op fields")
		}
		cur := s.FencingToken[op.Shard]
		if op.Token < cur {
			return errCode(ErrFencingRegression, "fencing token regression")
		}
		if op.Token == cur {
			if s.OwnerOfShard[op.Shard] == op.NodeID {
				return nil
			}
			return errCode(ErrFencingRegression, "fencing token already owned")
		}
		if s.FencingOwner[op.NodeID] != 0 && s.FencingOwner[op.NodeID] != op.Shard {
			return errCode(ErrFencingRegression, "node owns another shard")
		}
		if old := s.OwnerOfShard[op.Shard]; old != 0 {
			delete(s.FencingOwner, old)
		}
		s.FencingToken[op.Shard] = op.Token
		s.OwnerOfShard[op.Shard] = op.NodeID
		s.FencingOwner[op.NodeID] = op.Shard
		return nil
	case OpReserveIdempotency:
		if isZero16(op.Key) || isZero32(op.Digest) {
			return errCode(ErrInvalidArgument, "idempotency op fields")
		}
		k := FrontierIdemKey{Shard: op.Shard, Key: op.Key}
		if rec, ok := s.Idem[k]; ok {
			if rec.Digest != op.Digest {
				return errCode(ErrIdempotencyConflict, "idempotency digest conflict")
			}
			return nil
		}
		s.Idem[k] = FrontierIdemRecord{State: IdempotencyPending, Digest: op.Digest, Class: op.Class}
		return nil
	case OpCommitIdempotency:
		if isZero16(op.Key) {
			return errCode(ErrInvalidArgument, "idempotency commit key")
		}
		k := FrontierIdemKey{Shard: op.Shard, Key: op.Key}
		rec, ok := s.Idem[k]
		if !ok {
			return errCode(ErrIdempotencyConflict, "idempotency commit unknown")
		}
		if !isZero32(op.Digest) && rec.Digest != op.Digest {
			return errCode(ErrIdempotencyConflict, "idempotency commit digest")
		}
		rec.State = IdempotencyCommitted
		s.Idem[k] = rec
		return nil
	case OpSpend:
		if op.Amount <= 0 || op.Limit < 0 {
			return errCode(ErrInvalidArgument, "spend op fields")
		}
		cur := s.Spent[op.ResourceID]
		if op.Amount > op.Limit-cur {
			return errCode(ErrResourceExhausted, "spend limit exceeded")
		}
		s.Spent[op.ResourceID] = cur + op.Amount
		return nil
	case OpRate:
		if op.Amount <= 0 || op.Limit < 0 {
			return errCode(ErrInvalidArgument, "rate op fields")
		}
		cur := s.Rate[op.ResourceID]
		limit := uint64(op.Limit)
		if cur >= limit || uint64(op.Amount) > limit-cur {
			return errCode(ErrResourceExhausted, "rate limit exceeded")
		}
		s.Rate[op.ResourceID] = cur + uint64(op.Amount)
		return nil
	default:
		return errCode(ErrMalformed, "unknown frontier op")
	}
}

// ReplicaHardState is persisted before replying to RPCs.
type ReplicaHardState struct {
	Term        uint64
	VotedFor    ReplicaID
	CommitIndex uint64
}

// ReplicaStorage persists Raft hard state and the replicated log.
type ReplicaStorage interface {
	SaveHardState(hs ReplicaHardState) *Error
	SaveLog(entries []ReplicaEntry) *Error
	Load() (ReplicaHardState, []ReplicaEntry, *Error)
}

// MemoryReplicaStorage is an in-memory storage implementation for tests.
type MemoryReplicaStorage struct {
	mu      sync.Mutex
	hs      ReplicaHardState
	entries []ReplicaEntry
}

func (m *MemoryReplicaStorage) SaveHardState(hs ReplicaHardState) *Error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hs = hs
	return nil
}

func (m *MemoryReplicaStorage) SaveLog(entries []ReplicaEntry) *Error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append([]ReplicaEntry(nil), entries...)
	return nil
}

func (m *MemoryReplicaStorage) Load() (ReplicaHardState, []ReplicaEntry, *Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hs, append([]ReplicaEntry(nil), m.entries...), nil
}

const replicaFileMagic = "RAILREP2"

// FileReplicaStorage stores hard state and the log in a single file replaced
// atomically (write temp, fsync, rename).
type FileReplicaStorage struct {
	Path string
	mu   sync.Mutex
}

func (f *FileReplicaStorage) save(hs ReplicaHardState, entries []ReplicaEntry) *Error {
	buf := make([]byte, 0, 64+len(entries)*160)
	buf = append(buf, replicaFileMagic...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], hs.Term)
	buf = append(buf, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(hs.VotedFor))
	buf = append(buf, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], hs.CommitIndex)
	buf = append(buf, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:4], uint32(len(entries)))
	buf = append(buf, tmp[:4]...)
	for _, e := range entries {
		binary.LittleEndian.PutUint64(tmp[:], e.Index)
		buf = append(buf, tmp[:]...)
		binary.LittleEndian.PutUint64(tmp[:], e.Term)
		buf = append(buf, tmp[:]...)
		buf = append(buf, byte(e.Op.Kind))
		binary.LittleEndian.PutUint64(tmp[:], e.Op.Shard)
		buf = append(buf, tmp[:]...)
		buf = append(buf, e.Op.Key[:]...)
		buf = append(buf, e.Op.Digest[:]...)
		binary.LittleEndian.PutUint64(tmp[:], e.Op.ResourceID)
		buf = append(buf, tmp[:]...)
		binary.LittleEndian.PutUint64(tmp[:], uint64(e.Op.Amount))
		buf = append(buf, tmp[:]...)
		binary.LittleEndian.PutUint64(tmp[:], uint64(e.Op.Limit))
		buf = append(buf, tmp[:]...)
		binary.LittleEndian.PutUint64(tmp[:], uint64(e.Op.NodeID))
		buf = append(buf, tmp[:]...)
		binary.LittleEndian.PutUint64(tmp[:], e.Op.Token)
		buf = append(buf, tmp[:]...)
		buf = append(buf, e.Op.Class)
	}
	dir := filepath.Dir(f.Path)
	tmpPath := f.Path + ".tmp"
	fh, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return errCode(ErrWALIOError, "replica storage open")
	}
	if _, werr := fh.Write(buf); werr != nil {
		_ = fh.Close()
		return errCode(ErrWALIOError, "replica storage write")
	}
	if serr := fh.Sync(); serr != nil {
		_ = fh.Close()
		return errCode(ErrWALIOError, "replica storage sync")
	}
	if cerr := fh.Close(); cerr != nil {
		return errCode(ErrWALIOError, "replica storage close")
	}
	if rerr := os.Rename(tmpPath, f.Path); rerr != nil {
		return errCode(ErrWALIOError, "replica storage rename")
	}
	if dfh, derr := os.Open(dir); derr == nil {
		_ = dfh.Sync()
		_ = dfh.Close()
	}
	return nil
}

func (f *FileReplicaStorage) SaveHardState(hs ReplicaHardState) *Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, entries, err := f.Load()
	if err != nil {
		return err
	}
	return f.save(hs, entries)
}

func (f *FileReplicaStorage) SaveLog(entries []ReplicaEntry) *Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	hs, _, err := f.Load()
	if err != nil {
		return err
	}
	return f.save(hs, entries)
}

func (f *FileReplicaStorage) Load() (ReplicaHardState, []ReplicaEntry, *Error) {
	var hs ReplicaHardState
	raw, err := os.ReadFile(f.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return hs, nil, nil
		}
		return hs, nil, errCode(ErrWALIOError, "replica storage read")
	}
	if len(raw) < 8+8+8+8+4 || string(raw[0:8]) != replicaFileMagic {
		return hs, nil, errCode(ErrWALCorrupt, "replica storage magic")
	}
	off := 8
	hs.Term = binary.LittleEndian.Uint64(raw[off : off+8])
	off += 8
	hs.VotedFor = ReplicaID(binary.LittleEndian.Uint64(raw[off : off+8]))
	off += 8
	hs.CommitIndex = binary.LittleEndian.Uint64(raw[off : off+8])
	off += 8
	count := binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	const entrySize = 8 + 8 + 1 + 8 + 16 + 32 + 8 + 8 + 8 + 8 + 8 + 1
	if count > 1<<20 || uint64(len(raw)-off) != uint64(count)*entrySize {
		return hs, nil, errCode(ErrWALCorrupt, "replica storage length")
	}
	if hs.CommitIndex > uint64(count) {
		return hs, nil, errCode(ErrWALCorrupt, "replica storage commit index")
	}
	entries := make([]ReplicaEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		var e ReplicaEntry
		e.Index = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		e.Term = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		e.Op.Kind = FrontierOpKind(raw[off])
		off++
		e.Op.Shard = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		copy(e.Op.Key[:], raw[off:off+16])
		off += 16
		copy(e.Op.Digest[:], raw[off:off+32])
		off += 32
		e.Op.ResourceID = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		e.Op.Amount = int64(binary.LittleEndian.Uint64(raw[off : off+8]))
		off += 8
		e.Op.Limit = int64(binary.LittleEndian.Uint64(raw[off : off+8]))
		off += 8
		e.Op.NodeID = ReplicaID(binary.LittleEndian.Uint64(raw[off : off+8]))
		off += 8
		e.Op.Token = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		e.Op.Class = raw[off]
		off++
		entries = append(entries, e)
	}
	return hs, entries, nil
}

// Replica message types.
const (
	MsgRequestVote        uint8 = 1
	MsgRequestVoteReply   uint8 = 2
	MsgAppendEntries      uint8 = 3
	MsgAppendEntriesReply uint8 = 4
)

// ReplicaMessage is a wire message between replicas.
type ReplicaMessage struct {
	Type         uint8
	Term         uint64
	From         ReplicaID
	To           ReplicaID
	LastLogIndex uint64
	LastLogTerm  uint64
	PrevLogIndex uint64
	PrevLogTerm  uint64
	Entries      []ReplicaEntry
	LeaderCommit uint64
	Success      bool
	VoteGranted  bool
	MatchIndex   uint64
}

// ReplicaTransport delivers messages synchronously. A nil return means the
// message was delivered; an error means it was dropped (partitioned or
// crashed peer).
type ReplicaTransport interface {
	Send(from, to ReplicaID, msg ReplicaMessage) *Error
}

// ReplicaConfig configures a replica.
type ReplicaConfig struct {
	ID                ReplicaID
	Peers             []ReplicaID
	Storage           ReplicaStorage
	Transport         ReplicaTransport
	ElectionTimeout   uint64 // ticks; default 150
	HeartbeatInterval uint64 // ticks; default 30
}

type outbound struct {
	to  ReplicaID
	msg ReplicaMessage
}

// Replica is one node of the replicated frontier cluster.
type Replica struct {
	id                ReplicaID
	peers             []ReplicaID
	transport         ReplicaTransport
	storage           ReplicaStorage
	electionTimeout   uint64
	heartbeatInterval uint64

	mu          sync.Mutex
	term        uint64
	votedFor    ReplicaID
	role        ReplicaRole
	leader      ReplicaID
	lastHeard   uint64
	lastHeart   uint64
	log         []ReplicaEntry
	commitIndex uint64
	lastApplied uint64
	nextIndex   map[ReplicaID]uint64
	matchIndex  map[ReplicaID]uint64
	state       *FrontierState
	persistErr  *Error
	votes       map[ReplicaID]bool
	applyErrs   []*Error
}

// NewReplica constructs a replica and restores persisted state.
func NewReplica(cfg ReplicaConfig) (*Replica, *Error) {
	if cfg.ID == 0 {
		return nil, errCode(ErrInvalidArgument, "replica id")
	}
	if cfg.ElectionTimeout == 0 {
		cfg.ElectionTimeout = 150
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 30
	}
	if cfg.HeartbeatInterval >= cfg.ElectionTimeout {
		return nil, errCode(ErrInvalidArgument, "replica timing")
	}
	if cfg.Storage == nil {
		cfg.Storage = &MemoryReplicaStorage{}
	}
	seen := map[ReplicaID]bool{cfg.ID: true}
	peers := make([]ReplicaID, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		if p == 0 || seen[p] {
			return nil, errCode(ErrInvalidArgument, "replica peers")
		}
		seen[p] = true
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i] < peers[j] })
	hs, entries, err := cfg.Storage.Load()
	if err != nil {
		return nil, err
	}
	r := &Replica{
		id:                cfg.ID,
		peers:             peers,
		transport:         cfg.Transport,
		storage:           cfg.Storage,
		electionTimeout:   cfg.ElectionTimeout,
		heartbeatInterval: cfg.HeartbeatInterval,
		term:              hs.Term,
		votedFor:          hs.VotedFor,
		role:              RoleFollower,
		log:               entries,
		nextIndex:         map[ReplicaID]uint64{},
		matchIndex:        map[ReplicaID]uint64{},
		state:             newFrontierState(),
		votes:             map[ReplicaID]bool{},
		applyErrs:         make([]*Error, 0, len(entries)),
	}
	for i, e := range r.log {
		if e.Index != uint64(i+1) {
			return nil, errCode(ErrWALCorrupt, "replica log index")
		}
	}
	if hs.CommitIndex > uint64(len(entries)) {
		return nil, errCode(ErrWALCorrupt, "replica hard state commit index")
	}
	// Only committed entries are applied on restart. Uncommitted suffix
	// entries remain in the log and are applied only after a leader commits
	// them in a later term, so a crashed or partitioned node never exposes
	// speculative state.
	r.commitIndex = hs.CommitIndex
	for i := uint64(0); i < hs.CommitIndex; i++ {
		aerr := r.state.Apply(r.log[i].Op)
		r.applyErrs = append(r.applyErrs, aerr)
	}
	r.lastApplied = hs.CommitIndex
	return r, nil
}

func (r *Replica) quorum() int {
	return (len(r.peers)+1)/2 + 1
}

func (r *Replica) lastIndex() uint64 { return uint64(len(r.log)) }

func (r *Replica) lastTerm() uint64 {
	if len(r.log) == 0 {
		return 0
	}
	return r.log[len(r.log)-1].Term
}

func (r *Replica) termAt(idx uint64) uint64 {
	if idx == 0 || idx > uint64(len(r.log)) {
		return 0
	}
	return r.log[idx-1].Term
}

func (r *Replica) persistHardLocked() *Error {
	return r.storage.SaveHardState(ReplicaHardState{Term: r.term, VotedFor: r.votedFor, CommitIndex: r.commitIndex})
}

func (r *Replica) persistLogLocked() *Error {
	return r.storage.SaveLog(r.log)
}

// ID returns the replica id.
func (r *Replica) ID() ReplicaID { return r.id }

// IsLeader reports whether this replica currently believes it is leader.
func (r *Replica) IsLeader() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.role == RoleLeader
}

// Leader returns the current known leader (0 if unknown).
func (r *Replica) Leader() ReplicaID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.leader
}

// Term returns the current term.
func (r *Replica) Term() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.term
}

// CommitIndex returns the highest committed log index.
func (r *Replica) CommitIndex() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.commitIndex
}

// FrontierStateSnapshot returns a deep copy of the applied frontier state.
func (r *Replica) FrontierStateSnapshot() *FrontierState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Clone()
}

// applyCommittedLocked applies entries up to commitIndex and persists the
// advanced commit index so restarts never expose uncommitted entries.
func (r *Replica) applyCommittedLocked() {
	applied := false
	for r.lastApplied < r.commitIndex && r.lastApplied < uint64(len(r.log)) {
		e := r.log[r.lastApplied]
		aerr := r.state.Apply(e.Op)
		if uint64(len(r.applyErrs)) == r.lastApplied {
			r.applyErrs = append(r.applyErrs, aerr)
		} else if uint64(len(r.applyErrs)) > r.lastApplied {
			r.applyErrs[r.lastApplied] = aerr
		}
		r.lastApplied++
		applied = true
	}
	if applied {
		if perr := r.persistHardLocked(); perr != nil {
			r.persistErr = perr
		}
	}
}

func (r *Replica) sendAll(from ReplicaID, msgs []outbound) {
	if r.transport == nil {
		return
	}
	for _, m := range msgs {
		_ = r.transport.Send(from, m.to, m.msg)
	}
}

// Tick advances logical time, triggering elections and leader heartbeats.
func (r *Replica) Tick(nowTick uint64) {
	r.mu.Lock()
	var msgs []outbound
	if r.role == RoleLeader {
		if nowTick >= r.lastHeart && nowTick-r.lastHeart >= r.heartbeatInterval {
			r.lastHeart = nowTick
			msgs = r.appendEntriesLocked()
		}
	} else if nowTick >= r.lastHeard && nowTick-r.lastHeard >= r.electionTimeout {
		r.lastHeard = nowTick
		r.term++
		r.votedFor = r.id
		r.role = RoleCandidate
		r.leader = 0
		r.votes = map[ReplicaID]bool{r.id: true}
		if perr := r.persistHardLocked(); perr != nil {
			r.persistErr = perr
		}
		// Single-node cluster: win immediately.
		if r.quorum() == 1 {
			r.becomeLeaderLocked()
			msgs = append(msgs, r.appendEntriesLocked()...)
		} else {
			for _, p := range r.peers {
				msgs = append(msgs, outbound{to: p, msg: ReplicaMessage{
					Type:         MsgRequestVote,
					Term:         r.term,
					From:         r.id,
					To:           p,
					LastLogIndex: r.lastIndex(),
					LastLogTerm:  r.lastTerm(),
				}})
			}
		}
	}
	r.mu.Unlock()
	r.sendAll(r.id, msgs)
}

func (r *Replica) becomeLeaderLocked() {
	r.role = RoleLeader
	r.leader = r.id
	r.nextIndex = map[ReplicaID]uint64{}
	r.matchIndex = map[ReplicaID]uint64{}
	r.votes = map[ReplicaID]bool{}
	next := r.lastIndex() + 1
	for _, p := range r.peers {
		r.nextIndex[p] = next
		r.matchIndex[p] = 0
	}
	// No-op entry in the new term establishes commitment for prior entries.
	r.appendLocalLocked(FrontierOp{Kind: OpNoop})
}

func (r *Replica) appendLocalLocked(op FrontierOp) uint64 {
	e := ReplicaEntry{Index: r.lastIndex() + 1, Term: r.term, Op: op}
	r.log = append(r.log, e)
	if perr := r.persistLogLocked(); perr != nil {
		r.persistErr = perr
	}
	if r.quorum() == 1 {
		r.commitIndex = e.Index
		r.applyCommittedLocked()
	}
	return e.Index
}

func (r *Replica) appendEntriesLocked() []outbound {
	msgs := make([]outbound, 0, len(r.peers))
	for _, p := range r.peers {
		next := r.nextIndex[p]
		if next == 0 {
			next = r.lastIndex() + 1
			r.nextIndex[p] = next
		}
		if next > r.lastIndex()+1 {
			next = r.lastIndex() + 1
			r.nextIndex[p] = next
		}
		prev := next - 1
		var entries []ReplicaEntry
		if next <= r.lastIndex() {
			entries = append([]ReplicaEntry(nil), r.log[next-1:]...)
		}
		msgs = append(msgs, outbound{to: p, msg: ReplicaMessage{
			Type:         MsgAppendEntries,
			Term:         r.term,
			From:         r.id,
			To:           p,
			PrevLogIndex: prev,
			PrevLogTerm:  r.termAt(prev),
			Entries:      entries,
			LeaderCommit: r.commitIndex,
		}})
	}
	return msgs
}

// Receive handles an inbound message. It is safe to call from a transport
// callback; outbound replies are sent after the lock is released.
func (r *Replica) Receive(from ReplicaID, msg ReplicaMessage, nowTick uint64) {
	r.mu.Lock()
	var msgs []outbound
	switch msg.Type {
	case MsgRequestVote:
		reply := ReplicaMessage{Type: MsgRequestVoteReply, From: r.id, To: from}
		if msg.Term < r.term {
			reply.Term = r.term
		} else {
			if msg.Term > r.term {
				r.term = msg.Term
				r.votedFor = 0
				r.role = RoleFollower
				r.leader = 0
			}
			upToDate := msg.LastLogTerm > r.lastTerm() ||
				(msg.LastLogTerm == r.lastTerm() && msg.LastLogIndex >= r.lastIndex())
			if (r.votedFor == 0 || r.votedFor == from) && upToDate {
				r.votedFor = from
				r.lastHeard = nowTick
				reply.VoteGranted = true
			}
			reply.Term = r.term
			if perr := r.persistHardLocked(); perr != nil {
				r.persistErr = perr
			}
		}
		msgs = append(msgs, outbound{to: from, msg: reply})
	case MsgRequestVoteReply:
		if msg.Term > r.term {
			r.term = msg.Term
			r.votedFor = 0
			r.role = RoleFollower
			r.leader = 0
			_ = r.persistHardLocked()
		} else if r.role == RoleCandidate && msg.Term == r.term && msg.VoteGranted {
			if r.votes == nil {
				r.votes = map[ReplicaID]bool{}
			}
			r.votes[r.id] = true
			r.votes[from] = true
			if len(r.votes) >= r.quorum() {
				r.becomeLeaderLocked()
				msgs = append(msgs, r.appendEntriesLocked()...)
			}
		}
	case MsgAppendEntries:
		reply := ReplicaMessage{Type: MsgAppendEntriesReply, From: r.id, To: from}
		if msg.Term < r.term {
			reply.Term = r.term
			reply.Success = false
		} else {
			if msg.Term > r.term {
				r.term = msg.Term
				r.votedFor = 0
				_ = r.persistHardLocked()
			}
			r.role = RoleFollower
			r.leader = from
			r.lastHeard = nowTick
			reply.Term = r.term
			consistent := true
			if msg.PrevLogIndex > r.lastIndex() {
				consistent = false
			} else if msg.PrevLogIndex > 0 && r.termAt(msg.PrevLogIndex) != msg.PrevLogTerm {
				consistent = false
			}
			if consistent {
				// Truncate conflicting suffix and append new entries.
				idx := msg.PrevLogIndex
				changed := false
				for _, e := range msg.Entries {
					idx++
					if idx <= r.lastIndex() {
						if r.termAt(idx) != e.Term || r.log[idx-1].Op != e.Op {
							r.log = r.log[:idx-1]
							if uint64(len(r.applyErrs)) > idx-1 {
								r.applyErrs = r.applyErrs[:idx-1]
							}
							if r.lastApplied > idx-1 {
								r.lastApplied = idx - 1
							}
							changed = true
						} else {
							continue
						}
					}
					r.log = append(r.log, e)
					changed = true
				}
				if changed {
					_ = r.persistLogLocked()
				}
				if msg.LeaderCommit > r.commitIndex {
					lastNew := msg.PrevLogIndex + uint64(len(msg.Entries))
					if lastNew > r.lastIndex() {
						lastNew = r.lastIndex()
					}
					if msg.LeaderCommit < lastNew {
						lastNew = msg.LeaderCommit
					}
					if lastNew > r.commitIndex {
						r.commitIndex = lastNew
						r.applyCommittedLocked()
					}
				}
				reply.Success = true
				reply.MatchIndex = r.lastIndex()
			}
		}
		msgs = append(msgs, outbound{to: from, msg: reply})
	case MsgAppendEntriesReply:
		if msg.Term > r.term {
			r.term = msg.Term
			r.votedFor = 0
			r.role = RoleFollower
			r.leader = 0
			_ = r.persistHardLocked()
		} else if r.role == RoleLeader && msg.Term == r.term {
			if msg.Success {
				if msg.MatchIndex > r.matchIndex[from] {
					r.matchIndex[from] = msg.MatchIndex
				}
				if msg.MatchIndex+1 > r.nextIndex[from] {
					r.nextIndex[from] = msg.MatchIndex + 1
				}
				// Advance commit index for entries of the current term.
				for n := r.lastIndex(); n > r.commitIndex; n-- {
					if r.termAt(n) != r.term {
						break
					}
					count := 1
					for _, p := range r.peers {
						if r.matchIndex[p] >= n {
							count++
						}
					}
					if count >= r.quorum() {
						r.commitIndex = n
						r.applyCommittedLocked()
						break
					}
				}
			} else {
				if r.nextIndex[from] > 1 {
					r.nextIndex[from]--
				}
			}
		}
	}
	r.mu.Unlock()
	r.sendAll(r.id, msgs)
}

// Propose replicates op and returns the deterministic apply result once the
// entry is committed. A follower or a leader without a quorum fails closed.
func (r *Replica) Propose(op FrontierOp, nowTick uint64) *Error {
	r.mu.Lock()
	if r.role != RoleLeader {
		r.mu.Unlock()
		return errCode(ErrFencingRegression, "not leader")
	}
	idx := r.appendLocalLocked(op)
	var msgs []outbound
	if r.quorum() > 1 {
		msgs = r.appendEntriesLocked()
	}
	r.mu.Unlock()
	r.sendAll(r.id, msgs)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.persistErr != nil {
		return r.persistErr
	}
	if r.role != RoleLeader {
		return errCode(ErrStaleEpoch, "leadership lost during propose")
	}
	if r.commitIndex < idx {
		return errCode(ErrCheckpointNoQuorum, "replication quorum unavailable")
	}
	if idx <= uint64(len(r.applyErrs)) {
		return r.applyErrs[idx-1]
	}
	return nil
}

// FrontierGate is a worker-side handle bound to (shard, node, fencing token).
type FrontierGate struct {
	Replica *Replica
	Shard   uint64
	NodeID  ReplicaID
	Token   uint64
}

func (g *FrontierGate) checkFencingLocked() *Error {
	st := g.Replica.state
	if st.FencingToken[g.Shard] != g.Token || st.OwnerOfShard[g.Shard] != g.NodeID {
		return errCode(ErrFencingRegression, "stale fencing token")
	}
	return nil
}

// CheckFencing verifies the gate's token is the committed owner of the shard.
func (g *FrontierGate) CheckFencing() *Error {
	if g == nil || g.Replica == nil {
		return errCode(ErrInvalidArgument, "frontier gate")
	}
	g.Replica.mu.Lock()
	defer g.Replica.mu.Unlock()
	if g.Replica.role != RoleLeader {
		return errCode(ErrFencingRegression, "not leader")
	}
	return g.checkFencingLocked()
}

// ReserveIdempotency replicates an idempotency reservation before an effect
// may be acknowledged.
func (g *FrontierGate) ReserveIdempotency(key [16]byte, digest [32]byte, class IdempotencyClass, nowTick uint64) *Error {
	if g == nil || g.Replica == nil {
		return errCode(ErrInvalidArgument, "frontier gate")
	}
	if err := g.CheckFencing(); err != nil {
		return err
	}
	return g.Replica.Propose(FrontierOp{
		Kind: OpReserveIdempotency, Shard: g.Shard, Key: key, Digest: digest, Class: uint8(class),
	}, nowTick)
}

// CommitIdempotency replicates the completion marker for an effect.
func (g *FrontierGate) CommitIdempotency(key [16]byte, nowTick uint64) *Error {
	if g == nil || g.Replica == nil {
		return errCode(ErrInvalidArgument, "frontier gate")
	}
	if err := g.CheckFencing(); err != nil {
		return err
	}
	return g.Replica.Propose(FrontierOp{Kind: OpCommitIdempotency, Shard: g.Shard, Key: key}, nowTick)
}

// Spend atomically increments the replicated spend counter if the limit is
// not exceeded.
func (g *FrontierGate) Spend(resourceID uint64, amount, limit int64, nowTick uint64) *Error {
	if g == nil || g.Replica == nil {
		return errCode(ErrInvalidArgument, "frontier gate")
	}
	if err := g.CheckFencing(); err != nil {
		return err
	}
	return g.Replica.Propose(FrontierOp{Kind: OpSpend, Shard: g.Shard, ResourceID: resourceID, Amount: amount, Limit: limit}, nowTick)
}

// Rate atomically increments the replicated rate counter if the limit is not
// exceeded.
func (g *FrontierGate) Rate(resourceID uint64, amount int64, limit uint64, nowTick uint64) *Error {
	if g == nil || g.Replica == nil {
		return errCode(ErrInvalidArgument, "frontier gate")
	}
	if limit > uint64(math.MaxInt64) {
		return errCode(ErrInvalidArgument, "rate limit bound")
	}
	if err := g.CheckFencing(); err != nil {
		return err
	}
	return g.Replica.Propose(FrontierOp{Kind: OpRate, Shard: g.Shard, ResourceID: resourceID, Amount: amount, Limit: int64(limit)}, nowTick)
}

// AcquireFencing proposes a new monotonic fencing token for (shard, node).
func (r *Replica) AcquireFencing(shard uint64, node ReplicaID, token uint64, nowTick uint64) *Error {
	return r.Propose(FrontierOp{Kind: OpAcquireFencing, Shard: shard, NodeID: node, Token: token}, nowTick)
}

// Network is a deterministic in-memory transport with partition simulation.
type Network struct {
	mu          sync.Mutex
	nodes       map[ReplicaID]*Replica
	blocked     map[ReplicaID]bool
	blockedLink map[[2]ReplicaID]bool
	drops       int
	nowTick     uint64
}

// NewNetwork creates an in-memory network.
func NewNetwork() *Network {
	return &Network{
		nodes:       map[ReplicaID]*Replica{},
		blocked:     map[ReplicaID]bool{},
		blockedLink: map[[2]ReplicaID]bool{},
	}
}

// Attach registers a node.
func (n *Network) Attach(r *Replica) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nodes[r.id] = r
}

// SetPartition marks nodes as unreachable (inbound and outbound).
func (n *Network) SetPartition(ids []ReplicaID, down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, id := range ids {
		if down {
			n.blocked[id] = true
		} else {
			delete(n.blocked, id)
		}
	}
}

// BlockLink blocks or restores messages between a and b.
func (n *Network) BlockLink(a, b ReplicaID, blocked bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := [2]ReplicaID{a, b}
	if a > b {
		k = [2]ReplicaID{b, a}
	}
	if blocked {
		n.blockedLink[k] = true
	} else {
		delete(n.blockedLink, k)
	}
}

// SetTick sets the logical tick delivered to receivers on message handling.
func (n *Network) SetTick(t uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nowTick = t
}

// Drops returns the number of dropped messages.
func (n *Network) Drops() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.drops
}

// Send implements ReplicaTransport.
func (n *Network) Send(from, to ReplicaID, msg ReplicaMessage) *Error {
	n.mu.Lock()
	blocked := n.blocked[from] || n.blocked[to]
	k := [2]ReplicaID{from, to}
	if from > to {
		k = [2]ReplicaID{to, from}
	}
	if n.blockedLink[k] {
		blocked = true
	}
	toNode := n.nodes[to]
	if blocked || toNode == nil {
		n.drops++
		n.mu.Unlock()
		return errCode(ErrUnsupportedSubstrate, "network partition")
	}
	now := n.nowTick
	n.mu.Unlock()
	toNode.Receive(from, msg, now)
	return nil
}

// NewCluster builds a deterministic 3+ replica cluster over a shared network.
func NewCluster(ids []ReplicaID, net *Network, storages []ReplicaStorage) ([]*Replica, *Error) {
	if len(ids) == 0 {
		return nil, errCode(ErrInvalidArgument, "cluster ids")
	}
	if net == nil {
		net = NewNetwork()
	}
	out := make([]*Replica, 0, len(ids))
	for i, id := range ids {
		peers := make([]ReplicaID, 0, len(ids)-1)
		for _, other := range ids {
			if other != id {
				peers = append(peers, other)
			}
		}
		var st ReplicaStorage
		if i < len(storages) {
			st = storages[i]
		}
		r, err := NewReplica(ReplicaConfig{ID: id, Peers: peers, Transport: net, Storage: st})
		if err != nil {
			return nil, err
		}
		net.Attach(r)
		out = append(out, r)
	}
	return out, nil
}
