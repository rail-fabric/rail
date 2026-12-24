// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func repKey(b byte) [16]byte { return custID(b) }

func repDigest(b byte) [32]byte { return custDigest(b) }

func TestFrontierStateDeterministicApply(t *testing.T) {
	ops := []FrontierOp{
		{Kind: OpAcquireFencing, Shard: 1, NodeID: 10, Token: 1},
		{Kind: OpReserveIdempotency, Shard: 1, Key: repKey(1), Digest: repDigest(1), Class: uint8(IdempotencyClassIdempotentSafe)},
		{Kind: OpCommitIdempotency, Shard: 1, Key: repKey(1)},
		{Kind: OpSpend, Shard: 1, ResourceID: 5, Amount: 100, Limit: 250},
		{Kind: OpRate, Shard: 1, ResourceID: 5, Amount: 1, Limit: 3},
	}
	a, b := newFrontierState(), newFrontierState()
	for i, op := range ops {
		if err := a.Apply(op); err != nil {
			t.Fatalf("op %d: %v", i, err)
		}
		if err := b.Apply(op); err != nil {
			t.Fatalf("op %d (b): %v", i, err)
		}
	}
	sa, sb := a.Clone(), b.Clone()
	if sa.FencingToken[1] != 1 || sa.OwnerOfShard[1] != 10 || sa.FencingOwner[10] != 1 {
		t.Fatalf("fencing state: %+v", sa)
	}
	rec := sa.Idem[FrontierIdemKey{Shard: 1, Key: repKey(1)}]
	if rec.State != IdempotencyCommitted || rec.Digest != repDigest(1) {
		t.Fatalf("idem state: %+v", rec)
	}
	if sa.Spent[5] != 100 || sa.Rate[5] != 1 {
		t.Fatalf("counters: spent=%d rate=%d", sa.Spent[5], sa.Rate[5])
	}
	if len(sa.FencingToken) != len(sb.FencingToken) || sa.Spent[5] != sb.Spent[5] || sa.Idem[FrontierIdemKey{Shard: 1, Key: repKey(1)}] != sb.Idem[FrontierIdemKey{Shard: 1, Key: repKey(1)}] {
		t.Fatal("state not deterministic")
	}
	// Error cases.
	cases := []struct {
		op   FrontierOp
		code string
	}{
		{FrontierOp{Kind: OpAcquireFencing, Shard: 1, NodeID: 10, Token: 1}, ""},
		{FrontierOp{Kind: OpAcquireFencing, Shard: 1, NodeID: 11, Token: 1}, ErrFencingRegression},
		{FrontierOp{Kind: OpAcquireFencing, Shard: 1, NodeID: 10, Token: 0}, ErrInvalidArgument},
		{FrontierOp{Kind: OpAcquireFencing, Shard: 2, NodeID: 10, Token: 5}, ErrFencingRegression},
		{FrontierOp{Kind: OpReserveIdempotency, Shard: 1, Key: repKey(1), Digest: repDigest(1)}, ""},
		{FrontierOp{Kind: OpReserveIdempotency, Shard: 1, Key: repKey(1), Digest: repDigest(2)}, ErrIdempotencyConflict},
		{FrontierOp{Kind: OpReserveIdempotency, Shard: 1, Key: [16]byte{}, Digest: repDigest(1)}, ErrInvalidArgument},
		{FrontierOp{Kind: OpCommitIdempotency, Shard: 1, Key: repKey(9)}, ErrIdempotencyConflict},
		{FrontierOp{Kind: OpSpend, ResourceID: 5, Amount: 151, Limit: 250}, ErrResourceExhausted},
		{FrontierOp{Kind: OpSpend, ResourceID: 5, Amount: 150, Limit: 250}, ""},
		{FrontierOp{Kind: OpSpend, ResourceID: 5, Amount: 1, Limit: 250}, ErrResourceExhausted},
		{FrontierOp{Kind: OpSpend, ResourceID: 5, Amount: 0, Limit: 250}, ErrInvalidArgument},
		{FrontierOp{Kind: OpRate, ResourceID: 5, Amount: 3, Limit: 3}, ErrResourceExhausted},
		{FrontierOp{Kind: OpRate, ResourceID: 5, Amount: 2, Limit: 3}, ""},
		{FrontierOp{Kind: OpRate, ResourceID: 5, Amount: 1, Limit: 3}, ErrResourceExhausted},
		{FrontierOp{Kind: 99}, ErrMalformed},
	}
	for i, c := range cases {
		err := a.Apply(c.op)
		if c.code == "" {
			if err != nil {
				t.Fatalf("case %d unexpected error: %v", i, err)
			}
		} else if err == nil || err.Code != c.code {
			t.Fatalf("case %d want %s got %v", i, c.code, err)
		}
	}
	// Handoff to a new node with higher token.
	if err := a.Apply(FrontierOp{Kind: OpAcquireFencing, Shard: 1, NodeID: 12, Token: 2}); err != nil {
		t.Fatalf("handoff: %v", err)
	}
	if a.OwnerOfShard[1] != 12 || a.FencingOwner[10] != 0 || a.FencingOwner[12] != 1 || a.FencingToken[1] != 2 {
		t.Fatalf("handoff state: %+v", a)
	}
	if err := a.Apply(FrontierOp{Kind: OpAcquireFencing, Shard: 1, NodeID: 10, Token: 1}); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("stale token accepted: %v", err)
	}
}

func TestReplicationSingleNodeGate(t *testing.T) {
	storage := &MemoryReplicaStorage{}
	r, err := NewReplica(ReplicaConfig{ID: 1, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	if r.IsLeader() {
		t.Fatal("follower before election")
	}
	r.Tick(150)
	if !r.IsLeader() || r.Term() != 1 || r.Leader() != 1 {
		t.Fatalf("single node not leader: role leader=%v term=%d", r.IsLeader(), r.Term())
	}
	if err := r.AcquireFencing(7, 1, 1, 150); err != nil {
		t.Fatalf("acquire fencing: %v", err)
	}
	g := &FrontierGate{Replica: r, Shard: 7, NodeID: 1, Token: 1}
	if err := g.CheckFencing(); err != nil {
		t.Fatalf("gate check: %v", err)
	}
	if err := g.ReserveIdempotency(repKey(1), repDigest(1), IdempotencyClassIdempotentSafe, 150); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if err := g.ReserveIdempotency(repKey(1), repDigest(1), IdempotencyClassIdempotentSafe, 150); err != nil {
		t.Fatalf("duplicate reserve: %v", err)
	}
	if err := g.ReserveIdempotency(repKey(1), repDigest(2), IdempotencyClassIdempotentSafe, 150); err == nil || err.Code != ErrIdempotencyConflict {
		t.Fatalf("conflicting reserve: %v", err)
	}
	if err := g.CommitIdempotency(repKey(1), 150); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := g.Spend(9, 40, 100, 150); err != nil {
		t.Fatalf("spend: %v", err)
	}
	if err := g.Spend(9, 70, 100, 150); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("spend over limit: %v", err)
	}
	if err := g.Rate(9, 1, 2, 150); err != nil {
		t.Fatalf("rate: %v", err)
	}
	if err := g.Rate(9, 2, 2, 150); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("rate over limit: %v", err)
	}
	st := r.FrontierStateSnapshot()
	if st.Spent[9] != 40 || st.Rate[9] != 1 || st.Idem[FrontierIdemKey{Shard: 7, Key: repKey(1)}].State != IdempotencyCommitted {
		t.Fatalf("state: %+v", st)
	}
	// Stale gate fails closed.
	stale := &FrontierGate{Replica: r, Shard: 7, NodeID: 1, Token: 0}
	if err := stale.CheckFencing(); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("stale gate: %v", err)
	}
	if err := stale.Spend(9, 1, 100, 150); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("stale spend: %v", err)
	}
	// Higher token handoff makes the old gate stale.
	if err := r.AcquireFencing(7, 1, 2, 150); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckFencing(); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("old token gate: %v", err)
	}
	// Persisted state survives restart.
	r2, err := NewReplica(ReplicaConfig{ID: 1, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Term() != 1 || r2.FrontierStateSnapshot().Spent[9] != 40 {
		t.Fatalf("reloaded replica: term=%d state=%+v", r2.Term(), r2.FrontierStateSnapshot())
	}
	if _, err := NewReplica(ReplicaConfig{ID: 0}); err == nil {
		t.Fatal("zero replica id accepted")
	}
	if _, err := NewReplica(ReplicaConfig{ID: 1, Peers: []ReplicaID{2, 2}}); err == nil {
		t.Fatal("duplicate peers accepted")
	}
	if _, err := NewReplica(ReplicaConfig{ID: 1, ElectionTimeout: 10, HeartbeatInterval: 20}); err == nil {
		t.Fatal("heartbeat >= election accepted")
	}
}

func clusterStateEqual(a, b *FrontierState) bool {
	if len(a.FencingToken) != len(b.FencingToken) || len(a.Idem) != len(b.Idem) || len(a.Spent) != len(b.Spent) || len(a.Rate) != len(b.Rate) {
		return false
	}
	for k, v := range a.FencingToken {
		if b.FencingToken[k] != v {
			return false
		}
	}
	for k, v := range a.OwnerOfShard {
		if b.OwnerOfShard[k] != v {
			return false
		}
	}
	for k, v := range a.Idem {
		if b.Idem[k] != v {
			return false
		}
	}
	for k, v := range a.Spent {
		if b.Spent[k] != v {
			return false
		}
	}
	for k, v := range a.Rate {
		if b.Rate[k] != v {
			return false
		}
	}
	return true
}

func TestReplicationClusterElectionAndReplication(t *testing.T) {
	net := NewNetwork()
	net.SetTick(150)
	replicas, err := NewCluster([]ReplicaID{1, 2, 3}, net, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Node 1 times out first and wins the election.
	replicas[0].Tick(150)
	if !replicas[0].IsLeader() || replicas[0].Leader() != 1 {
		t.Fatalf("node 1 not leader: term=%d leader=%d", replicas[0].Term(), replicas[0].Leader())
	}
	for i := 1; i < 3; i++ {
		if replicas[i].IsLeader() || replicas[i].Leader() != 1 {
			t.Fatalf("node %d follower state: leader=%d term=%d", i+1, replicas[i].Leader(), replicas[i].Term())
		}
	}
	// Followers reject proposals.
	if err := replicas[1].AcquireFencing(7, 2, 1, 150); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("follower propose: %v", err)
	}
	leader := replicas[0]
	if err := leader.AcquireFencing(7, 1, 1, 150); err != nil {
		t.Fatalf("acquire fencing: %v", err)
	}
	g := &FrontierGate{Replica: leader, Shard: 7, NodeID: 1, Token: 1}
	if err := g.CheckFencing(); err != nil {
		t.Fatal(err)
	}
	if err := g.ReserveIdempotency(repKey(2), repDigest(2), IdempotencyClassIdempotentSafe, 150); err != nil {
		t.Fatal(err)
	}
	if err := g.CommitIdempotency(repKey(2), 150); err != nil {
		t.Fatal(err)
	}
	if err := g.Spend(11, 30, 100, 150); err != nil {
		t.Fatal(err)
	}
	if err := g.Rate(11, 1, 5, 150); err != nil {
		t.Fatal(err)
	}
	// Next heartbeat propagates the leader's advanced commit index.
	net.SetTick(180)
	leader.Tick(180)
	// All replicas converged to identical frontier state.
	want := leader.FrontierStateSnapshot()
	for i, r := range replicas {
		if r.CommitIndex() != leader.CommitIndex() {
			t.Fatalf("replica %d commit index %d != %d", i+1, r.CommitIndex(), leader.CommitIndex())
		}
		if !clusterStateEqual(r.FrontierStateSnapshot(), want) {
			t.Fatalf("replica %d state diverged: %+v", i+1, r.FrontierStateSnapshot())
		}
	}
	if want.Spent[11] != 30 || want.Rate[11] != 1 {
		t.Fatalf("counters: %+v", want)
	}
	if net.Drops() != 0 {
		t.Fatalf("unexpected drops: %d", net.Drops())
	}
}

func TestReplicationPartitionStaleLeaderFencing(t *testing.T) {
	net := NewNetwork()
	net.SetTick(150)
	replicas, err := NewCluster([]ReplicaID{1, 2, 3}, net, nil)
	if err != nil {
		t.Fatal(err)
	}
	replicas[0].Tick(150)
	if !replicas[0].IsLeader() {
		t.Fatal("node 1 not leader")
	}
	if err := replicas[0].AcquireFencing(7, 1, 1, 150); err != nil {
		t.Fatal(err)
	}
	// Partition the leader away from both followers.
	net.SetPartition([]ReplicaID{1}, true)
	net.SetTick(500)
	if err := replicas[0].Propose(FrontierOp{Kind: OpSpend, Shard: 7, ResourceID: 5, Amount: 10, Limit: 100}, 500); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("partitioned leader propose: %v", err)
	}
	// Remaining majority elects node 2 in a higher term.
	replicas[1].Tick(400)
	if !replicas[1].IsLeader() || replicas[1].Term() <= replicas[0].Term() {
		t.Fatalf("node 2 election: leader=%v term=%d", replicas[1].IsLeader(), replicas[1].Term())
	}
	if err := replicas[1].AcquireFencing(7, 2, 2, 500); err != nil {
		t.Fatalf("node 2 fencing: %v", err)
	}
	g2 := &FrontierGate{Replica: replicas[1], Shard: 7, NodeID: 2, Token: 2}
	if err := g2.Spend(5, 25, 100, 500); err != nil {
		t.Fatalf("node 2 spend: %v", err)
	}
	// Heal the partition and let the new leader replicate to node 1.
	net.SetPartition([]ReplicaID{1}, false)
	net.SetTick(550)
	replicas[1].Tick(550)
	net.SetTick(580)
	replicas[1].Tick(580)
	if replicas[0].Leader() != 2 || replicas[0].Term() != replicas[1].Term() {
		t.Fatalf("old leader did not converge: leader=%d term=%d want term=%d", replicas[0].Leader(), replicas[0].Term(), replicas[1].Term())
	}
	oldGate := &FrontierGate{Replica: replicas[0], Shard: 7, NodeID: 1, Token: 1}
	if err := oldGate.CheckFencing(); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("stale leader gate: %v", err)
	}
	if err := oldGate.Spend(5, 1, 100, 550); err == nil || err.Code != ErrFencingRegression {
		t.Fatalf("stale leader spend: %v", err)
	}
	want := replicas[1].FrontierStateSnapshot()
	for i, r := range replicas {
		if !clusterStateEqual(r.FrontierStateSnapshot(), want) {
			t.Fatalf("replica %d did not converge: %+v", i+1, r.FrontierStateSnapshot())
		}
	}
	if want.Spent[5] != 25 || want.FencingToken[7] != 2 || want.OwnerOfShard[7] != 2 {
		t.Fatalf("converged state: %+v", want)
	}
}

func TestReplicationFileStoragePersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replica1.dat")
	storage := &FileReplicaStorage{Path: path}
	r, err := NewReplica(ReplicaConfig{ID: 1, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	r.Tick(150)
	if err := r.AcquireFencing(3, 1, 1, 150); err != nil {
		t.Fatal(err)
	}
	g := &FrontierGate{Replica: r, Shard: 3, NodeID: 1, Token: 1}
	if err := g.ReserveIdempotency(repKey(7), repDigest(7), IdempotencyClassIdempotentSafe, 150); err != nil {
		t.Fatal(err)
	}
	if err := g.CommitIdempotency(repKey(7), 150); err != nil {
		t.Fatal(err)
	}
	if err := g.Spend(4, 20, 50, 150); err != nil {
		t.Fatal(err)
	}
	if err := g.Rate(4, 2, 10, 150); err != nil {
		t.Fatal(err)
	}
	info, serr := os.Stat(path)
	if serr != nil || info.Size() == 0 {
		t.Fatalf("replica file missing: %v", serr)
	}
	// Reload from disk into a new replica instance.
	r2, err := NewReplica(ReplicaConfig{ID: 1, Storage: &FileReplicaStorage{Path: path}})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if r2.Term() != r.Term() {
		t.Fatalf("term not persisted: %d vs %d", r2.Term(), r.Term())
	}
	st := r2.FrontierStateSnapshot()
	if st.Spent[4] != 20 || st.Rate[4] != 2 || st.FencingToken[3] != 1 ||
		st.Idem[FrontierIdemKey{Shard: 3, Key: repKey(7)}].State != IdempotencyCommitted {
		t.Fatalf("reloaded state: %+v", st)
	}
	// Continued operation after reload elects a new leader and replicates.
	r2.Tick(400)
	if !r2.IsLeader() {
		t.Fatal("reloaded replica did not become leader")
	}
	g2 := &FrontierGate{Replica: r2, Shard: 3, NodeID: 1, Token: 1}
	if err := g2.Spend(4, 30, 50, 400); err != nil {
		t.Fatalf("spend after reload: %v", err)
	}
	if r2.FrontierStateSnapshot().Spent[4] != 50 {
		t.Fatalf("spent after reload: %d", r2.FrontierStateSnapshot().Spent[4])
	}
	// Corrupt storage fails closed.
	if werr := os.WriteFile(path, []byte("BADMAGIC0000000000000000"), 0600); werr != nil {
		t.Fatal(werr)
	}
	if _, err := NewReplica(ReplicaConfig{ID: 1, Storage: &FileReplicaStorage{Path: path}}); err == nil || err.Code != ErrWALCorrupt {
		t.Fatalf("corrupt replica storage: %v", err)
	}
	if _, err := NewReplica(ReplicaConfig{ID: 1, Storage: &FileReplicaStorage{Path: filepath.Join(dir, "missing", "x.dat")}}); err != nil {
		// A missing file is a fresh replica; writes later fail if the dir is absent.
		t.Fatalf("missing storage should start fresh: %v", err)
	}
}
