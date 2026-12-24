// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"rail/core"
)

func multiNodeStateEqual(a, b *core.FrontierState) bool {
	if len(a.FencingToken) != len(b.FencingToken) || len(a.OwnerOfShard) != len(b.OwnerOfShard) ||
		len(a.Spent) != len(b.Spent) || len(a.Rate) != len(b.Rate) || len(a.Idem) != len(b.Idem) {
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
	for k, v := range a.Idem {
		if b.Idem[k] != v {
			return false
		}
	}
	return true
}

func idemKey16(seed byte) [16]byte {
	var k [16]byte
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func digest32(seed byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = seed + byte(i*3)
	}
	return d
}

// runMultiNodeSelftest exercises the in-memory multi-node replication fabric:
// election, quorum-replicated fencing/idempotency/spend/rate state, and
// partition recovery with stale-leader fencing rejection.
func runMultiNodeSelftest() ([]core.SelfTestCheck, bool) {
	checks := []core.SelfTestCheck{}
	ok := func(name string, cond bool, detail string) {
		checks = append(checks, core.SelfTestCheck{Name: name, Passed: cond, Detail: detail})
	}
	net := core.NewNetwork()
	net.SetTick(150)
	replicas, err := core.NewCluster([]core.ReplicaID{1, 2, 3}, net, nil)
	if err != nil {
		ok("multi_node_cluster", false, err.Code+": "+err.Detail)
		return checks, false
	}
	replicas[0].Tick(150)
	elected := replicas[0].IsLeader() && replicas[0].Leader() == 1 && replicas[0].Term() == 1
	for i := 1; i < 3; i++ {
		if replicas[i].IsLeader() || replicas[i].Leader() != 1 {
			elected = false
		}
	}
	ok("multi_node_election", elected, "3-node cluster elects node 1 in term 1")

	leader := replicas[0]
	repOK := true
	detail := "leader replicated fencing, idempotency, spend, and rate to all replicas"
	if aerr := leader.AcquireFencing(7, 1, 1, 150); aerr != nil {
		repOK, detail = false, aerr.Code+": "+aerr.Detail
	}
	g := &core.FrontierGate{Replica: leader, Shard: 7, NodeID: 1, Token: 1}
	if repOK {
		if aerr := g.CheckFencing(); aerr != nil {
			repOK, detail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if repOK {
		if aerr := g.ReserveIdempotency(idemKey16(0x21), digest32(0x21), core.IdempotencyClassIdempotentSafe, 150); aerr != nil {
			repOK, detail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if repOK {
		if aerr := g.CommitIdempotency(idemKey16(0x21), 150); aerr != nil {
			repOK, detail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if repOK {
		if aerr := g.Spend(11, 30, 100, 150); aerr != nil {
			repOK, detail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if repOK {
		if aerr := g.Rate(11, 1, 5, 150); aerr != nil {
			repOK, detail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if repOK {
		net.SetTick(180)
		leader.Tick(180)
		want := leader.FrontierStateSnapshot()
		if want.Spent[11] != 30 || want.Rate[11] != 1 {
			repOK, detail = false, "leader counters missing"
		}
		for i, r := range replicas {
			if r.CommitIndex() != leader.CommitIndex() {
				repOK, detail = false, "replica commit index divergence"
				break
			}
			if !multiNodeStateEqual(r.FrontierStateSnapshot(), want) {
				repOK, detail = false, "replica state divergence at node "+string(rune('1'+i))
				break
			}
		}
		if repOK && net.Drops() != 0 {
			repOK, detail = false, "unexpected network drops"
		}
	}
	ok("multi_node_replication", repOK, detail)

	// Partition the leader; the majority elects a new leader in a higher term
	// and the old leader is fenced out after healing.
	fenceOK := true
	fenceDetail := "partitioned leader cannot commit; majority re-elects; stale gate rejected"
	net.SetPartition([]core.ReplicaID{1}, true)
	net.SetTick(500)
	if aerr := leader.Propose(core.FrontierOp{Kind: core.OpSpend, Shard: 7, ResourceID: 5, Amount: 10, Limit: 100}, 500); aerr == nil || aerr.Code != core.ErrCheckpointNoQuorum {
		fenceOK, fenceDetail = false, "partitioned leader commit was not refused"
	}
	if fenceOK {
		replicas[1].Tick(400)
		if !replicas[1].IsLeader() || replicas[1].Term() <= replicas[0].Term() {
			fenceOK, fenceDetail = false, "majority did not elect a higher-term leader"
		}
	}
	if fenceOK {
		if aerr := replicas[1].AcquireFencing(7, 2, 2, 500); aerr != nil {
			fenceOK, fenceDetail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if fenceOK {
		g2 := &core.FrontierGate{Replica: replicas[1], Shard: 7, NodeID: 2, Token: 2}
		if aerr := g2.Spend(5, 25, 100, 500); aerr != nil {
			fenceOK, fenceDetail = false, aerr.Code+": "+aerr.Detail
		}
	}
	if fenceOK {
		net.SetPartition([]core.ReplicaID{1}, false)
		net.SetTick(550)
		replicas[1].Tick(550)
		net.SetTick(580)
		replicas[1].Tick(580)
		if replicas[0].Leader() != 2 || replicas[0].Term() != replicas[1].Term() {
			fenceOK, fenceDetail = false, "old leader did not converge to new term"
		}
	}
	if fenceOK {
		oldGate := &core.FrontierGate{Replica: replicas[0], Shard: 7, NodeID: 1, Token: 1}
		if aerr := oldGate.CheckFencing(); aerr == nil || aerr.Code != core.ErrFencingRegression {
			fenceOK, fenceDetail = false, "stale leader gate was not rejected"
		}
	}
	if fenceOK {
		want := replicas[1].FrontierStateSnapshot()
		for _, r := range replicas {
			if !multiNodeStateEqual(r.FrontierStateSnapshot(), want) {
				fenceOK, fenceDetail = false, "replicas did not converge after healing"
				break
			}
		}
		if fenceOK && (want.Spent[5] != 25 || want.FencingToken[7] != 2 || want.OwnerOfShard[7] != 2) {
			fenceOK, fenceDetail = false, "converged frontier state mismatch"
		}
	}
	ok("multi_node_partition_fencing", fenceOK, fenceDetail)

	for _, c := range checks {
		if !c.Passed {
			return checks, false
		}
	}
	return checks, true
}
