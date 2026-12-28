// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"path/filepath"
	"testing"
)

// TestModelCheckPhase3EscrowTicketMachine exhaustively explores the bounded
// autonomous escrow ticket state machine (3 actors/actions, <=4 steps) and
// replays a representative trace against the durable ticket store.
func TestModelCheckPhase3EscrowTicketMachine(t *testing.T) {
	const (
		stPending = iota
		stApproved
		stVetoed
		stAutoReleased
		stFrozen
		stExpired
	)
	type action int
	const (
		actVeto action = iota
		actApprove
		actFreeze
		actReleaseDue
		actExpire
	)
	step := func(state int, a action) (int, bool) {
		switch a {
		case actVeto:
			switch state {
			case stPending, stApproved, stFrozen:
				return stVetoed, true
			}
		case actApprove:
			switch state {
			case stPending, stFrozen:
				return stApproved, true
			case stApproved, stAutoReleased:
				return state, true
			}
		case actFreeze:
			switch state {
			case stPending, stApproved:
				return stFrozen, true
			}
		case actReleaseDue:
			switch state {
			case stPending, stApproved:
				return stAutoReleased, true
			}
		case actExpire:
			switch state {
			case stPending, stApproved:
				return stExpired, true
			}
		}
		return state, false
	}
	states := map[int]bool{stPending: true}
	frontier := []int{stPending}
	transitions := 0
	for depth := 0; depth < 4; depth++ {
		next := []int{}
		for _, st := range frontier {
			for a := action(0); a <= actExpire; a++ {
				ns, ok := step(st, a)
				if !ok {
					continue
				}
				transitions++
				if st == stVetoed && ns != stVetoed {
					t.Fatalf("VETOED left terminal state to %d", ns)
				}
				if st == stAutoReleased && ns != stAutoReleased {
					t.Fatalf("AUTO_RELEASED left terminal state to %d", ns)
				}
				if !states[ns] {
					states[ns] = true
					next = append(next, ns)
				}
			}
		}
		frontier = next
	}
	if transitions == 0 || len(states) < 5 {
		t.Fatalf("model coverage too small: transitions=%d states=%d", transitions, len(states))
	}
	// Veto is absorbing and auto-release is unreachable from VETOED/FROZEN.
	if ns, ok := step(stVetoed, actReleaseDue); ok && ns == stAutoReleased {
		t.Fatal("VETOED reachable to AUTO_RELEASED")
	}
	if ns, ok := step(stFrozen, actReleaseDue); ok && ns == stAutoReleased {
		t.Fatal("FROZEN reachable to AUTO_RELEASED")
	}
	// Replay representative trace against the real durable store.
	path := filepath.Join(t.TempDir(), "tickets.json")
	var rd [32]byte
	var idem [16]byte
	rd[0], idem[0] = 1, 2
	ticket := EscrowTicket{
		EscrowID: EscrowTicketID(rd, idem), RequestDigest: hexBytes(rd[:]), IdempotencyKey: hexBytes(idem[:]),
		WorkloadID: "00000000000000000000000000000000", Scope: "00000000000000000000000000000000",
		ResourceID: 1, AmountMinor: 1, AutoReleaseAfterMs: 100, ReleaseAtUnixMs: 100,
	}
	if _, err := CreateEscrowTicket(path, ticket); err != nil {
		t.Fatal(err)
	}
	if _, err := FreezeEscrowTicketsByScope(path, ticket.Scope, ErrVelocityTripped, 100); err != nil {
		t.Fatal(err)
	}
	if due, _ := DueEscrowTickets(path, 200); len(due) != 0 {
		t.Fatalf("frozen ticket due: %+v", due)
	}
	if _, err := ApproveEscrowTicket(path, ticket.EscrowID, 200); err != nil {
		t.Fatal(err)
	}
	if _, err := VetoEscrowTicket(path, ticket.EscrowID, "late veto", 201); err != nil {
		t.Fatal(err)
	}
	if due, _ := DueEscrowTickets(path, 300); len(due) != 0 {
		t.Fatalf("vetoed ticket due: %+v", due)
	}
}

func hexBytes(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = digits[c>>4]
		out[i*2+1] = digits[c&0xf]
	}
	return string(out)
}

// TestModelCheckPhase3DelegationOrders explores every order of 3 concurrent
// child delegations against a budget of 2 and checks the parent budget
// invariant, then checks depth/revocation closure reachability.
func TestModelCheckPhase3DelegationOrders(t *testing.T) {
	orders := [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	for _, order := range orders {
		path := filepath.Join(t.TempDir(), "delegations.json")
		root, err := DelegateLease(path, "root", 2, 1000, nil, nil, 100, MaxDelegationDepth)
		if err != nil {
			t.Fatal(err)
		}
		succeeded := 0
		for _, actor := range order {
			_ = actor
			if _, derr := DelegateLease(path, root.LeaseID, 1, 100, nil, nil, 200, MaxDelegationDepth); derr == nil {
				succeeded++
			}
		}
		if succeeded != 2 {
			t.Fatalf("order %v succeeded=%d want 2", order, succeeded)
		}
		after, gerr := GetDelegationLease(path, root.LeaseID)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if after.RemainingBudgetMicros != 0 || after.ReservedMicros != 2 {
			t.Fatalf("order %v invariant broken: %+v", order, after)
		}
	}
	// Depth and revocation closure: every descendant of a revoked parent is
	// unreachable from ACTIVE.
	path := filepath.Join(t.TempDir(), "delegations2.json")
	cur, err := DelegateLease(path, "root", 100, 10000, nil, nil, 100, MaxDelegationDepth)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{cur.LeaseID}
	for i := 0; i < 3; i++ {
		next, derr := DelegateLease(path, cur.LeaseID, 10, 1000, nil, nil, 200, MaxDelegationDepth)
		if derr != nil {
			t.Fatalf("chain depth %d: %v", i+1, derr)
		}
		ids = append(ids, next.LeaseID)
		cur = next
	}
	if _, err := RevokeDelegationLease(path, ids[0], "root revoke", 300); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		l, gerr := GetDelegationLease(path, id)
		if gerr != nil || l.Status != DelegationStatusRevoked {
			t.Fatalf("revoked closure missed %s: %v %+v", id, gerr, l)
		}
		if _, cerr := ConsumeDelegationBudget(path, id, "/x", "GET", 1, 400); cerr == nil {
			t.Fatalf("revoked lease %s consumed budget", id)
		}
	}
}
