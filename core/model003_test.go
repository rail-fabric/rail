// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

// ---- Abstract lease state machine (SPEC-003 §4.1) ----

const (
	leaseNone uint8 = iota
	leaseIssued
	leaseUsed
	leaseExpired
	leaseInvalidated
)

type leaseModelState struct {
	stage  uint8
	effect uint8
	denied uint8
}

func leaseModelTransitions(s leaseModelState) []leaseModelState {
	out := make([]leaseModelState, 0, 4)
	switch s.stage {
	case leaseNone:
		n := s
		n.stage = leaseIssued
		out = append(out, n)
	case leaseIssued:
		// Use: only from issued, at most one effect.
		n := s
		n.stage = leaseUsed
		n.effect++
		out = append(out, n)
		// Expire by tick.
		n = s
		n.stage = leaseExpired
		out = append(out, n)
		// Invalidate by rotation or zeroization.
		n = s
		n.stage = leaseInvalidated
		out = append(out, n)
		// Rejected use after expiry/invalidation keeps state and records denial.
		n = s
		n.denied++
		out = append(out, n)
	case leaseUsed, leaseExpired, leaseInvalidated:
		// Terminal: any further use is denied without effect.
		n := s
		n.denied++
		out = append(out, n)
	}
	return out
}

func TestModelLeaseStateMachine(t *testing.T) {
	const maxDepth = 7
	start := leaseModelState{}
	visited := map[leaseModelState]int{start: 0}
	frontier := []leaseModelState{start}
	transitions := 0
	for depth := 1; depth <= maxDepth; depth++ {
		next := make([]leaseModelState, 0)
		for _, s := range frontier {
			for _, n := range leaseModelTransitions(s) {
				transitions++
				if n.effect > 1 {
					t.Fatalf("multiple effects from one lease: %+v -> %+v", s, n)
				}
				if n.effect > s.effect {
					if s.stage != leaseIssued || n.stage != leaseUsed {
						t.Fatalf("effect outside Issued->Used transition: %+v -> %+v", s, n)
					}
				}
				if s.stage == leaseUsed && n.stage != leaseUsed {
					t.Fatalf("terminal Used state escaped: %+v -> %+v", s, n)
				}
				if (s.stage == leaseExpired || s.stage == leaseInvalidated) && n.stage != s.stage {
					t.Fatalf("terminal state escaped: %+v -> %+v", s, n)
				}
				if s.stage == leaseExpired || s.stage == leaseInvalidated || s.stage == leaseUsed {
					if n.effect != s.effect || n.stage != s.stage {
						t.Fatalf("terminal transition changed state: %+v -> %+v", s, n)
					}
				}
				if _, seen := visited[n]; !seen {
					visited[n] = depth
					next = append(next, n)
				}
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	if len(visited) < 8 || transitions < 12 {
		t.Fatalf("lease model exploration too small: states=%d transitions=%d", len(visited), transitions)
	}
	t.Logf("lease model: max_depth=%d visited_states=%d transitions=%d", maxDepth, len(visited), transitions)
}

// ---- Abstract WAL recovery state machine (SPEC-003 §4.2) ----

const (
	walClean uint8 = iota
	walTornTailTruncated
	walCorrupt
	walFailed
)

type walModelState struct {
	state   uint8
	entries uint8
	rejects uint8
}

func walModelTransitions(s walModelState) []walModelState {
	out := make([]walModelState, 0, 6)
	appendOK := func() {
		if s.state == walClean || s.state == walTornTailTruncated {
			if s.entries < 2 {
				n := s
				n.state = walClean
				n.entries++
				out = append(out, n)
			}
		}
	}
	reject := func() {
		if s.state == walCorrupt || s.state == walFailed {
			n := s
			n.rejects++
			out = append(out, n)
		}
	}
	switch s.state {
	case walClean, walTornTailTruncated:
		appendOK()
		// Fault before write or after write before sync: bytes truncated, no
		// new durable entry, state failed.
		if s.entries < 2 {
			n := s
			n.state = walFailed
			out = append(out, n)
			// Fault after sync before in-memory commit: durable entry exists,
			// state failed until reopen.
			n = s
			n.state = walFailed
			n.entries++
			out = append(out, n)
		}
		// Reopen: torn tail truncates to clean; corruption fails closed.
		n := s
		n.state = walTornTailTruncated
		out = append(out, n)
		n = s
		n.state = walCorrupt
		out = append(out, n)
	case walCorrupt:
		reject()
		// Operator repair then reopen.
		n := s
		n.state = walClean
		out = append(out, n)
	case walFailed:
		reject()
		// Reopen recovers the durable prefix.
		n := s
		n.state = walClean
		out = append(out, n)
	}
	return out
}

func TestModelWALRecoveryStateMachine(t *testing.T) {
	const maxDepth = 7
	start := walModelState{state: walClean}
	visited := map[walModelState]int{start: 0}
	frontier := []walModelState{start}
	transitions := 0
	for depth := 1; depth <= maxDepth; depth++ {
		next := make([]walModelState, 0)
		for _, s := range frontier {
			for _, n := range walModelTransitions(s) {
				transitions++
				if n.entries < s.entries {
					t.Fatalf("durable entries decreased: %+v -> %+v", s, n)
				}
				if n.entries > s.entries {
					// New durable entries only appear from an appendable state
					// (successful append or after-sync fault).
					if s.state != walClean && s.state != walTornTailTruncated {
						t.Fatalf("entry added from non-appendable state: %+v -> %+v", s, n)
					}
				}
				if n.state == walCorrupt && s.state != walCorrupt && s.state != walClean && s.state != walTornTailTruncated {
					t.Fatalf("corruption reached from unexpected state: %+v -> %+v", s, n)
				}
				if n.rejects > s.rejects && n.state != walCorrupt && n.state != walFailed {
					t.Fatalf("append rejection in healthy state: %+v -> %+v", s, n)
				}
				if _, seen := visited[n]; !seen {
					visited[n] = depth
					next = append(next, n)
				}
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	if len(visited) < 12 || transitions < 30 {
		t.Fatalf("WAL model exploration too small: states=%d transitions=%d", len(visited), transitions)
	}
	t.Logf("WAL model: max_depth=%d visited_states=%d transitions=%d", maxDepth, len(visited), transitions)
}

// ---- Abstract pipeline crash/recovery state machine (SPEC-003 §4.3) ----

const (
	pipeNone uint8 = iota
	pipePending
	pipeDurable
	pipeCommitted
	pipeAborted
	pipeFailedClosed
)

type pipeModelState struct {
	rec      uint8
	frames   uint8 // durable WAL frames
	effects  uint8 // sender invocations that executed the request
	applied  uint8 // unique upstream effects (sender dedupes by idempotency key)
	receipts uint8 // in-memory committed receipts
	replays  uint8
}

func pipeModelTransitions(s pipeModelState) []pipeModelState {
	out := make([]pipeModelState, 0, 8)
	fromNone := s.rec == pipeNone
	fromFailed := s.rec == pipeFailedClosed
	fromDurable := s.rec == pipeDurable
	fromCommitted := s.rec == pipeCommitted
	if fromNone && s.frames < 2 {
		// Happy path: durable frame, effect, receipt commit.
		n := s
		n.rec = pipeCommitted
		n.frames++
		n.effects++
		n.applied++
		n.receipts = n.frames
		out = append(out, n)
		// Crash before durability: aborted with no frame and no effect.
		n = s
		n.rec = pipeAborted
		out = append(out, n)
		// Crash after fsync before effect.
		n = s
		n.rec = pipeFailedClosed
		n.frames++
		out = append(out, n)
		// Crash after effect before receipt commit.
		n = s
		n.rec = pipeFailedClosed
		n.frames++
		n.effects++
		n.applied++
		out = append(out, n)
	}
	if fromFailed {
		// Reopen from WAL: replay every valid frame into the receipt log.
		n := s
		n.rec = pipeDurable
		n.receipts = n.frames
		out = append(out, n)
	}
	if fromDurable {
		// Retry reconciliation: idempotent sender call, no new WAL frame.
		n := s
		n.rec = pipeCommitted
		n.effects++
		if n.applied == 0 {
			n.applied = 1
		}
		n.receipts = n.frames
		out = append(out, n)
		// Conflict: same idempotency key, different digest.
		out = append(out, s)
	}
	if fromCommitted {
		// Replay of committed record: stored response, no effect or frame.
		n := s
		n.replays++
		out = append(out, n)
		// Conflicting digest.
		out = append(out, s)
	}
	if s.rec == pipeAborted {
		// A retry after pre-durability abort starts a fresh attempt.
		n := s
		n.rec = pipeNone
		out = append(out, n)
	}
	return out
}

func TestModelPipelineCrashRecovery(t *testing.T) {
	const maxDepth = 7
	start := pipeModelState{}
	visited := map[pipeModelState]int{start: 0}
	frontier := []pipeModelState{start}
	transitions := 0
	for depth := 1; depth <= maxDepth; depth++ {
		next := make([]pipeModelState, 0)
		for _, s := range frontier {
			for _, n := range pipeModelTransitions(s) {
				transitions++
				// I4: zero unique effects without a durable frame.
				if n.applied > n.frames {
					t.Fatalf("unlogged effect: %+v -> %+v", s, n)
				}
				// At most one unique upstream effect per idempotency key.
				if n.applied > 1 {
					t.Fatalf("duplicate applied effect: %+v -> %+v", s, n)
				}
				// Frames and unique effects never decrease; receipts never
				// exceed durable frames.
				if n.frames < s.frames || n.applied < s.applied || n.receipts > n.frames {
					t.Fatalf("monotonicity/receipt violation: %+v -> %+v", s, n)
				}
				// An effect increment without a new frame is only allowed on
				// the reconcile path against an already durable frame: either
				// the sender dedupes a previously applied effect (applied
				// stable) or the pre-crash attempt had not applied it yet
				// (applied becomes 1, still bounded by the durable frame).
				if n.effects > s.effects && n.frames == s.frames {
					ok := s.rec == pipeDurable && n.rec == pipeCommitted && (n.applied == s.applied || s.applied == 0)
					if !ok {
						t.Fatalf("effect without durable frame: %+v -> %+v", s, n)
					}
				}
				// State invariants.
				switch n.rec {
				case pipeAborted:
					if n.frames != 0 || n.effects != 0 || n.applied != 0 {
						t.Fatalf("aborted state with durable/effect: %+v", n)
					}
				case pipeFailedClosed:
					if n.frames == 0 || n.receipts != 0 {
						t.Fatalf("failed-closed state invariant: %+v", n)
					}
				case pipeDurable:
					if n.receipts != n.frames || n.frames == 0 {
						t.Fatalf("recovered durable invariant: %+v", n)
					}
				case pipeCommitted:
					if n.frames == 0 || n.receipts != n.frames {
						t.Fatalf("committed invariant: %+v", n)
					}
				}
				// Committed only from applied/durable paths.
				if n.rec == pipeCommitted && s.rec != pipeNone && s.rec != pipeDurable && s.rec != pipeCommitted {
					t.Fatalf("illegal commit transition: %+v -> %+v", s, n)
				}
				if _, seen := visited[n]; !seen {
					visited[n] = depth
					next = append(next, n)
				}
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	if len(visited) < 15 || transitions < 25 {
		t.Fatalf("pipeline model exploration too small: states=%d transitions=%d", len(visited), transitions)
	}
	t.Logf("pipeline model: max_depth=%d visited_states=%d transitions=%d", maxDepth, len(visited), transitions)
}

// ---- Abstract checkpoint coordinator state machine (SPEC-003 §4.4) ----

const (
	cpIdle uint8 = iota
	cpOpen
	cpDue
	cpBlocked
	cpCheckpointed
)

type cpModelState struct {
	state   uint8
	entries uint8
	denied  uint8
}

func cpModelTransitions(s cpModelState) []cpModelState {
	out := make([]cpModelState, 0, 5)
	// Append a committed entry.
	switch s.state {
	case cpIdle, cpCheckpointed:
		n := s
		n.state = cpOpen
		n.entries = 1
		out = append(out, n)
	case cpOpen:
		if s.entries < 2 {
			n := s
			n.entries++
			if n.entries >= 2 {
				n.state = cpDue
			}
			out = append(out, n)
		}
	case cpDue, cpBlocked:
		// Blocked coordinator keeps accepting no mutations; appends cannot
		// occur because BeforeMutation denies them.
	}
	// Tick window advance.
	if s.state == cpOpen || s.state == cpIdle || s.state == cpCheckpointed {
		if s.entries > 0 {
			n := s
			n.state = cpDue
			out = append(out, n)
		}
	}
	// Checkpoint attempt succeeds or fails when due/blocked.
	if s.state == cpDue || s.state == cpBlocked {
		n := s
		n.state = cpCheckpointed
		n.entries = 0
		out = append(out, n)
		n = s
		n.state = cpBlocked
		out = append(out, n)
		// Live mutation while due/blocked is denied.
		n = s
		n.denied++
		out = append(out, n)
	}
	// Live mutation while idle/open is allowed.
	if s.state == cpIdle || s.state == cpOpen {
		out = append(out, s)
	}
	// Checkpointed returns to idle.
	if s.state == cpCheckpointed {
		n := s
		n.state = cpIdle
		out = append(out, n)
	}
	return out
}

func TestModelCheckpointCoordinatorStateMachine(t *testing.T) {
	const maxDepth = 7
	start := cpModelState{state: cpIdle}
	visited := map[cpModelState]int{start: 0}
	frontier := []cpModelState{start}
	transitions := 0
	for depth := 1; depth <= maxDepth; depth++ {
		next := make([]cpModelState, 0)
		for _, s := range frontier {
			for _, n := range cpModelTransitions(s) {
				transitions++
				if n.entries > 2 {
					t.Fatalf("entries beyond bound: %+v -> %+v", s, n)
				}
				if n.denied > s.denied && n.state != cpDue && n.state != cpBlocked {
					t.Fatalf("mutation denied in non-blocking state: %+v -> %+v", s, n)
				}
				if n.state == cpCheckpointed && s.state != cpDue && s.state != cpBlocked {
					t.Fatalf("checkpoint succeeded while not due: %+v -> %+v", s, n)
				}
				if n.state == cpCheckpointed && n.entries != 0 {
					t.Fatalf("checkpoint did not reset entries: %+v", n)
				}
				if s.state == cpDue && n.state == cpOpen {
					t.Fatalf("due state returned to open without checkpoint: %+v -> %+v", s, n)
				}
				if s.state == cpBlocked && n.state == cpOpen {
					t.Fatalf("blocked state returned to open without checkpoint: %+v -> %+v", s, n)
				}
				if _, seen := visited[n]; !seen {
					visited[n] = depth
					next = append(next, n)
				}
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	if len(visited) < 15 || transitions < 40 {
		t.Fatalf("checkpoint model exploration too small: states=%d transitions=%d", len(visited), transitions)
	}
	t.Logf("checkpoint model: max_depth=%d visited_states=%d transitions=%d", maxDepth, len(visited), transitions)
}
