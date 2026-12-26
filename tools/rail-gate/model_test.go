// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// TestModelCheckPipelineGuards exhaustively checks the 2^7 = 128 boolean guard
// states of the commit verification pipeline. This is a bounded model check of
// the guard truth table, not a proof of the Go implementation.
func TestModelCheckPipelineGuards(t *testing.T) {
	const guards = 7
	passCount := 0
	for mask := 0; mask < (1 << guards); mask++ {
		g := [guards]bool{}
		for i := 0; i < guards; i++ {
			g[i] = mask&(1<<i) != 0
		}
		outcome := modelPipeline(g)
		all := true
		for _, b := range g {
			all = all && b
		}
		if all {
			if outcome != "PASS" {
				t.Fatalf("all guards true did not PASS: %v", g)
			}
			passCount++
		} else {
			if outcome != "REJECT" {
				t.Fatalf("guard failure reached %s: %v", outcome, g)
			}
		}
	}
	if passCount != 1 {
		t.Fatalf("expected exactly one PASS state, got %d", passCount)
	}
}

func modelPipeline(g [7]bool) string {
	order := []int{0, 1, 2, 3, 4, 5, 6}
	for _, i := range order {
		if !g[i] {
			return "REJECT"
		}
	}
	return "PASS"
}

// TestModelCheckLedgerPairs exhaustively enumerates entry-kind sequences of
// length 0..4 over {GATE, RESULT, OTHER} and checks the pair grammar. This is a
// bounded check of the ledger state machine (3^0+3^1+...+3^4 = 121 sequences).
func TestModelCheckLedgerPairs(t *testing.T) {
	kinds := []string{"GATE", "RESULT", "OTHER"}
	checked := 0
	for n := 0; n <= 4; n++ {
		total := 1
		for i := 0; i < n; i++ {
			total *= len(kinds)
		}
		for code := 0; code < total; code++ {
			seq := make([]string, n)
			x := code
			for i := 0; i < n; i++ {
				seq[i] = kinds[x%len(kinds)]
				x /= len(kinds)
			}
			checked++
			wantValid := modelLedgerValid(seq)
			gotValid := ledgerSequenceValid(seq)
			if wantValid != gotValid {
				t.Fatalf("sequence %v: model=%v implementation=%v", seq, wantValid, gotValid)
			}
		}
	}
	if checked != 121 {
		t.Fatalf("expected 121 sequences, checked %d", checked)
	}
}

// TestModelCheckRangeKinds exhaustively enumerates commit-kind sequences of
// length 0..5 over {SINGLE, MERGE} and checks the verify-range guard decision
// table for both PR mode and merge-queue mode (2 * (2^0+...+2^5) = 126 cases).
func TestModelCheckRangeKinds(t *testing.T) {
	kinds := []string{"SINGLE", "MERGE"}
	checked := 0
	for _, allow := range []bool{false, true} {
		for n := 0; n <= 5; n++ {
			total := 1
			for i := 0; i < n; i++ {
				total *= len(kinds)
			}
			for code := 0; code < total; code++ {
				seq := make([]string, n)
				x := code
				for i := 0; i < n; i++ {
					seq[i] = kinds[x%len(kinds)]
					x /= len(kinds)
				}
				checked++
				want := modelRangeOutcome(seq, allow)
				got := rangeOutcome(seq, allow)
				if want != got {
					t.Fatalf("sequence %v allow=%v: model=%s implementation=%s", seq, allow, want, got)
				}
			}
		}
	}
	if checked != 126 {
		t.Fatalf("expected 126 cases, checked %d", checked)
	}
}

// TestModelCheckMergeGroupKinds exhaustively enumerates commit-kind sequences
// of length 0..5 over {SINGLE, MERGE} for merge-group mode (2^0+...+2^5 = 63
// cases): merge commits are skipped and at least one non-merge commit must be
// verified.
func TestModelCheckMergeGroupKinds(t *testing.T) {
	kinds := []string{"SINGLE", "MERGE"}
	checked := 0
	for n := 0; n <= 5; n++ {
		total := 1
		for i := 0; i < n; i++ {
			total *= len(kinds)
		}
		for code := 0; code < total; code++ {
			seq := make([]string, n)
			x := code
			for i := 0; i < n; i++ {
				seq[i] = kinds[x%len(kinds)]
				x /= len(kinds)
			}
			checked++
			want := modelMergeGroupOutcome(seq)
			got := mergeGroupOutcome(seq)
			if want != got {
				t.Fatalf("sequence %v: model=%s implementation=%s", seq, want, got)
			}
		}
	}
	if checked != 63 {
		t.Fatalf("expected 63 cases, checked %d", checked)
	}
}

func modelMergeGroupOutcome(seq []string) string {
	if len(seq) == 0 {
		return "NO_COMMITS"
	}
	verified := 0
	for _, k := range seq {
		if k == "MERGE" {
			continue
		}
		verified++
	}
	if verified == 0 {
		return "NO_COMMITS"
	}
	return "PASS"
}

func mergeGroupOutcome(seq []string) string {
	if len(seq) == 0 {
		return "NO_COMMITS"
	}
	verified := 0
	for _, k := range seq {
		parents := 1
		if k == "MERGE" {
			parents = 2
		}
		switch rangeCommitAction(parents, true) {
		case "SKIP":
			continue
		default:
			verified++
		}
	}
	if verified == 0 {
		return "NO_COMMITS"
	}
	return "PASS"
}

func modelRangeOutcome(seq []string, allow bool) string {
	if len(seq) == 0 {
		return "NO_COMMITS"
	}
	verified := 0
	for _, k := range seq {
		if k == "MERGE" && !allow {
			return "REJECT_MERGE"
		}
		if k == "SINGLE" {
			verified++
		}
	}
	if verified == 0 {
		return "NO_COMMITS"
	}
	return "PASS"
}

func rangeOutcome(seq []string, allow bool) string {
	if len(seq) == 0 {
		return "NO_COMMITS"
	}
	verified := 0
	for _, k := range seq {
		parents := 1
		if k == "MERGE" {
			parents = 2
		}
		switch rangeCommitAction(parents, allow) {
		case "REJECT_MERGE":
			return "REJECT_MERGE"
		case "SKIP":
			continue
		default:
			verified++
		}
	}
	if verified == 0 {
		return "NO_COMMITS"
	}
	return "PASS"
}

func modelLedgerValid(seq []string) bool {
	state := "EMPTY"
	for _, k := range seq {
		switch state {
		case "EMPTY":
			if k != "GATE" {
				return false
			}
			state = "GATE_OPEN"
		case "GATE_OPEN":
			if k != "RESULT" {
				return false
			}
			state = "PAIR_CLOSED"
		case "PAIR_CLOSED":
			if k != "GATE" {
				return false
			}
			state = "GATE_OPEN"
		default:
			return false
		}
	}
	return state == "EMPTY" || state == "PAIR_CLOSED"
}

func ledgerSequenceValid(seq []string) bool {
	if len(seq)%2 != 0 {
		return false
	}
	for i, k := range seq {
		if i%2 == 0 && k != "GATE" {
			return false
		}
		if i%2 == 1 && k != "RESULT" {
			return false
		}
	}
	return true
}
