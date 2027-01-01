// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type topSnapshot struct {
	Workspace      string         `json:"workspace"`
	Calls          int            `json:"calls"`
	Allow          int            `json:"allow"`
	Deny           int            `json:"deny"`
	Escrow         int            `json:"escrow"`
	SpendMinor     int64          `json:"spend_minor"`
	LatestSequence uint64         `json:"latest_sequence"`
	Decisions      map[string]int `json:"decisions"`
}

func collectTopSnapshot(absWS string) topSnapshot {
	snap := topSnapshot{Workspace: filepath.ToSlash(absWS), Decisions: map[string]int{}}
	records := collectAuditRecords(absWS)
	for _, r := range records {
		snap.Calls++
		snap.Decisions[r.Decision]++
		switch r.Decision {
		case "ALLOW":
			snap.Allow++
			snap.SpendMinor += r.AmountMinor
		case "DENY":
			snap.Deny++
		case "ESCROW":
			snap.Escrow++
		}
		if r.Sequence > snap.LatestSequence {
			snap.LatestSequence = r.Sequence
		}
	}
	if raw, err := os.ReadFile(filepath.Join(absWS, ".rail", "receipts", "meta.json")); err == nil {
		var meta struct {
			Sequence uint64 `json:"sequence"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Sequence > snap.LatestSequence {
			snap.LatestSequence = meta.Sequence
		}
	}
	return snap
}

// runTop implements `rail top [--workspace D] [--once] [--json]` (SPEC-045 §3.3).
func runTop(args []string) int {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	once := fs.Bool("once", false, "print one non-interactive snapshot and exit")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = "."
	}
	absWS, aerr := filepath.Abs(ws)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot resolve workspace")
		return exitUsage
	}
	emit := func() {
		snap := collectTopSnapshot(absWS)
		if *jsonOut {
			emitJSON(snap)
			return
		}
		fmt.Printf("calls=%d allow=%d deny=%d escrow=%d spend_minor=%d seq=%d\n",
			snap.Calls, snap.Allow, snap.Deny, snap.Escrow, snap.SpendMinor, snap.LatestSequence)
	}
	if *once || *jsonOut {
		emit()
		return exitOK
	}
	for {
		emit()
		time.Sleep(500 * time.Millisecond)
	}
}
