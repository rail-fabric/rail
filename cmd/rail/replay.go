// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

type replayEntry struct {
	Index          int    `json:"index"`
	Kind           string `json:"kind"`
	Opcode         uint8  `json:"opcode,omitempty"`
	Sequence       uint64 `json:"sequence,omitempty"`
	ResourceID     uint64 `json:"resource_id,omitempty"`
	AmountMinor    int64  `json:"amount_minor,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	RequestDigest  string `json:"request_digest,omitempty"`
	Digest         string `json:"digest"`
}

// runReplay implements deterministic offline flight-recorder replay
// (SPEC-045 §3.3) over .rail/cli.ops without re-spending upstream credits.
func runReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	seqFlag := fs.Uint64("seq", 0, "replay only the 1-based operation sequence")
	lastFlag := fs.Int("last", 0, "replay only the last N operations")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	if *seqFlag > 0 && *lastFlag > 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --seq and --last are mutually exclusive")
		return exitUsage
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
	opsPath := filepath.Join(absWS, ".rail", "cli.ops")
	ops, _, oerr := loadCLIOps(opsPath)
	if oerr != nil {
		fmt.Fprintln(os.Stderr, oerr.Code+": "+sanitizeTerminal(oerr.Detail))
		return exitVerify
	}
	entries := make([]replayEntry, 0, len(ops))
	for i, op := range ops {
		e := replayEntry{Index: i + 1, Kind: op.kind}
		sum := sha256.Sum256(op.data)
		e.Digest = hex.EncodeToString(sum[:])
		if op.kind == "submit" {
			if view, code := core.ParseEnvelope(op.data); code == core.ReasonOK {
				e.Opcode = view.Opcode
				e.Sequence = view.Sequence
				e.ResourceID = view.ResourceID
				e.AmountMinor = view.AmountMinor
				e.IdempotencyKey = hex.EncodeToString(view.IdempotencyKey[:])
				e.RequestDigest = hex.EncodeToString(view.RequestDigest[:])
			}
		}
		entries = append(entries, e)
	}
	start := 0
	if *seqFlag > 0 {
		if int(*seqFlag) > len(entries) {
			fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: replay sequence out of range")
			return exitVerify
		}
		start = int(*seqFlag) - 1
		entries = entries[start : start+1]
	} else if *lastFlag > 0 && *lastFlag < len(entries) {
		entries = entries[len(entries)-*lastFlag:]
	}
	root := strings.Repeat("0", 64)
	var seq uint64
	if raw, err := os.ReadFile(filepath.Join(absWS, ".rail", "receipts", "meta.json")); err == nil {
		var meta struct {
			Root     string `json:"root"`
			Sequence uint64 `json:"sequence"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Root != "" {
			root = meta.Root
			seq = meta.Sequence
		}
	}
	if *jsonOut {
		emitJSON(map[string]any{"workspace": filepath.ToSlash(absWS), "entries": entries, "count": len(entries), "latest_root": root, "latest_sequence": seq})
		return exitOK
	}
	for _, e := range entries {
		fmt.Printf("replay #%d kind=%s seq=%d opcode=%d resource=%d amount=%d idem=%s digest=%s\n",
			e.Index, e.Kind, e.Sequence, e.Opcode, e.ResourceID, e.AmountMinor, e.IdempotencyKey, e.Digest[:16])
	}
	fmt.Printf("replayed %d operation(s) latest_root=%s latest_sequence=%d\n", len(entries), root, seq)
	return exitOK
}
