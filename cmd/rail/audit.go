// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"rail/core"
)

type auditRecord struct {
	Timestamp        uint64 `json:"timestamp_ms"`
	Decision         string `json:"decision"`
	Reason           string `json:"reason"`
	Action           string `json:"action,omitempty"`
	EscrowID         string `json:"escrow_id,omitempty"`
	EscrowResolution string `json:"escrow_resolution,omitempty"`
	ResourceID       uint64 `json:"resource_id,omitempty"`
	AmountMinor      int64  `json:"amount_minor,omitempty"`
	Sequence         uint64 `json:"sequence,omitempty"`
	Source           string `json:"source"`
}

func runAudit(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: audit query [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--workspace D] [--json]")
		return exitUsage
	}
	if args[0] != "query" {
		fmt.Fprintln(os.Stderr, "USAGE: audit query [flags]")
		return exitUsage
	}
	fs := flag.NewFlagSet("audit query", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	since := fs.String("since", "", "only include records newer than this duration (e.g. 24h, 30m)")
	decision := fs.String("decision", "", "filter by decision ALLOW|DENY|ESCROW")
	reason := fs.String("reason", "", "filter by reason code")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	var cutoff uint64
	if strings.TrimSpace(*since) != "" {
		d, derr := time.ParseDuration(strings.TrimSpace(*since))
		if derr != nil || d < 0 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": invalid --since duration")
			return exitUsage
		}
		cutoff = uint64(time.Now().Add(-d).UnixMilli())
	}
	decFilter := strings.ToUpper(strings.TrimSpace(*decision))
	if decFilter != "" && decFilter != "ALLOW" && decFilter != "DENY" && decFilter != "ESCROW" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --decision must be ALLOW, DENY, or ESCROW")
		return exitUsage
	}
	reasonFilter := strings.ToUpper(strings.TrimSpace(*reason))
	records := collectAuditRecords(*workspace)
	filtered := make([]auditRecord, 0, len(records))
	for _, r := range records {
		if cutoff != 0 && r.Timestamp < cutoff {
			continue
		}
		if decFilter != "" && r.Decision != decFilter {
			continue
		}
		if reasonFilter != "" && strings.ToUpper(r.Reason) != reasonFilter {
			continue
		}
		filtered = append(filtered, r)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Timestamp != filtered[j].Timestamp {
			return filtered[i].Timestamp < filtered[j].Timestamp
		}
		return filtered[i].Source < filtered[j].Source
	})
	if *jsonOut {
		emitJSON(map[string]any{"records": filtered, "count": len(filtered)})
		return exitOK
	}
	if len(filtered) == 0 {
		fmt.Println("no matching audit records")
		return exitOK
	}
	for _, r := range filtered {
		fmt.Printf("%d decision=%s reason=%s action=%s escrow_id=%s resource_id=%d amount_minor=%d sequence=%d source=%s\n",
			r.Timestamp, r.Decision, r.Reason, r.Action, r.EscrowID, r.ResourceID, r.AmountMinor, r.Sequence, r.Source)
	}
	return exitOK
}

func collectAuditRecords(baseDir string) []auditRecord {
	out := []auditRecord{}
	railDir := filepath.Join(baseDir, ".rail")
	tickets, err := core.ListEscrowTickets(filepath.Join(railDir, "escrow-tickets.json"))
	if err == nil {
		for _, t := range tickets {
			ts := t.ResolvedAtUnixMs
			if ts == 0 {
				ts = t.ReleaseAtUnixMs
			}
			rec := auditRecord{
				Timestamp: ts, EscrowID: t.EscrowID, ResourceID: t.ResourceID,
				AmountMinor: t.AmountMinor, Sequence: t.ReceiptSeq,
				EscrowResolution: t.EscrowResolution, Action: "escrow_ticket",
				Source: filepath.ToSlash(filepath.Join(".rail", "escrow-tickets.json")),
			}
			switch t.Status {
			case core.EscrowStatusAutoReleased, core.EscrowStatusApproved:
				rec.Decision = "ALLOW"
				rec.Reason = "OK"
			case core.EscrowStatusVetoed, core.EscrowStatusExpired:
				rec.Decision = "DENY"
				rec.Reason = t.Reason
				if rec.Reason == "" {
					rec.Reason = strings.ToUpper(t.Status)
				}
			default:
				rec.Decision = "ESCROW"
				rec.Reason = core.ErrEscrowPending
				if t.Reason != "" {
					rec.Reason = t.Reason
				}
			}
			out = append(out, rec)
		}
	}
	_ = filepath.WalkDir(railDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		if name != "meta.json" && !(strings.HasSuffix(name, ".json") && filepath.Base(filepath.Dir(path)) == "escrow-receipts") {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil || len(raw) > 1<<20 {
			return nil
		}
		var meta map[string]any
		if json.Unmarshal(raw, &meta) != nil {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rec := auditRecord{
			Timestamp:        uint64(info.ModTime().UnixMilli()),
			Action:           stringField(meta, "action"),
			EscrowID:         stringField(meta, "escrow_id"),
			Decision:         strings.ToUpper(stringField(meta, "decision")),
			Reason:           stringField(meta, "reason"),
			EscrowResolution: stringField(meta, "escrow_resolution"),
			ResourceID:       uint64Field(meta, "resource_id"),
			AmountMinor:      int64Field(meta, "amount_minor"),
			Sequence:         uint64Field(meta, "sequence"),
			Source:           pathToSlashRel(baseDir, path),
		}
		if rec.Decision == "" {
			if rec.Action == "exec_launch" || rec.Action == "escrow_release" {
				rec.Decision = "ALLOW"
			} else if rec.EscrowResolution == "AUTO_RELEASED" || rec.EscrowResolution == "APPROVED" {
				rec.Decision = "ALLOW"
			} else if rec.EscrowResolution == "VETOED" {
				rec.Decision = "DENY"
			} else {
				rec.Decision = "ALLOW"
			}
		}
		if rec.Reason == "" {
			rec.Reason = "OK"
		}
		out = append(out, rec)
		return nil
	})
	return out
}

func stringField(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func uint64Field(m map[string]any, k string) uint64 {
	if v, ok := m[k].(float64); ok && v >= 0 {
		return uint64(v)
	}
	return 0
}

func int64Field(m map[string]any, k string) int64 {
	if v, ok := m[k].(float64); ok {
		return int64(v)
	}
	return 0
}

func pathToSlashRel(base, path string) string {
	if rel, err := filepath.Rel(base, path); err == nil {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}
