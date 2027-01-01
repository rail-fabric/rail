// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rail/core"
)

// runCompact implements `rail compact [--workspace D] [--json]` (SPEC-045 §3.2).
func runCompact(args []string) int {
	fs := flag.NewFlagSet("compact", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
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
	cfg, cerr := loadWorkspaceConfig(filepath.Join(absWS, "rail.workspace.json"))
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	meta := loadPolicyMeta(absWS, cfg)
	rc := core.RetentionConfig{MaxLocalMB: meta.Receipts.MaxLocalMB, RetainDays: meta.Receipts.RetainDays}.Normalized()
	receiptsDir := resolvePath(absWS, cfg.ReceiptsDir)
	if receiptsDir == "" {
		receiptsDir = filepath.Join(absWS, ".rail", "receipts")
	}
	signer, _, kerr := ensureHexKey(filepath.Join(absWS, ".rail", "log.key"))
	if kerr != nil {
		fmt.Fprintln(os.Stderr, kerr.Code+": "+sanitizeTerminal(kerr.Detail))
		return exitUsage
	}
	cp, compacted, perr := core.CompactReceipts(receiptsDir, rc, signer, time.Now())
	if perr != nil {
		fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(map[string]any{"compacted": compacted, "max_local_mb": rc.MaxLocalMB, "retain_days": rc.RetainDays, "checkpoint": cp})
		return exitOK
	}
	if !compacted {
		fmt.Printf("compact: within limits max_local_mb=%d retain_days=%d\n", rc.MaxLocalMB, rc.RetainDays)
		return exitOK
	}
	fmt.Printf("compact: sealed checkpoint seq=%d pruned_files=%d freed_bytes=%d\n", cp.Sequence, cp.PrunedFiles, cp.FreedBytes)
	return exitOK
}

// autoCompact enforces [receipts] retention after receipt writes.
func autoCompact(baseDir string, cfg *workspaceConfig) {
	meta := loadPolicyMeta(baseDir, cfg)
	if meta.Receipts.MaxLocalMB == 0 && meta.Receipts.RetainDays == 0 {
		return
	}
	rc := core.RetentionConfig{MaxLocalMB: meta.Receipts.MaxLocalMB, RetainDays: meta.Receipts.RetainDays}.Normalized()
	receiptsDir := resolvePath(baseDir, cfg.ReceiptsDir)
	if receiptsDir == "" {
		receiptsDir = filepath.Join(baseDir, ".rail", "receipts")
	}
	signer, _, kerr := ensureHexKey(filepath.Join(baseDir, ".rail", "log.key"))
	if kerr != nil {
		return
	}
	_, _, _ = core.CompactReceipts(receiptsDir, rc, signer, time.Now())
}
