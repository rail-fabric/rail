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

	"rail/core"
)

type statusOutput struct {
	Workspace      string `json:"workspace"`
	Protected      bool   `json:"protected"`
	I1Native       string `json:"i1_native"`
	SecretsSealed  int    `json:"secrets_sealed"`
	LoopBlocks     int    `json:"loop_blocks"`
	SSRFBlocks     int    `json:"ssrf_blocks"`
	LatestRoot     string `json:"latest_root"`
	LatestSequence uint64 `json:"latest_sequence"`
	PendingEscrows int    `json:"pending_escrows"`
}

func countDirFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			n++
		}
	}
	return n
}

// runStatus implements `rail status [--workspace D] [--json]` (SPEC-045 §3.3).
func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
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
	out := statusOutput{
		Workspace: filepath.ToSlash(absWS), Protected: true, I1Native: nativeIsolationMechanism(),
		LatestRoot: strings.Repeat("0", 64),
	}
	if _, err := os.Stat(filepath.Join(absWS, "rail.workspace.json")); err == nil {
		if cfg, cerr := loadWorkspaceConfig(filepath.Join(absWS, "rail.workspace.json")); cerr == nil {
			out.SecretsSealed = countDirFiles(filepath.Join(absWS, ".rail", "secrets"))
			if _, err := os.Stat(resolvePath(absWS, cfg.SecretFile)); err == nil {
				out.SecretsSealed++
			}
			out.PendingEscrows = countDirFiles(filepath.Join(absWS, ".rail", "pending")) / 2
		}
	}
	var stats struct {
		LoopBlocks int `json:"loop_blocks"`
		SSRFBlocks int `json:"ssrf_blocks"`
	}
	if raw, err := os.ReadFile(filepath.Join(absWS, ".rail", "stats.json")); err == nil {
		_ = json.Unmarshal(raw, &stats)
	}
	out.LoopBlocks = stats.LoopBlocks
	out.SSRFBlocks = stats.SSRFBlocks
	if raw, err := os.ReadFile(filepath.Join(absWS, ".rail", "receipts", "meta.json")); err == nil {
		var meta struct {
			Root     string `json:"root"`
			Sequence uint64 `json:"sequence"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Root != "" {
			out.LatestRoot = meta.Root
			out.LatestSequence = meta.Sequence
		}
	}
	if *jsonOut {
		emitJSON(out)
		return exitOK
	}
	fmt.Printf("rail status: i1_native=%s secrets=%d loop_blocks=%d ssrf_blocks=%d pending=%d root=%s seq=%d\n",
		sanitizeTerminal(out.I1Native), out.SecretsSealed, out.LoopBlocks, out.SSRFBlocks, out.PendingEscrows, out.LatestRoot[:16], out.LatestSequence)
	return exitOK
}

// bumpStat increments a counter in .rail/stats.json (best effort).
func bumpStat(baseDir, field string, delta int) {
	path := filepath.Join(baseDir, ".rail", "stats.json")
	stats := map[string]int{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &stats)
	}
	stats[field] += delta
	raw, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(path, append(raw, '\n'), 0o600)
}

var _ = core.Version
