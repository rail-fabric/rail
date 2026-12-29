// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"rail/core"
)

func circuitStatePath(baseDir string) string {
	return filepath.Join(baseDir, ".rail", "receipts", "serve-auth.state")
}

func circuitControlPath(baseDir string) string {
	return filepath.Join(baseDir, ".rail", "circuit-control.json")
}

// circuitHasScope reports whether persisted circuit entries still reference
// the requested lease scope ("all" matches any entry).
func circuitHasScope(entries []core.CircuitStatusEntry, scope string) bool {
	if scope == "all" {
		return len(entries) > 0
	}
	for _, e := range entries {
		if e.Scope == scope {
			return true
		}
	}
	return false
}

func runCircuit(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: circuit status|reset [flags]")
		return exitUsage
	}
	switch args[0] {
	case "status":
		return runCircuitStatus(args[1:])
	case "reset":
		return runCircuitReset(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: circuit status|reset [flags]")
		return exitUsage
	}
}

func runCircuitStatus(args []string) int {
	fs := flag.NewFlagSet("circuit status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	entries, err := core.ReadAuthorityCircuitStatus(circuitStatePath(*workspace))
	if err == nil && entries == nil {
		entries = []core.CircuitStatusEntry{}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(map[string]any{"circuits": entries})
		return exitOK
	}
	if len(entries) == 0 {
		fmt.Println("circuit status=OK trips=0")
		return exitOK
	}
	for _, e := range entries {
		fmt.Printf("circuit status=%s reason=%s scope=%s resource_id=%d calls=%d spend_micros=%d\n",
			e.Status, e.Reason, e.Scope, e.ResourceID, e.Calls, e.SpendMicros)
	}
	return exitOK
}

type circuitControlRequest struct {
	Lease string `json:"lease"`
	Nonce string `json:"nonce"`
}

func runCircuitReset(args []string) int {
	fs := flag.NewFlagSet("circuit reset", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	lease := fs.String("lease", "", "lease/workload scope id (32 hex) or all")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	scope := *lease
	if scope == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --lease required")
		return exitUsage
	}
	if scope != "all" {
		if len(scope) != 32 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --lease must be 32 hex chars or all")
			return exitUsage
		}
		if _, derr := hex.DecodeString(scope); derr != nil {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --lease must be hex")
			return exitUsage
		}
	}
	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	raw, _ := json.Marshal(circuitControlRequest{Lease: scope, Nonce: nonce})
	controlPath := circuitControlPath(*workspace)
	statePath := circuitStatePath(*workspace)
	if err := writeFileAtomic(controlPath, raw, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write circuit control request")
		return exitVerify
	}
	// A live serve worker consumes the control file (removing it) and applies
	// ResetCircuit in memory + persists the cleared state. Wait for that
	// handshake before falling back to an offline state-file edit so the CLI
	// and daemon writers never race and resurrect a stale trip entry.
	consumed := false
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, serr := os.Stat(controlPath); os.IsNotExist(serr) {
			consumed = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if consumed {
		for time.Now().Before(deadline) {
			entries, rerr := core.ReadAuthorityCircuitStatus(statePath)
			if rerr == nil && !circuitHasScope(entries, scope) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if entries, rerr := core.ReadAuthorityCircuitStatus(statePath); rerr != nil || circuitHasScope(entries, scope) {
		// No live worker consumed the request (or its persist is delayed):
		// clear the persisted trip entries for this scope offline.
		_, _ = core.ResetAuthorityStateCircuit(statePath, scope)
	}
	if *jsonOut {
		emitJSON(map[string]any{"reset_requested": true, "lease": scope})
	} else {
		fmt.Printf("circuit reset requested lease=%s\n", scope)
	}
	return exitOK
}
