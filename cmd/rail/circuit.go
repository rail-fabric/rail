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
	if err := writeFileAtomic(circuitControlPath(*workspace), raw, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write circuit control request")
		return exitVerify
	}
	// Also apply offline to the persisted authority state when no serve worker
	// consumes the control request (best-effort).
	_, _ = core.ResetAuthorityStateCircuit(circuitStatePath(*workspace), scope)
	if *jsonOut {
		emitJSON(map[string]any{"reset_requested": true, "lease": scope})
	} else {
		fmt.Printf("circuit reset requested lease=%s\n", scope)
	}
	return exitOK
}
