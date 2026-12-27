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

func escrowTicketPath(baseDir string) string {
	return filepath.Join(baseDir, ".rail", "escrow-tickets.json")
}

func runEscrow(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: escrow list|veto|approve|poll [flags]")
		return exitUsage
	}
	switch args[0] {
	case "list":
		return runEscrowList(args[1:])
	case "veto":
		return runEscrowVeto(args[1:])
	case "approve":
		return runEscrowApprove(args[1:])
	case "poll":
		return runEscrowPoll(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: escrow list|veto|approve|poll [flags]")
		return exitUsage
	}
}

func runEscrowList(args []string) int {
	fs := flag.NewFlagSet("escrow list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	list, err := core.ListEscrowTickets(escrowTicketPath(*workspace))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(map[string]any{"tickets": list})
		return exitOK
	}
	if len(list) == 0 {
		fmt.Println("no escrow tickets")
		return exitOK
	}
	for _, t := range list {
		fmt.Printf("%s status=%s resource=%d amount=%d release_at_unix_ms=%d\n",
			t.EscrowID, t.Status, t.ResourceID, t.AmountMinor, t.ReleaseAtUnixMs)
	}
	return exitOK
}

func runEscrowVeto(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: escrow veto <id> --reason <text> [--workspace D] [--json]")
		return exitUsage
	}
	id := args[0]
	fs := flag.NewFlagSet("escrow veto", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	reason := fs.String("reason", "", "veto reason")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --reason required")
		return exitUsage
	}
	t, err := core.VetoEscrowTicket(escrowTicketPath(*workspace), id, *reason, uint64(time.Now().UnixMilli()))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(t)
	} else {
		fmt.Printf("escrow %s status=%s decision=%s\n", t.EscrowID, t.Status, t.Decision)
	}
	return exitOK
}

func runEscrowApprove(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: escrow approve <id> [--workspace D] [--json]")
		return exitUsage
	}
	id := args[0]
	fs := flag.NewFlagSet("escrow approve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	t, err := core.ApproveEscrowTicket(escrowTicketPath(*workspace), id, uint64(time.Now().UnixMilli()))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(t)
	} else {
		fmt.Printf("escrow %s status=%s\n", t.EscrowID, t.Status)
	}
	return exitOK
}

func runEscrowPoll(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: escrow poll <id> [--workspace D] [--json]")
		return exitUsage
	}
	id := args[0]
	fs := flag.NewFlagSet("escrow poll", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	t, err := core.GetEscrowTicket(escrowTicketPath(*workspace), id)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(t)
	} else {
		fmt.Printf("escrow %s status=%s decision=%s resolution=%s receipt_seq=%d\n",
			t.EscrowID, t.Status, t.Decision, t.EscrowResolution, t.ReceiptSeq)
	}
	return exitOK
}
