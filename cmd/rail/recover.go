// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"rail/core"
)

func runRecover(args []string) int {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	dryRun := fs.Bool("dry-run", false, "inspect only; never modify files")
	repairTail := fs.Bool("repair-tail", false, "truncate an incomplete uncommitted trailing WAL frame")
	jsonOut := fs.Bool("json", false, "emit structured JSON diagnostics")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	rep := core.InspectWorkspace(*workspace)
	repaired := false
	if *repairTail && !*dryRun {
		for _, ins := range rep.WAL {
			if ins.Exists && !ins.OK && ins.Repairable {
				if _, err := core.RepairWALTail(ins.Path); err == nil {
					repaired = true
				}
			}
		}
		if repaired {
			rep = core.InspectWorkspace(*workspace)
		}
	}
	if *jsonOut {
		emitJSON(map[string]any{
			"workspace": rep.Workspace, "ok": rep.OK, "dry_run": *dryRun,
			"repair_tail": *repairTail, "repaired": repaired,
			"wal": rep.WAL, "escrow_tickets": rep.EscrowTickets, "delegation": rep.Delegation,
			"issues": rep.Issues,
		})
	} else {
		for _, ins := range rep.WAL {
			if ins.Exists {
				fmt.Printf("wal %s ok=%v entries=%d valid_bytes=%d torn_tail_bytes=%d corrupt_offset=%d %s\n",
					ins.Path, ins.OK, ins.Entries, ins.ValidBytes, ins.TornTailBytes, ins.CorruptOffset, ins.Code)
			}
		}
		fmt.Printf("escrow_tickets exists=%v ok=%v records=%d\n", rep.EscrowTickets.Exists, rep.EscrowTickets.OK, rep.EscrowTickets.Records)
		fmt.Printf("delegation exists=%v ok=%v records=%d\n", rep.Delegation.Exists, rep.Delegation.OK, rep.Delegation.Records)
		if repaired {
			fmt.Println("repaired torn WAL tail")
		}
		for _, iss := range rep.Issues {
			fmt.Printf("issue component=%s code=%s detail=%s path=%s\n", iss.Component, iss.Code, sanitizeTerminal(iss.Detail), iss.Path)
		}
	}
	if !rep.OK {
		return 1
	}
	return exitOK
}
