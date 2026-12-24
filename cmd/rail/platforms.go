// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"rail/core/hostiso"
)

func runPlatforms(args []string) int {
	fs := flag.NewFlagSet("platforms", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	targets := hostiso.Targets()
	if *jsonOut {
		emitJSON(map[string]any{"targets": targets, "count": len(targets)})
		return exitOK
	}
	fmt.Printf("%-16s %-28s %-34s %s\n", "TARGET", "MEMORY HARDENING", "PROCESS HARDENING", "SUBSTRATES")
	for _, t := range targets {
		subs := make([]string, 0, len(t.Substrates))
		for _, s := range t.Substrates {
			state := "unavailable"
			if s.Available {
				state = "available"
			}
			subs = append(subs, s.Name+"="+state)
		}
		fmt.Printf("%-16s %-28s %-34s %s\n",
			sanitizeTerminal(t.GOOS+"/"+t.GOARCH), sanitizeTerminal(t.MemoryHardening),
			sanitizeTerminal(t.ProcessHardening), sanitizeTerminal(strings.Join(subs, " ")))
	}
	return exitOK
}
