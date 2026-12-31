// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
)

// runIsolationProbe is the child side of `rail selftest --require-i1`. It
// attempts to read rail.secret and the .rail sentinel; under a working kernel
// isolation boundary both reads fail and it exits 0. If either is readable it
// exits 9 so the parent fails closed.
func runIsolationProbe(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "USAGE: __isolation-probe SECRET SENTINEL")
		return exitUsage
	}
	for _, p := range args {
		if data, err := os.ReadFile(p); err == nil {
			fmt.Fprintf(os.Stderr, "ISOLATION_PROBE_READABLE: %s bytes=%d\n", sanitizeTerminal(p), len(data))
			return 9
		}
	}
	fmt.Println("ISOLATION_PROBE_DENIED_OK")
	return exitOK
}
