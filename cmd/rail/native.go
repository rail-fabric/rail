// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

// resolveNativeIsolation decides whether automatic native kernel isolation
// should be used for this launch. With require=true any missing primitive is
// returned as a hard error; otherwise the launch degrades with a warning.
func resolveNativeIsolation(require bool) (enabled, verified bool, warning string, err *core.Error) {
	ok, warn, perr := nativeIsolationPreflight(require)
	if perr != nil {
		if require {
			return false, false, "", perr
		}
		return false, false, perr.Detail, nil
	}
	if !ok {
		return false, false, warn, nil
	}
	return true, true, warn, nil
}

func printNativeIsolationWarning(warning string) {
	if strings.TrimSpace(warning) == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "WARNING: I1_NATIVE_DEGRADED: %s: %s; continuing without kernel isolation (pass --require-i1 to fail closed)\n",
		nativeIsolationMechanism(), sanitizeTerminal(warning))
}

func nativeDenyPaths(baseDir, secretPath string) []string {
	out := []string{}
	if secretPath != "" {
		out = append(out, secretPath)
	}
	out = append(out, filepath.Join(baseDir, ".rail"))
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		out = append(out, filepath.Join(home, ".ssh"))
	}
	return out
}
