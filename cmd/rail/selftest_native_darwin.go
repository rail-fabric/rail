// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"rail/core"
)

func runNativeIsolationProbe(workspace, secret, sentinel string, require bool) (bool, string, *core.Error) {
	exe, err := os.Executable()
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable unavailable"}
	}
	sandboxExec, lerr := exec.LookPath("sandbox-exec")
	if lerr != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "sandbox-exec unavailable"}
	}
	profile := seatbeltProfile([]string{secret, filepath.Join(workspace, ".rail")})
	cmd := exec.Command(sandboxExec, "-p", profile, exe, "__isolation-probe", secret, sentinel)
	out, runErr := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if runErr != nil {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "seatbelt probe failed: " + sanitizeTerminal(runErr.Error())}
	}
	if !strings.Contains(text, "ISOLATION_PROBE_DENIED_OK") {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: fmt.Sprintf("seatbelt probe unexpected output: %s", sanitizeTerminal(text))}
	}
	return true, "darwin seatbelt denied rail.secret and .rail", nil
}
