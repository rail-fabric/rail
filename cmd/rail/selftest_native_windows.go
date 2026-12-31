// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"rail/core"
)

func runNativeIsolationProbe(workspace, secret, sentinel string, require bool) (bool, string, *core.Error) {
	if err := windowsAppContainerProbe(); err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: err.Error()}
	}
	exe, err := os.Executable()
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable unavailable"}
	}
	plan, perr := prepareWindowsIsolation(workspace, secret, exe, workspace)
	if perr != nil {
		return false, "", perr
	}
	defer plan.close()
	cmd := exec.Command(exe, "__isolation-probe", secret, sentinel)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	wait, cleanup, serr := plan.start(cmd)
	if serr != nil {
		if cleanup != nil {
			cleanup()
		}
		return false, buf.String(), &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "appcontainer probe start failed: " + sanitizeTerminal(serr.Error())}
	}
	runErr := wait()
	if cleanup != nil {
		cleanup()
	}
	text := strings.TrimSpace(buf.String())
	if runErr != nil {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "appcontainer probe failed: " + sanitizeTerminal(runErr.Error()) + " " + sanitizeTerminal(text)}
	}
	if !strings.Contains(text, "ISOLATION_PROBE_DENIED_OK") {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "appcontainer probe unexpected output: " + sanitizeTerminal(text)}
	}
	_ = filepath.Join(workspace, ".rail")
	return true, "windows appcontainer + job object denied rail.secret and .rail", nil
}
