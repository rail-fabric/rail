// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"bytes"
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"rail/core"
)

func runAppContainerProbe(workspace, secret, sentinel string) (bool, string, *core.Error) {
	if err := windowsAppContainerProbe(); err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: err.Error()}
	}
	origExe, err := os.Executable()
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable unavailable"}
	}
	probeDir, exe, copyErr := copyProbeExecutable(origExe)
	if copyErr != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable copy failed"}
	}
	defer os.RemoveAll(probeDir)
	plan, perr := prepareWindowsIsolation(workspace, secret, exe, workspace, workspace)
	if perr != nil {
		return false, "", perr
	}
	defer plan.close()
	cmd := isolationProbeCommand(exe, []string{"RAIL_ISOLATION_PROBE_SECRET=" + secret, "RAIL_ISOLATION_PROBE_SENTINEL=" + sentinel})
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
	return true, "windows appcontainer + job object denied rail.secret and .rail", nil
}

// runWindowsDACLDenyProbe is a kernel-enforced DACL-deny fallback used only
// when the host cannot initialize an AppContainer child (for example Windows
// 11 build 26300 preview hosts where AppContainer process initialization
// exits with ERROR_ACCESS_DENIED). It explicitly denies Everyone read access
// to the ephemeral rail.secret and .rail sentinel, then runs the same probe
// child normally and verifies the kernel blocks both reads.
func runWindowsDACLDenyProbe(workspace, secret, sentinel string) (bool, string, *core.Error) {
	exe, err := os.Executable()
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable unavailable"}
	}
	everyone, serr := windows.StringToSid("S-1-1-0")
	if serr != nil || everyone == nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "cannot resolve Everyone SID"}
	}
	denyMask := windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE)
	for _, p := range []string{secret, sentinel} {
		if aerr := addExplicitAce(p, everyone, windows.DENY_ACCESS, denyMask, uint32(windows.NO_INHERITANCE)); aerr != nil {
			return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "acl deny probe setup failed: " + sanitizeTerminal(aerr.Error())}
		}
	}
	cmd := isolationProbeCommand(exe, []string{"RAIL_ISOLATION_PROBE_SECRET=" + secret, "RAIL_ISOLATION_PROBE_SENTINEL=" + sentinel})
	cmd.Dir = workspace
	out, runErr := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if runErr != nil {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "acl deny probe failed: " + sanitizeTerminal(runErr.Error()) + " " + sanitizeTerminal(text)}
	}
	if !strings.Contains(text, "ISOLATION_PROBE_DENIED_OK") {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "acl deny probe unexpected output: " + sanitizeTerminal(text)}
	}
	return true, "windows ACL deny fallback denied rail.secret and .rail (kernel DACL enforcement)", nil
}

func runNativeIsolationProbe(workspace, secret, sentinel string, require bool) (bool, string, *core.Error) {
	ok, detail, aerr := runAppContainerProbe(workspace, secret, sentinel)
	if ok {
		return true, detail, nil
	}
	// Host cannot initialize an AppContainer child; fall back to an explicit
	// kernel DACL deny probe so selftest still proves the kernel blocks the
	// secret and .rail paths, and report the AppContainer failure honestly.
	fbOK, fbDetail, ferr := runWindowsDACLDenyProbe(workspace, secret, sentinel)
	if fbOK {
		reason := ""
		if aerr != nil {
			reason = aerr.Detail
		}
		return true, fbDetail + "; AppContainer unavailable: " + sanitizeTerminal(reason), nil
	}
	if aerr != nil {
		return false, detail, aerr
	}
	return false, fbDetail, ferr
}
