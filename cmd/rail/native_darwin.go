// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"rail/core"
	"rail/core/localipc"
)

func nativeIsolationMechanism() string {
	return "darwin-seatbelt"
}

func nativeIsolationNeedsReadyPipe() bool { return false }

func nativeEnvExtras(deny, write []string, require bool) map[string]string { return nil }

func nativeIsolationPreflight(require bool) (bool, string, *core.Error) {
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "sandbox-exec unavailable"}
	}
	return true, "", nil
}

func seatbeltQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// seatbeltProfile denies read/write access to rail.secret, .rail/, and ~/.ssh
// while allowing the rest of the host filesystem for the workload, and denies
// outbound TCP/UDP so only local custodian IPC (AF_UNIX) is reachable.
func seatbeltProfile(deny []string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny file-read* file-write*")
	for _, p := range deny {
		if strings.TrimSpace(p) == "" {
			continue
		}
		b.WriteString(" (subpath " + seatbeltQuote(p) + ")")
	}
	b.WriteString(")\n")
	b.WriteString("(deny network-outbound (remote ip \"*:*\") (remote tcp \"*:*\") (remote udp \"*:*\"))\n")
	return b.String()
}

func newNativeIsolatedCommand(ctx context.Context, childArgs, deny, write []string) (*exec.Cmd, *core.Error) {
	exe, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "sandbox-exec unavailable"}
	}
	profile := seatbeltProfile(deny)
	bin := childArgs[0]
	if !strings.Contains(bin, "/") {
		if resolved, lerr := exec.LookPath(bin); lerr == nil {
			bin = resolved
		}
	}
	args := append([]string{"-p", profile, bin}, childArgs[1:]...)
	cmd := exec.CommandContext(ctx, exe, args...)
	return cmd, nil
}

func runNativeIsolateInit(args []string) int {
	fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation init is not used on darwin")
	return sandboxSetupExitCode
}

func platformNativeSpecialStart() bool { return false }

func platformNativeRun(ctx context.Context, cmd *exec.Cmd, baseDir, secretPath, sockPath, workingDir string,
	childArgs []string, requireI1 bool, beforeRun func(string),
	setupServices func() (*core.Custodian, *localipc.Server, int)) (bool, int, error) {
	return false, exitOK, nil
}
