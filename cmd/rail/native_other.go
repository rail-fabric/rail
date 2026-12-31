// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !windows

package main

import (
	"context"
	"os/exec"

	"rail/core"
	"rail/core/localipc"
)

func nativeIsolationMechanism() string { return "unsupported" }

func nativeIsolationNeedsReadyPipe() bool { return false }

func nativeEnvExtras(deny, write []string, require bool) map[string]string { return nil }

func nativeIsolationPreflight(require bool) (bool, string, *core.Error) {
	return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native kernel isolation unsupported on this platform"}
}

func newNativeIsolatedCommand(ctx context.Context, childArgs, deny, write []string) (*exec.Cmd, *core.Error) {
	return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native kernel isolation unsupported on this platform"}
}

func runNativeIsolateInit(args []string) int { return sandboxSetupExitCode }

func platformNativeSpecialStart() bool { return false }

func platformNativeRun(ctx context.Context, cmd *exec.Cmd, baseDir, secretPath, sockPath, workingDir string,
	childArgs []string, requireI1 bool, beforeRun func(string),
	setupServices func() (*core.Custodian, *localipc.Server, int)) (bool, int, error) {
	return false, exitOK, nil
}
