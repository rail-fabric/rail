// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"context"
	"os/exec"

	"rail/core"
	"rail/core/hostiso"
)

const sandboxSetupExitCode = 125

func sandboxPreflight() *core.Error {
	return hostiso.SandboxSupported(context.Background())
}

func newSandboxedCommand(context.Context, []string) (*exec.Cmd, *core.Error) {
	return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "linux sandbox requires linux"}
}

func runSandboxInit([]string) int {
	return exitUnsupported
}
