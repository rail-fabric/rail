// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os/exec"
	"syscall"

	"rail/core/hostiso"
)

// applyIsolation configures the legacy `rail exec --namespace` child with the
// same user-namespace UID/GID mapping contract used by the sandbox probe so
// unprivileged callers do not get an unmapped root user namespace.
func applyIsolation(cmd *exec.Cmd) error {
	attr := hostiso.NewSandboxSysProcAttr()
	attr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS
	cmd.SysProcAttr = attr
	return nil
}
