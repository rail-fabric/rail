// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package hostiso

import (
	"context"
	"os"
	"os/exec"

	"rail/core"
)

// SandboxSupported probes whether this Linux host can create the user, mount,
// PID, and network namespaces required by `rail exec --sandbox`. It never
// mutates workspace state.
func SandboxSupported(ctx context.Context) *core.Error {
	if _, err := os.Stat("/proc/self/ns/user"); err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "user namespaces unsupported")
	}
	if data, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if len(data) > 0 && data[0] == '0' {
			return errCode(core.ErrUnsupportedSubstrate, "unprivileged user namespaces disabled")
		}
	}
	path, err := exec.LookPath("unshare")
	if err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unshare utility absent")
	}
	cmd := exec.CommandContext(contextOrBackground(ctx), path, "--user", "--map-root-user", "--mount", "--pid", "--fork", "--net", "true")
	if err := cmd.Run(); err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "linux sandbox namespace probe failed")
	}
	return nil
}

// SandboxEvidence reports whether the Linux kernel sandbox probe succeeded.
func SandboxEvidence(ctx context.Context) (bool, string) {
	if err := SandboxSupported(ctx); err != nil {
		return false, err.Code + ": " + err.Detail
	}
	return true, "linux user/mount/pid/net namespace sandbox probe passed"
}
