// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package hostiso

import (
	"bytes"
	"context"
	"os"
	"os/exec"

	"rail/core"
)

const (
	unprivilegedUsernsClonePath = "/proc/sys/kernel/unprivileged_userns_clone"
	apparmorUsernsRestrictPath  = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
)

// readSysctlFlag returns the first trimmed byte of a sysctl file, or "" when
// the file is absent or unreadable.
func readSysctlFlag(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, c := range data {
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		return string(c)
	}
	return ""
}

// SandboxDiagnose probes whether this Linux host can create the user, mount,
// PID, and network namespaces required by `rail exec --sandbox`. It never
// mutates workspace state and reports an actionable cause when the probe fails
// closed (for example Ubuntu 24.04 AppArmor user-namespace restriction).
func SandboxDiagnose(ctx context.Context) SandboxDiagnostic {
	if _, err := os.Stat("/proc/self/ns/user"); err != nil {
		return SandboxDiagnostic{
			Status: "unsupported",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: "user namespaces unsupported",
			Action: "run on a Linux kernel built with CONFIG_USER_NS; rail exec --sandbox fails closed until then",
		}
	}
	if readSysctlFlag(unprivilegedUsernsClonePath) == "0" {
		return SandboxDiagnostic{
			Status: "restricted",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: "unprivileged user namespaces disabled (kernel.unprivileged_userns_clone=0)",
			Action: SandboxProbeAction,
		}
	}
	path, err := exec.LookPath("unshare")
	if err != nil {
		return SandboxDiagnostic{
			Status: "unsupported",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: "unshare utility absent",
			Action: "install util-linux (unshare) so the Linux sandbox probe can run; rail exec --sandbox fails closed until then",
		}
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(contextOrBackground(ctx), path, "--user", "--map-root-user", "--mount", "--pid", "--fork", "--net", "true")
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		apparmor := readSysctlFlag(apparmorUsernsRestrictPath) == "1"
		detail, restricted := classifyUnshareFailure(SandboxProbeFailedPrefix, stderr.String(), runErr, apparmor)
		status := "unsupported"
		if restricted {
			status = "restricted"
		}
		return SandboxDiagnostic{
			Status: status,
			Code:   core.ErrUnsupportedSubstrate,
			Detail: detail,
			Action: SandboxProbeAction,
		}
	}
	return SandboxDiagnostic{
		Supported: true,
		Status:    "available",
		Detail:    "linux user/mount/pid/net namespace probe passed",
	}
}

// SandboxSupported probes whether this Linux host can create the user, mount,
// PID, and network namespaces required by `rail exec --sandbox`. It never
// mutates workspace state and fails closed with an actionable diagnostic.
func SandboxSupported(ctx context.Context) *core.Error {
	diag := SandboxDiagnose(ctx)
	if diag.Supported {
		return nil
	}
	return errCode(core.ErrUnsupportedSubstrate, diag.Detail)
}

// SandboxEvidence reports whether the Linux kernel sandbox probe succeeded.
func SandboxEvidence(ctx context.Context) (bool, string) {
	diag := SandboxDiagnose(ctx)
	if diag.Supported {
		return true, diag.Detail
	}
	return false, core.ErrUnsupportedSubstrate + ": " + diag.Detail
}
