// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package hostiso

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"rail/core"
)

const (
	unprivilegedUsernsClonePath = "/proc/sys/kernel/unprivileged_userns_clone"
	apparmorUsernsRestrictPath  = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
)

// init handles the self-reexec probe child. The parent creates the child with
// the exact clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET) flags
// used by `rail exec --sandbox`; reaching this init inside the new namespaces
// proves the same kernel/AppArmor policy permits the rail binary, then exits 0.
func init() {
	if os.Getenv(SandboxProbeEnv) == "1" && len(os.Args) > 1 && os.Args[1] == SandboxProbeArg {
		os.Exit(0)
	}
}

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

// NewSandboxSysProcAttr returns the exact SysProcAttr configuration used by
// both the sandbox preflight probe and `rail exec --sandbox` launch. Sharing
// one builder guarantees the probe and launch never diverge on clone flags,
// UID/GID mappings, or setgroups handling.
func NewSandboxSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{
			ContainerID: 0, HostID: os.Getuid(), Size: 1,
		}},
		GidMappings: []syscall.SysProcIDMap{{
			ContainerID: 0, HostID: os.Getgid(), Size: 1,
		}},
		GidMappingsEnableSetgroups: false,
	}
}

func sandboxProbeEnv(base []string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, SandboxProbeEnv+"=") || strings.HasPrefix(kv, SandboxForceEPERMEnv+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, SandboxProbeEnv+"=1")
}

// probeCloneNamespaces creates the exact user/mount/PID/net namespace set used
// by `rail exec --sandbox` via the same Go SysProcAttr clone flags and uid/gid
// mappings, re-executing this binary as a probe child that exits 0 from init.
// It returns ("", false) on success, or a stable actionable detail and whether
// the failure is a kernel/AppArmor restriction.
func probeCloneNamespaces(ctx context.Context) (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "sandbox executable path unavailable", false
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(contextOrBackground(ctx), exe, SandboxProbeArg)
	cmd.Env = sandboxProbeEnv(os.Environ())
	cmd.Stderr = &stderr
	cmd.SysProcAttr = NewSandboxSysProcAttr()
	runErr := cmd.Run()
	if runErr == nil {
		return "", false
	}
	if readSysctlFlag(unprivilegedUsernsClonePath) == "0" {
		return SandboxProbeFailedPrefix + " (EPERM: unprivileged user namespaces disabled by kernel.unprivileged_userns_clone=0)", true
	}
	apparmor := readSysctlFlag(apparmorUsernsRestrictPath) == "1"
	return classifyUnshareFailure(SandboxProbeFailedPrefix, stderr.String(), runErr, apparmor)
}

// SandboxDiagnose probes whether this Linux host can create the user, mount,
// PID, and network namespaces required by `rail exec --sandbox` using the same
// clone syscall path as the sandbox launch itself (never /usr/bin/unshare,
// which Ubuntu 24.04 AppArmor rules may whitelist independently). It never
// mutates workspace state and reports an actionable cause when the probe fails
// closed.
func SandboxDiagnose(ctx context.Context) SandboxDiagnostic {
	if detail, forced := sandboxForceEPERM(); forced {
		return SandboxDiagnostic{
			Status: "restricted",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: detail,
			Action: SandboxProbeAction,
		}
	}
	if _, err := os.Stat("/proc/self/ns/user"); err != nil {
		return SandboxDiagnostic{
			Status: "unsupported",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: "user namespaces unsupported",
			Action: "run on a Linux kernel built with CONFIG_USER_NS; rail exec --sandbox fails closed until then",
		}
	}
	detail, restricted := probeCloneNamespaces(ctx)
	if detail == "" {
		return SandboxDiagnostic{
			Supported: true,
			Status:    "available",
			Detail:    "linux user/mount/pid/net namespace probe passed",
		}
	}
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
