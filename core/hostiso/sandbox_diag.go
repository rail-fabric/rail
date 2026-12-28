// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package hostiso

import (
	"errors"
	"os"
	"strings"
)

const (
	// SandboxProbeEnv marks the lightweight self-reexec probe child. Combined
	// with SandboxProbeArg it exits 0 from package init inside the new
	// namespaces without running the CLI.
	SandboxProbeEnv = "RAIL_SANDBOX_PROBE"
	// SandboxProbeArg is the sentinel argument used by the self-reexec probe.
	SandboxProbeArg = "__sandbox-probe"
	// SandboxForceEPERMEnv deterministically forces the fail-closed EPERM
	// diagnostic path for tests and blackbox probes. It can only deny.
	SandboxForceEPERMEnv = "RAIL_SANDBOX_FORCE_EPERM"
)

// sandboxForceEPERM returns the deterministic EPERM diagnostic when the test
// hook is set. The hook only forces a denial and never enables execution.
func sandboxForceEPERM() (string, bool) {
	if os.Getenv(SandboxForceEPERMEnv) != "1" {
		return "", false
	}
	detail, _ := classifyUnshareFailure(SandboxProbeFailedPrefix, "", errors.New("operation not permitted"), true)
	return detail, true
}

// SandboxProbeFailedPrefix is the stable prefix for Linux user-namespace
// probe failures. The detail carries an actionable cause in parentheses.
const SandboxProbeFailedPrefix = "linux sandbox namespace probe failed"

// SandboxProbeAction is the operator action reported when the Linux sandbox
// probe fails closed because unprivileged user namespaces are restricted.
const SandboxProbeAction = "enable unprivileged user namespaces (sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 on Ubuntu 24.04+ or kernel.unprivileged_userns_clone=1) or run on a host that permits CLONE_NEWUSER; rail exec --sandbox fails closed until then"

// SandboxDiagnostic is the structured result of the Linux sandbox namespace
// probe used by `rail doctor` and `rail exec --sandbox`.
type SandboxDiagnostic struct {
	Supported bool   `json:"supported"`
	Status    string `json:"status"` // "available", "restricted", "unsupported"
	Code      string `json:"code,omitempty"`
	Detail    string `json:"detail"`
	Action    string `json:"action,omitempty"`
}

// classifyUnshareFailure turns an unshare(1) probe failure into a stable,
// actionable diagnostic. The EPERM wording is shared by kernel and AppArmor
// restrictions because both surface as EPERM from CLONE_NEWUSER.
func classifyUnshareFailure(prefix, stderrText string, runErr error, apparmorRestricted bool) (string, bool) {
	combined := strings.ToLower(stderrText)
	if runErr != nil {
		combined += " " + strings.ToLower(runErr.Error())
	}
	eperm := strings.Contains(combined, "operation not permitted") || strings.Contains(combined, "eperm")
	if eperm {
		return prefix + " (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)", true
	}
	if apparmorRestricted {
		return prefix + " (unprivileged user namespaces restricted by kernel/AppArmor: apparmor_restrict_unprivileged_userns=1)", true
	}
	msg := firstProbeLine(stderrText)
	if msg == "" && runErr != nil {
		msg = runErr.Error()
	}
	if msg != "" {
		return prefix + " (" + sanitizeProbeMessage(msg) + ")", false
	}
	return prefix, false
}

func firstProbeLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func sanitizeProbeMessage(s string) string {
	if len(s) > 160 {
		s = s[:160]
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		out = append(out, c)
	}
	return string(out)
}
