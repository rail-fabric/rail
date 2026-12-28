// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package hostiso

import (
	"context"

	"rail/core"
)

// SandboxDiagnose reports that the Linux kernel sandbox is unavailable on
// non-Linux targets. Callers must fail closed.
func SandboxDiagnose(context.Context) SandboxDiagnostic {
	return SandboxDiagnostic{
		Status: "unsupported",
		Code:   core.ErrUnsupportedSubstrate,
		Detail: "linux sandbox requires linux",
	}
}

// SandboxSupported reports that the Linux kernel sandbox is unavailable on
// non-Linux targets. Callers must fail closed.
func SandboxSupported(context.Context) *core.Error {
	return errCode(core.ErrUnsupportedSubstrate, "linux sandbox requires linux")
}

// SandboxEvidence never claims kernel sandbox isolation on non-Linux targets.
func SandboxEvidence(context.Context) (bool, string) {
	return false, core.ErrUnsupportedSubstrate + ": linux sandbox requires linux"
}
