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
	if detail, forced := sandboxForceEPERM(); forced {
		return SandboxDiagnostic{
			Status: "restricted",
			Code:   core.ErrUnsupportedSubstrate,
			Detail: detail,
			Action: SandboxProbeAction,
		}
	}
	return SandboxDiagnostic{
		Status: "unsupported",
		Code:   core.ErrUnsupportedSubstrate,
		Detail: "linux sandbox requires linux",
	}
}

// SandboxSupported reports that the Linux kernel sandbox is unavailable on
// non-Linux targets. Callers must fail closed.
func SandboxSupported(ctx context.Context) *core.Error {
	diag := SandboxDiagnose(ctx)
	if diag.Supported {
		return nil
	}
	return errCode(core.ErrUnsupportedSubstrate, diag.Detail)
}

// SandboxEvidence never claims kernel sandbox isolation on non-Linux targets.
func SandboxEvidence(ctx context.Context) (bool, string) {
	diag := SandboxDiagnose(ctx)
	if diag.Supported {
		return true, diag.Detail
	}
	return false, core.ErrUnsupportedSubstrate + ": " + diag.Detail
}
