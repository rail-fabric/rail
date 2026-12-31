// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !windows

package main

import "rail/core"

func runNativeIsolationProbe(workspace, secret, sentinel string, require bool) (bool, string, *core.Error) {
	return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native isolation probe unsupported on this platform"}
}
