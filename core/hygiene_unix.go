// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package core

import (
	"os"
	"syscall"
)

// hardenFileHandle marks a secret/WAL descriptor close-on-exec so it is never
// inherited by a child workload (SPEC-042 R3).
func hardenFileHandle(f *os.File) {
	if f == nil {
		return
	}
	syscall.CloseOnExec(int(f.Fd()))
}
