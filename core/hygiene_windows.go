// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package core

import (
	"os"
	"syscall"
)

const handleFlagInherit = 0x00000001

// hardenFileHandle clears HANDLE_FLAG_INHERIT so secret/WAL handles are never
// inherited by a child workload (SPEC-042 R3).
func hardenFileHandle(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.SetHandleInformation(syscall.Handle(f.Fd()), handleFlagInherit, 0)
}
