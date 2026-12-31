// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"os"
	"syscall"
)

func hardenFileHandle(f *os.File) {
	if f == nil {
		return
	}
	syscall.CloseOnExec(int(f.Fd()))
}
