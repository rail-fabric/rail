// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"os"
	"syscall"
)

const handleFlagInherit = 0x00000001

func hardenFileHandle(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.SetHandleInformation(syscall.Handle(f.Fd()), handleFlagInherit, 0)
}
