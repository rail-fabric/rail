// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package core

import (
	"syscall"
	"unsafe"
)

const clockBoottime = 7 // CLOCK_BOOTTIME on Linux

// bootTickImpl reads CLOCK_BOOTTIME, which includes suspend time.
func bootTickImpl() (uint64, bool) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, false
	}
	sec := uint64(ts.Sec)
	nsec := uint64(ts.Nsec)
	if sec > (^uint64(0)-nsec/1_000_000)/1000 {
		return 0, false
	}
	return sec*1000 + nsec/1_000_000, true
}
