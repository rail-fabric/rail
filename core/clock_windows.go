// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package core

import (
	"runtime"
	"syscall"
	"unsafe"
)

var (
	clockKernelBase        = syscall.NewLazyDLL("kernelbase.dll")
	procQueryInterruptTime = clockKernelBase.NewProc("QueryInterruptTime")
	clockKernel32          = syscall.NewLazyDLL("kernel32.dll")
	procQueryInterruptK32  = clockKernel32.NewProc("QueryInterruptTime")
)

// bootTickImpl uses QueryInterruptTime, which includes time spent in sleep and
// hibernation. QueryUnbiasedInterruptTime excludes sleep and is therefore not
// suitable for lease expiry (SPEC-000 §0A.2, SPEC-007 §3.1).
//
// The export is resolved from kernelbase.dll first and kernel32.dll second,
// because some Windows builds do not re-export it from kernel32.
func bootTickImpl() (uint64, bool) {
	proc := procQueryInterruptTime
	if proc.Find() != nil {
		proc = procQueryInterruptK32
		if proc.Find() != nil {
			return 0, false
		}
	}
	var v uint64
	proc.Call(uintptr(unsafe.Pointer(&v)))
	runtime.KeepAlive(&v)
	return v / 10000, true
}
