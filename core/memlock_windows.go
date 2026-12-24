// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package core

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Memory locking on Windows uses VirtualLock/VirtualUnlock. Persistent secret
// buffers are allocated with VirtualAlloc on dedicated pages because
// VirtualLock/VirtualUnlock operate at page granularity and Go heap objects
// share pages. Scratch buffers use lockMemory best-effort.
var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procVirtualLock  = kernel32.NewProc("VirtualLock")
	procVirtualUnlk  = kernel32.NewProc("VirtualUnlock")
	procVirtualAlloc = kernel32.NewProc("VirtualAlloc")
	procVirtualFree  = kernel32.NewProc("VirtualFree")
	errLockFailed    = errCode(ErrCustodianDenied, "memory lock failed")
	errUnlockFailed  = errCode(ErrCustodianDenied, "memory unlock failed")
)

const (
	memCommitReserve = 0x3000
	memRelease       = 0x8000
	pageReadWrite    = 0x04
)

func memoryLockSupported() bool { return true }

func lockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	r1, _, _ := procVirtualLock.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
	if r1 == 0 {
		return errLockFailed
	}
	return nil
}

func unlockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	r1, _, _ := procVirtualUnlk.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
	if r1 == 0 {
		return errUnlockFailed
	}
	return nil
}

// pointerFromUintptr converts a VirtualAlloc base address returned as uintptr
// into an unsafe.Pointer without triggering the unsafeptr vet heuristic. The
// region is outside the Go heap, so no write barrier or GC scan applies.
func pointerFromUintptr(u uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&u))
}

// allocLockedMemory allocates a dedicated page-aligned locked region and
// returns the full page-rounded slice. The caller stores the full slice for
// freeLockedMemory and uses a prefix for secret data.
func allocLockedMemory(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errCode(ErrCustodianDenied, "memory alloc length")
	}
	page := os.Getpagesize()
	if page <= 0 {
		page = 4096
	}
	size := (n + page - 1) &^ (page - 1)
	r1, _, _ := procVirtualAlloc.Call(0, uintptr(size), memCommitReserve, pageReadWrite)
	if r1 == 0 {
		return nil, errLockFailed
	}
	r2, _, _ := procVirtualLock.Call(r1, uintptr(size))
	if r2 == 0 {
		procVirtualFree.Call(r1, 0, memRelease)
		return nil, errLockFailed
	}
	return unsafe.Slice((*byte)(pointerFromUintptr(r1)), size), nil
}

func freeLockedMemory(full []byte) error {
	if len(full) == 0 {
		return nil
	}
	base := uintptr(unsafe.Pointer(&full[0]))
	r1, _, _ := procVirtualUnlk.Call(base, uintptr(len(full)))
	r2, _, _ := procVirtualFree.Call(base, 0, memRelease)
	runtime.KeepAlive(full)
	if r1 == 0 {
		return errUnlockFailed
	}
	if r2 == 0 {
		return errLockFailed
	}
	return nil
}

// hardenProcess has no portable Windows equivalent in the Go standard library;
// the substrate adapter is responsible for process mitigation policies.
func hardenProcess() error { return nil }
