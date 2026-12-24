// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin

package core

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func memoryLockSupported() bool { return true }

func lockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if err := syscall.Mlock(b); err != nil {
		return errCode(ErrCustodianDenied, "mlock failed")
	}
	return nil
}

func unlockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if err := syscall.Munlock(b); err != nil {
		return errCode(ErrCustodianDenied, "munlock failed")
	}
	return nil
}

// allocLockedMemory allocates a dedicated page-rounded anonymous mapping and
// locks it with mlock so secret pages cannot be swapped. macOS has no
// MADV_DONTDUMP; core-dump exclusion is handled by hardenProcess.
func allocLockedMemory(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errCode(ErrCustodianDenied, "memory alloc length")
	}
	page := os.Getpagesize()
	if page <= 0 {
		page = 4096
	}
	size := (n + page - 1) &^ (page - 1)
	full, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, errCode(ErrCustodianDenied, "mmap failed")
	}
	if err := syscall.Mlock(full); err != nil {
		_ = syscall.Munmap(full)
		return nil, errCode(ErrCustodianDenied, "mlock failed")
	}
	return full, nil
}

func freeLockedMemory(full []byte) error {
	if len(full) == 0 {
		return nil
	}
	zeroizeBytes(full)
	uerr := syscall.Munlock(full)
	merr := syscall.Munmap(full)
	if uerr != nil {
		return errCode(ErrCustodianDenied, "munlock failed")
	}
	if merr != nil {
		return errCode(ErrCustodianDenied, "munmap failed")
	}
	return nil
}

// hardenProcess suppresses core dumps with setrlimit(RLIMIT_CORE, {0,0}) so
// crash dumps cannot capture locked custodian memory. Darwin has no
// MADV_DONTDUMP and no PR_SET_DUMPABLE; this is the portable equivalent.
func hardenProcess() error {
	lim := syscall.Rlimit{Cur: 0, Max: 0}
	_, _, errno := syscall.Syscall(syscall.SYS_SETRLIMIT, uintptr(syscall.RLIMIT_CORE), uintptr(unsafe.Pointer(&lim)), 0)
	runtime.KeepAlive(&lim)
	if errno != 0 {
		return errCode(ErrCustodianDenied, "setrlimit core dump suppression failed")
	}
	return nil
}
