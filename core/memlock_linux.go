// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package core

import (
	"os"
	"runtime"
	"syscall"
)

const (
	prSetDumpable = 4
	madvDontDump  = 16
)

func memoryLockSupported() bool { return true }

func lockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if err := syscall.Mlock(b); err != nil {
		return errCode(ErrCustodianDenied, "mlock failed")
	}
	// Best-effort core-dump exclusion; failure is not fatal because mlock still
	// prevents swap and the substrate may disable dumps globally.
	_ = syscall.Madvise(b, madvDontDump)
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

// allocLockedMemory allocates a dedicated anonymous mmap region rounded to
// page size, locks it with mlock, and marks it MADV_DONTDUMP. Using a separate
// mapping avoids sharing pages with Go heap objects.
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
	_ = syscall.Madvise(full, madvDontDump)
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

// hardenProcess clears PR_SET_DUMPABLE so same-uid processes cannot ptrace or
// read /proc/<pid>/mem and core dumps omit custodian memory.
func hardenProcess() error {
	r1, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	runtime.KeepAlive(errno)
	if r1 != 0 {
		return errCode(ErrCustodianDenied, "prctl set dumpable failed")
	}
	return nil
}
