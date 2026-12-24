// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !linux && !darwin

package core

func memoryLockSupported() bool { return false }

func lockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return errCode(ErrCustodianDenied, "memory locking unsupported")
}

func unlockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return errCode(ErrCustodianDenied, "memory locking unsupported")
}

func allocLockedMemory(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errCode(ErrCustodianDenied, "memory alloc length")
	}
	return nil, errCode(ErrCustodianDenied, "memory locking unsupported")
}

func freeLockedMemory(full []byte) error { return nil }

func hardenProcess() error { return nil }
