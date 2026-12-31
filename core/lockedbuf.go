// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"io"
	"os"
	"runtime"
)

// LockedBuffer owns a dedicated page-locked arena outside the Go heap. It is
// used for every transient copy of secret material (SPEC-007 §3.3).
type LockedBuffer struct {
	full  []byte
	data  []byte
	freed bool
}

// AllocLockedBuffer allocates a locked arena of n usable bytes.
func AllocLockedBuffer(n int) (*LockedBuffer, *Error) {
	if n <= 0 {
		return nil, errCode(ErrInvalidArgument, "locked buffer length")
	}
	full, err := allocLockedMemory(n)
	if err != nil {
		return nil, asCoreError(err, ErrCustodianDenied, "locked buffer alloc failed")
	}
	return &LockedBuffer{full: full, data: full[:n]}, nil
}

// Bytes returns the usable locked slice.
func (b *LockedBuffer) Bytes() []byte {
	if b == nil || b.freed {
		return nil
	}
	return b.data
}

// Len returns the usable length.
func (b *LockedBuffer) Len() int {
	if b == nil || b.freed {
		return 0
	}
	return len(b.data)
}

// Zeroize clears the arena, unlocks it, and releases it. It is idempotent.
func (b *LockedBuffer) Zeroize() *Error {
	if b == nil || b.freed {
		return nil
	}
	full := b.full
	clear(full)
	runtime.KeepAlive(full)
	b.data = nil
	b.full = nil
	b.freed = true
	if err := freeLockedMemory(full); err != nil {
		return asCoreError(err, ErrCustodianDenied, "locked buffer free failed")
	}
	return nil
}

// ReadLockedFile reads a regular file of 1..max bytes into a locked arena
// without allocating a heap copy of the contents.
func ReadLockedFile(path string, max int) (*LockedBuffer, int, *Error) {
	if path == "" || max <= 0 {
		return nil, 0, errCode(ErrInvalidArgument, "locked file arguments")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, errCode(ErrCustodianDenied, "secret file open failed")
	}
	hardenFileHandle(f)
	defer f.Close()
	st, serr := f.Stat()
	if serr != nil || !st.Mode().IsRegular() {
		return nil, 0, errCode(ErrCustodianDenied, "secret file stat failed")
	}
	size := st.Size()
	if size <= 0 || size > int64(max) {
		return nil, 0, errCode(ErrCustodianDenied, "secret file size")
	}
	lb, lerr := AllocLockedBuffer(int(size))
	if lerr != nil {
		return nil, 0, lerr
	}
	n, rerr := io.ReadFull(f, lb.Bytes())
	if rerr != nil || n != int(size) {
		_ = lb.Zeroize()
		return nil, 0, errCode(ErrCustodianDenied, "secret file read failed")
	}
	return lb, n, nil
}
