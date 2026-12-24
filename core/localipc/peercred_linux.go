// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package localipc

import (
	"net"
	"os"
	"syscall"
)

func defaultAllowedUIDs() []int {
	return []int{os.Getuid()}
}

func checkPeerCred(conn net.Conn, allowed []int) bool {
	if len(allowed) == 0 {
		return true
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var ucred *syscall.Ucred
	var gerr error
	cerr := raw.Control(func(fd uintptr) {
		ucred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if cerr != nil || gerr != nil || ucred == nil {
		return false
	}
	for _, uid := range allowed {
		if int(ucred.Uid) == uid {
			return true
		}
	}
	return false
}

// PeerCredSupported reports whether SO_PEERCRED enforcement is active.
func PeerCredSupported() bool { return true }
