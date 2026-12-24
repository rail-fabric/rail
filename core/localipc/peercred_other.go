// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package localipc

import "net"

func defaultAllowedUIDs() []int { return nil }

func checkPeerCred(net.Conn, []int) bool { return true }

// PeerCredSupported reports whether SO_PEERCRED enforcement is active.
func PeerCredSupported() bool { return false }
