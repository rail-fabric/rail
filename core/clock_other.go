// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !linux

package core

import "time"

var bootProcessStart = time.Now()

// bootTickImpl falls back to monotonic process uptime. This does not advance
// across suspend, so BootTimeClockAvailable is false and production secret
// classes are refused on these platforms.
func bootTickImpl() (uint64, bool) {
	d := time.Since(bootProcessStart)
	if d < 0 {
		return 0, false
	}
	return uint64(d.Milliseconds()), false
}
