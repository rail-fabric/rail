// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

// BootTick returns milliseconds since system boot, including time spent in
// suspend or hibernation where the platform provides such a clock (SPEC-007
// §3.1). The value is monotonic for the lifetime of the boot and MUST be used
// for secret registration, attestation, lease issuance, and IPC.
func BootTick() uint64 {
	t, _ := bootTickImpl()
	return t
}

// BootTimeClockAvailable reports whether the platform provides a boot-time
// clock that advances across suspend. Adapters that report false refuse
// production secret classes.
func BootTimeClockAvailable() bool {
	_, ok := bootTickImpl()
	return ok
}

// BootClock adapts BootTick to TickSource.
type BootClock struct{}

// NowTick implements TickSource.
func (BootClock) NowTick() uint64 { return BootTick() }
