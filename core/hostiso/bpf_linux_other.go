// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && !amd64 && !arm64

package hostiso

// bpfSyscallNumber is zero on Linux architectures without an explicitly
// verified __NR_bpf value. probeEBPF fails closed for these targets.
const bpfSyscallNumber = 0
