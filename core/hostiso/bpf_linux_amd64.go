// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && amd64

package hostiso

// bpfSyscallNumber is __NR_bpf on linux/amd64. The Go syscall package no
// longer exports SYS_BPF on every architecture, so the number is declared
// explicitly for the supported targets.
const bpfSyscallNumber = 321
