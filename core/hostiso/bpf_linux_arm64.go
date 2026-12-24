// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && arm64

package hostiso

// bpfSyscallNumber is __NR_bpf on linux/arm64 (asm-generic).
const bpfSyscallNumber = 280
