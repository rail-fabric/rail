// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"rail/core"
	"rail/core/hostiso"
)

const sandboxSetupExitCode = 125

func sandboxPreflight() *core.Error {
	return hostiso.SandboxSupported(context.Background())
}

// newSandboxedCommand re-executes this binary as the namespace sandbox init
// helper. The helper creates the mount root, pivot_root, seccomp filter, and
// finally execs the workload command.
func newSandboxedCommand(ctx context.Context, childArgs []string) (*exec.Cmd, *core.Error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "sandbox executable path unavailable"}
	}
	args := append([]string{"__sandbox-init", "--"}, childArgs...)
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = hostiso.NewSandboxSysProcAttr()
	return cmd, nil
}

type sandboxSyscalls struct {
	ptrace          uint32
	processVMReadv  uint32
	processVMWritev uint32
	bpf             uint32
	mount           uint32
	umount2         uint32
	unshare         uint32
	setns           uint32
	pivotRoot       uint32
	chroot          uint32
	socket          uint32
	auditArch       uint32
}

func sandboxSyscallTable() (sandboxSyscalls, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return sandboxSyscalls{
			ptrace: 101, processVMReadv: 310, processVMWritev: 311,
			bpf: 321, mount: 165, umount2: 166, unshare: 272, setns: 308, pivotRoot: 155, chroot: 161,
			socket: 41, auditArch: 0xc000003e,
		}, true
	case "arm64":
		return sandboxSyscalls{
			ptrace: 117, processVMReadv: 270, processVMWritev: 271,
			bpf: 280, mount: 40, umount2: 39, unshare: 97, setns: 268, pivotRoot: 41, chroot: 51,
			socket: 198, auditArch: 0xc00000b7,
		}, true
	default:
		return sandboxSyscalls{}, false
	}
}

const (
	bpfLD  = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJEQ = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfRET = 0x06 // BPF_RET | BPF_K
	bpfAND = 0x54 // BPF_ALU | BPF_AND | BPF_K

	seccompRetAllow       = 0x7fff0000
	seccompRetKillProcess = 0x80000000
	seccompRetErrnoEPERM  = 0x00050000 | 1

	afUnix   = 1
	afInet   = 2
	afInet6  = 10
	afPacket = 17
	sockRaw  = 3
)

// buildSandboxFilter blocks ptrace, process_vm_readv/writev, bpf, mount
// manipulation, namespace transitions, chroot/pivot_root, and raw or internet
// sockets (only AF_UNIX is allowed for custodian IPC). Unknown ABIs are killed
// to prevent 32-bit socketcall bypasses.
func buildSandboxFilter() ([]syscall.SockFilter, bool) {
	sc, ok := sandboxSyscallTable()
	if !ok {
		return nil, false
	}
	ins := func(code uint16, jt, jf uint8, k uint32) syscall.SockFilter {
		return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	denied := []uint32{
		sc.ptrace, sc.processVMReadv, sc.processVMWritev,
		sc.bpf, sc.mount, sc.umount2, sc.unshare, sc.setns, sc.pivotRoot, sc.chroot,
	}
	filter := []syscall.SockFilter{
		ins(bpfLD, 0, 0, 4),                      // 0: load arch
		ins(bpfJEQ, 1, 0, sc.auditArch),          // 1: native arch?
		ins(bpfRET, 0, 0, seccompRetKillProcess), // 2: kill unknown ABI
		ins(bpfLD, 0, 0, 0),                      // 3: load nr
	}
	denyJumps := make([]int, 0, len(denied)+4)
	for _, nr := range denied {
		denyJumps = append(denyJumps, len(filter))
		filter = append(filter, ins(bpfJEQ, 0, 0, nr))
	}
	socketCheck := len(filter)
	filter = append(filter, ins(bpfJEQ, 1, 0, sc.socket)) // -> socket block
	filter = append(filter, ins(bpfRET, 0, 0, seccompRetAllow))
	socketBlock := len(filter)
	filter = append(filter,
		ins(bpfLD, 0, 0, 16),        // load args[0] (domain)
		ins(bpfJEQ, 0, 0, afInet),   // -> deny
		ins(bpfJEQ, 0, 0, afInet6),  // -> deny
		ins(bpfJEQ, 0, 0, afPacket), // -> deny
		ins(bpfLD, 0, 0, 24),        // load args[1] (type)
		ins(bpfAND, 0, 0, 0xf),      // type & SOCK_TYPE_MASK
		ins(bpfJEQ, 0, 0, sockRaw),  // -> deny
		ins(bpfRET, 0, 0, seccompRetAllow),
	)
	denyIdx := len(filter)
	filter = append(filter, ins(bpfRET, 0, 0, seccompRetErrnoEPERM))
	// Patch relative jump offsets to the deny instruction.
	for _, idx := range denyJumps {
		filter[idx].Jt = uint8(denyIdx - idx - 1)
	}
	for _, off := range []int{1, 2, 3, 6} {
		idx := socketBlock + off
		filter[idx].Jt = uint8(denyIdx - idx - 1)
	}
	filter[socketCheck].Jt = 1 // skip the allow right after the socket check
	return filter, true
}

func installSandboxSeccomp() error {
	filter, ok := buildSandboxFilter()
	if !ok {
		return fmt.Errorf("unsupported architecture")
	}
	if len(filter) == 0 || len(filter) > 4096 {
		return fmt.Errorf("invalid filter length")
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl no_new_privs: %v", errno)
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 22 /* PR_SET_SECCOMP */, 2 /* SECCOMP_MODE_FILTER */, uintptr(unsafe.Pointer(&prog)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl seccomp: %v", errno)
	}
	return nil
}

func sandboxBindRO(src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		return nil
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s: %w", src, err)
	}
	if err := syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("remount ro %s: %w", src, err)
	}
	return nil
}

func sandboxBindFile(src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	return syscall.Mount(src, dst, "", syscall.MS_BIND, "")
}

func runSandboxInit(args []string) int {
	if len(args) < 2 || args[0] != "--" {
		fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": sandbox init requires -- CMD")
		return exitUnsupported
	}
	childArgs := args[1:]
	if fdStr := os.Getenv("RAIL_SANDBOX_READY_FD"); fdStr != "" {
		fd, aerr := strconv.Atoi(fdStr)
		if aerr != nil || fd < 3 {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": sandbox setup failed: invalid readiness fd")
			return sandboxSetupExitCode
		}
		ready := os.NewFile(uintptr(fd), "rail-sandbox-ready")
		var b [1]byte
		n, rerr := ready.Read(b[:])
		_ = ready.Close()
		if rerr != nil || n != 1 {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": sandbox setup failed: parent readiness pipe closed")
			return sandboxSetupExitCode
		}
	}
	if err := setupSandboxAndExec(childArgs); err != nil {
		fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": sandbox setup failed: "+sanitizeTerminal(err.Error()))
		return sandboxSetupExitCode
	}
	return sandboxSetupExitCode
}

func setupSandboxAndExec(childArgs []string) error {
	if _, ok := sandboxSyscallTable(); !ok {
		return fmt.Errorf("unsupported architecture")
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	newRoot, err := os.MkdirTemp("", "rail-sandbox-root-")
	if err != nil {
		return fmt.Errorf("create sandbox root dir: %w", err)
	}
	if err := syscall.Mount("tmpfs", newRoot, "tmpfs", 0, "mode=0755,size=64m"); err != nil {
		return fmt.Errorf("mount root tmpfs: %w", err)
	}
	for _, dir := range []string{"proc", "dev", "tmp", "run/rail", "workspace", "usr", "etc", "oldroot"} {
		if err := os.MkdirAll(filepath.Join(newRoot, dir), 0o755); err != nil {
			return err
		}
	}
	for _, src := range []string{"/usr", "/etc"} {
		if err := sandboxBindRO(src, filepath.Join(newRoot, strings.TrimPrefix(src, "/"))); err != nil {
			return err
		}
	}
	for link, target := range map[string]string{
		"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib64": "usr/lib64",
	} {
		_ = os.Symlink(target, filepath.Join(newRoot, link))
	}
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"} {
		if err := sandboxBindFile(dev, filepath.Join(newRoot, "dev", filepath.Base(dev))); err != nil {
			return err
		}
	}
	hostSockDir := os.Getenv("RAIL_SANDBOX_HOST_SOCKET_DIR")
	sockName := os.Getenv("RAIL_SANDBOX_SOCKET_NAME")
	if hostSockDir == "" || sockName == "" {
		return fmt.Errorf("sandbox socket environment missing")
	}
	if err := syscall.Mount(hostSockDir, filepath.Join(newRoot, "run", "rail"), "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind socket dir: %w", err)
	}
	if err := syscall.Mount("proc", filepath.Join(newRoot, "proc"), "proc", 0, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	if err := syscall.Mount("tmpfs", filepath.Join(newRoot, "tmp"), "tmpfs", 0, "mode=1777,size=64m"); err != nil {
		return fmt.Errorf("mount tmp: %w", err)
	}
	if err := syscall.Mount("tmpfs", filepath.Join(newRoot, "workspace"), "tmpfs", 0, "mode=0755,size=16m"); err != nil {
		return fmt.Errorf("mount workspace: %w", err)
	}
	if err := syscall.PivotRoot(newRoot, filepath.Join(newRoot, "oldroot")); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return err
	}
	if err := syscall.Unmount("/oldroot", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount old root: %w", err)
	}
	_ = os.Remove("/oldroot")
	if err := os.Chdir("/workspace"); err != nil {
		return err
	}
	env := make([]string, 0, 16)
	pathVal := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k, v := kv[:idx], kv[idx+1:]
		if strings.HasPrefix(k, "RAIL_SANDBOX_") || k == "RAIL_ATTEST_KEY_FILE" {
			continue
		}
		if k == "RAIL_IPC_SOCKET" {
			v = "/run/rail/" + sockName
		}
		if k == "PATH" && v != "" {
			pathVal = v
		}
		env = append(env, k+"="+v)
	}
	_ = os.Setenv("PATH", pathVal)
	bin := childArgs[0]
	if !strings.Contains(bin, "/") {
		resolved, lerr := exec.LookPath(bin)
		if lerr != nil {
			return fmt.Errorf("command not found in sandbox: %s", bin)
		}
		bin = resolved
	}
	if err := installSandboxSeccomp(); err != nil {
		return err
	}
	return syscall.Exec(bin, childArgs, env)
}
