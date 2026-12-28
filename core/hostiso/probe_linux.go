// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package hostiso

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"rail/core"
)

const afVsock = 40

func probeUnixSocket(ctx context.Context) *core.Error {
	dir, err := os.MkdirTemp("", "rail-probe-unix-")
	if err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unix socket temp dir")
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "probe.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unix socket listen")
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, aerr := ln.Accept()
		if aerr == nil {
			_ = c.Close()
		}
	}()
	c, derr := net.Dial("unix", path)
	if derr != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unix socket dial")
	}
	_ = c.Close()
	<-done
	if ctx != nil && ctx.Err() != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unix socket probe canceled")
	}
	return nil
}

func probeVsock(ctx context.Context) *core.Error {
	if _, err := os.Stat("/dev/vsock"); err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "vsock device absent")
	}
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM, 0)
	if err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "vsock socket unsupported")
	}
	_ = syscall.Close(fd)
	if ctx != nil && ctx.Err() != nil {
		return errCode(core.ErrUnsupportedSubstrate, "vsock probe canceled")
	}
	return nil
}

func probeNamespace(ctx context.Context) *core.Error {
	if _, err := os.Stat("/proc/self/ns/net"); err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "network namespace unsupported")
	}
	if data, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if len(data) > 0 && data[0] == '0' {
			return errCode(core.ErrUnsupportedSubstrate, "unprivileged user namespaces disabled")
		}
	}
	path, err := exec.LookPath("unshare")
	if err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "unshare utility absent")
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(contextOrBackground(ctx), path, "--user", "--net", "true")
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		apparmor := readSysctlFlag(apparmorUsernsRestrictPath) == "1"
		detail, _ := classifyUnshareFailure("namespace unshare probe failed", stderr.String(), err, apparmor)
		return errCode(core.ErrUnsupportedSubstrate, detail)
	}
	return nil
}

func probeEBPF(ctx context.Context) *core.Error {
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		return errCode(core.ErrUnsupportedSubstrate, "bpf filesystem absent")
	}
	if bpfSyscallNumber == 0 {
		return errCode(core.ErrUnsupportedSubstrate, "bpf syscall number unknown for architecture")
	}
	_, _, errno := syscall.Syscall(bpfSyscallNumber, 0, 0, 0)
	if errno == syscall.ENOSYS {
		return errCode(core.ErrUnsupportedSubstrate, "bpf syscall unsupported")
	}
	if ctx != nil && ctx.Err() != nil {
		return errCode(core.ErrUnsupportedSubstrate, "ebpf probe canceled")
	}
	return nil
}

func contextOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
