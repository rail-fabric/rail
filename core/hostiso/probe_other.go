// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package hostiso

import (
	"context"
	"net"
	"os"
	"path/filepath"

	"rail/core"
)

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

func probeVsock(context.Context) *core.Error {
	return errCode(core.ErrUnsupportedSubstrate, "vsock requires linux")
}

func probeNamespace(context.Context) *core.Error {
	return errCode(core.ErrUnsupportedSubstrate, "namespaces require linux")
}

func probeEBPF(context.Context) *core.Error {
	return errCode(core.ErrUnsupportedSubstrate, "ebpf requires linux")
}
