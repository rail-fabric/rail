// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package localipc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "railipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "c.sock")
}

func TestFrameCodecBounds(t *testing.T) {
	var buf bytes.Buffer
	frame := bytes.Repeat([]byte{0xab}, 64)
	if err := WriteFrame(&buf, frame); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("roundtrip: %v %x", err, got)
	}
	if err := WriteFrame(&buf, nil); err == nil {
		t.Fatal("empty frame accepted")
	}
	if err := WriteFrame(&buf, make([]byte, MaxFrameBytes+1)); err == nil {
		t.Fatal("oversized frame accepted")
	}
	// Zero length prefix.
	_, err = ReadFrame(bytes.NewReader([]byte{0, 0, 0, 0}))
	if err == nil {
		t.Fatal("zero length accepted")
	}
	// Oversized length prefix.
	_, err = ReadFrame(bytes.NewReader([]byte{0, 1, 0, 1}))
	if err == nil {
		t.Fatal("oversized length accepted")
	}
	// Truncated payload.
	_, err = ReadFrame(bytes.NewReader([]byte{0, 0, 0, 8, 1, 2}))
	if err == nil {
		t.Fatal("truncated frame accepted")
	}
}

func TestServerHealthAndFraming(t *testing.T) {
	cust, cerr := core.NewCustodian(core.CustodianConfig{})
	if cerr != nil {
		t.Fatal(cerr)
	}
	defer cust.Close()
	handler, herr := core.NewCustodianServer(core.CustodianServerConfig{Custodian: cust})
	if herr != nil {
		t.Fatal(herr)
	}
	path := shortSocketPath(t)
	srv, serr := NewServer(ServerConfig{
		SocketPath:   path,
		Handler:      handler,
		ReplaceStale: true,
		MaxFrames:    2,
		FrameTimeout: time.Second,
		Tick:         func() uint64 { return 1000 },
	})
	if serr != nil {
		t.Fatal(serr)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, derr := Dial(path, time.Second)
	if derr != nil {
		t.Fatal(derr)
	}
	defer c.Close()
	hf, herr2 := c.Health(7)
	if herr2 != nil || hf.Status != core.CustodianStatusOK || len(hf.Payload) != 8 || hf.RequestID != 7 {
		t.Fatalf("health: %+v %v", hf, herr2)
	}
	// Malformed frame gets canonical denied response, then connection hits MaxFrames.
	bad := core.BuildHealthRequestFrame(8)
	bad[8] = 9
	resp, rerr := c.Call(bad)
	if rerr != nil {
		t.Fatal(rerr)
	}
	rf, derr2 := core.DecodeCustodianFrame(resp)
	if derr2 != nil || rf.Status != core.CustodianStatusDenied {
		t.Fatalf("malformed response: %+v %v", rf, derr2)
	}
	// Third frame on same connection exceeds MaxFrames (2), connection closed.
	if _, err := c.Call(core.BuildHealthRequestFrame(9)); err == nil {
		t.Fatal("frame limit not enforced")
	}
	// New connection works.
	c2, d2err := Dial(path, time.Second)
	if d2err != nil {
		t.Fatal(d2err)
	}
	defer c2.Close()
	if hf2, err := c2.Health(10); err != nil || hf2.Status != core.CustodianStatusOK {
		t.Fatalf("second connection health: %v %v", hf2, err)
	}
	// Truncated length prefix closes connection without hanging.
	raw, derr3 := net.DialTimeout("unix", path, time.Second)
	if derr3 != nil {
		t.Fatal(derr3)
	}
	_ = raw.SetDeadline(time.Now().Add(time.Second))
	_, _ = raw.Write([]byte{0, 0, 0, 10, 1, 2})
	_, rerr = ReadFrame(raw)
	if rerr == nil {
		t.Fatal("truncated stream accepted")
	}
	_ = raw.Close()
	handled, _ := srv.Stats()
	if handled < 3 {
		t.Fatalf("stats handled=%d", handled)
	}
	if _, hdenied := handler.Stats(); hdenied < 1 {
		t.Fatalf("handler denied=%d", hdenied)
	}
}

func TestServerRefusesExistingPathAndPeerUID(t *testing.T) {
	cust, _ := core.NewCustodian(core.CustodianConfig{})
	defer cust.Close()
	handler, _ := core.NewCustodianServer(core.CustodianServerConfig{Custodian: cust})
	dir, err := os.MkdirTemp("", "railipc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "existing.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ := NewServer(ServerConfig{SocketPath: path, Handler: handler})
	if err := srv.Start(context.Background()); err == nil {
		srv.Close()
		t.Fatal("existing regular file replaced")
	}
	if runtime.GOOS == "linux" {
		path2 := filepath.Join(dir, "uid.sock")
		srv2, _ := NewServer(ServerConfig{SocketPath: path2, Handler: handler, AllowedUIDs: []int{os.Getuid() + 424242}})
		if err := srv2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer srv2.Close()
		c, derr := Dial(path2, time.Second)
		if derr == nil {
			_ = c.conn.SetDeadline(time.Now().Add(time.Second))
			_, werr := c.Call(core.BuildHealthRequestFrame(1))
			_ = c.Close()
			if werr == nil || errors.Is(werr, io.EOF) && strings.Contains(werr.Error(), "EOF") {
				// EOF means server closed before reading, which is the expected denial.
			}
		}
		time.Sleep(50 * time.Millisecond)
		if h, d := srv2.Stats(); h != 0 || d == 0 {
			t.Fatalf("peer uid denial stats handled=%d denied=%d", h, d)
		}
	}
}
