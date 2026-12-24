// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

// Package localipc implements the concrete local Unix-domain-socket substrate
// for the SPEC-003 custodian IPC frame protocol (SPEC-005 §3.2).
package localipc

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"rail/core"
)

const (
	FramePrefixSize = 4
	MaxFrameBytes   = core.CustodianFrameMaxBytes

	DefaultMaxConns        = 16
	DefaultMaxFrames       = 64
	DefaultFrameTimeout    = 2 * time.Second
	MaxAllowedConns        = 1024
	MaxAllowedFramesPerCon = 1024
)

// WriteFrame writes a 4-byte big-endian length prefix followed by frame.
func WriteFrame(w io.Writer, frame []byte) error {
	if len(frame) < 1 || len(frame) > MaxFrameBytes {
		return errors.New("frame length out of bounds")
	}
	buf := make([]byte, FramePrefixSize+len(frame))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(frame)))
	copy(buf[4:], frame)
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

// ReadFrame reads exactly one length-prefixed frame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [FramePrefixSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return nil, errors.New("frame length out of bounds")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// ServerConfig configures a local IPC server.
type ServerConfig struct {
	SocketPath   string
	Handler      *core.CustodianServer
	Tick         func() uint64
	AllowedUIDs  []int
	MaxConns     int
	MaxFrames    int
	FrameTimeout time.Duration
	ReplaceStale bool
}

// Server serves custodian frames on a Unix domain socket.
type Server struct {
	cfg ServerConfig

	mu      sync.Mutex
	ln      net.Listener
	closed  bool
	handled uint64
	denied  uint64
	conns   chan struct{}
	wg      sync.WaitGroup
	cancel  context.CancelFunc
}

// NewServer validates cfg and returns a server. Call Start to listen.
func NewServer(cfg ServerConfig) (*Server, *core.Error) {
	if cfg.SocketPath == "" {
		return nil, errCode(core.ErrInvalidArgument, "socket path")
	}
	if cfg.Handler == nil {
		return nil, errCode(core.ErrInvalidArgument, "handler")
	}
	if cfg.Tick == nil {
		cfg.Tick = func() uint64 { return uint64(time.Now().UnixMilli()) }
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.MaxConns > MaxAllowedConns {
		return nil, errCode(core.ErrInvalidArgument, "max conns")
	}
	if cfg.MaxFrames <= 0 {
		cfg.MaxFrames = DefaultMaxFrames
	}
	if cfg.MaxFrames > MaxAllowedFramesPerCon {
		return nil, errCode(core.ErrInvalidArgument, "max frames")
	}
	if cfg.FrameTimeout <= 0 {
		cfg.FrameTimeout = DefaultFrameTimeout
	}
	if cfg.AllowedUIDs == nil {
		cfg.AllowedUIDs = defaultAllowedUIDs()
	}
	return &Server{cfg: cfg, conns: make(chan struct{}, cfg.MaxConns)}, nil
}

func errCode(code, detail string) *core.Error {
	return &core.Error{Code: code, Detail: detail}
}

// Start listens and begins serving in a background goroutine.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("server closed")
	}
	if s.ln != nil {
		s.mu.Unlock()
		return errors.New("server already started")
	}
	path := s.cfg.SocketPath
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 || !s.cfg.ReplaceStale {
			s.mu.Unlock()
			return errors.New("socket path exists")
		}
		if rerr := os.Remove(path); rerr != nil {
			s.mu.Unlock()
			return rerr
		}
	} else if !os.IsNotExist(err) {
		s.mu.Unlock()
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if cerr := os.Chmod(path, 0o600); cerr != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		s.mu.Unlock()
		return cerr
	}
	s.ln = ln
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.mu.Unlock()
	go s.acceptLoop(runCtx)
	return nil
}

func (s *Server) acceptLoop(ctx context.Context) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		select {
		case s.conns <- struct{}{}:
		default:
			_ = conn.Close()
			s.mu.Lock()
			s.denied++
			s.mu.Unlock()
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.conns }()
			defer func() { _ = recover() }()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	if !checkPeerCred(conn, s.cfg.AllowedUIDs) {
		s.mu.Lock()
		s.denied++
		s.mu.Unlock()
		return
	}
	for i := 0; i < s.cfg.MaxFrames; i++ {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.FrameTimeout))
		frame, err := ReadFrame(conn)
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.FrameTimeout))
		resp := s.cfg.Handler.Handle(frame, s.cfg.Tick())
		if err := WriteFrame(conn, resp); err != nil {
			return
		}
		s.mu.Lock()
		s.handled++
		s.mu.Unlock()
	}
}

// Close stops the listener, waits for handlers, and removes the socket path.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cancel := s.cancel
	ln := s.ln
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.cfg.SocketPath)
	return nil
}

// Stats returns handled and denied counters.
func (s *Server) Stats() (handled, denied uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handled, s.denied
}

// Client is a single-connection local IPC client.
type Client struct {
	mu      sync.Mutex
	conn    net.Conn
	timeout time.Duration
}

// Dial connects to a Unix domain socket with a bounded timeout.
func Dial(socketPath string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		timeout = DefaultFrameTimeout
	}
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, timeout: timeout}, nil
}

// Call writes one frame and reads one response frame. It never retries.
func (c *Client) Call(frame []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, errors.New("client closed")
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	if err := WriteFrame(c.conn, frame); err != nil {
		return nil, err
	}
	return ReadFrame(c.conn)
}

// Health performs the SPEC-003 health request.
func (c *Client) Health(requestID uint64) (*core.CustodianFrame, error) {
	req := core.BuildHealthRequestFrame(requestID)
	resp, err := c.Call(req)
	if err != nil {
		return nil, err
	}
	f, cerr := core.DecodeCustodianFrame(resp)
	if cerr != nil {
		return nil, cerr
	}
	return f, nil
}

// Close closes the connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}
