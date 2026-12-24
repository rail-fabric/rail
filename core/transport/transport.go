// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

// Package transport implements a DNS-pinned, TLS-1.3-only EgressSender for
// Rail (SPEC-005 §3.1). It resolves a host exactly once, rejects non-public
// addresses, pins the resolved literal IP into the dialer and Control hook,
// verifies TLS 1.3 with SNI hostname validation, writes one HTTP/1.1 request
// without redirect following, deduplicates by idempotency key, and never
// logs or returns credential bytes.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"rail/core"
)

const (
	DefaultDialTimeout           = 2 * time.Second
	DefaultTLSHandshakeTimeout   = 2 * time.Second
	DefaultResponseHeaderTimeout = 3 * time.Second
	DefaultRequestTimeout        = 5 * time.Second
	DefaultMaxResponseBytes      = 65536
	DefaultMaxConcurrent         = 64
	DefaultMaxIdempotency        = 4096
)

// Resolver is the single DNS lookup surface used by Sender.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config controls Sender. Zero values take the defaults listed in SPEC-005.
// InsecureSkipVerify is intentionally not configurable.
type Config struct {
	Resolver              Resolver
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	RequestTimeout        time.Duration
	MaxResponseBytes      int
	MaxConcurrent         int
	MaxIdempotency        int
	RootCAs               *x509.CertPool
	AllowHosts            []string
	AllowPorts            []uint16

	// dial is a test-only seam. When nil, Sender dials the pinned literal IP
	// with net.Dialer.Control destination verification.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Stats is a snapshot of Sender counters.
type Stats struct {
	Calls    uint64
	Deduped  uint64
	Errors   uint64
	BytesIn  uint64
	BytesOut uint64
}

type idemEntry struct {
	done chan struct{}
	resp core.UpstreamResponse
	err  *core.Error
}

// Sender is a concurrency-safe core.EgressSender implementation.
type Sender struct {
	cfg Config

	sem chan struct{}

	mu       sync.Mutex
	inflight map[[16]byte]*idemEntry
	order    [][16]byte
	stats    Stats
}

// New validates cfg and returns a ready Sender.
func New(cfg Config) (*Sender, *core.Error) {
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.TLSHandshakeTimeout <= 0 {
		cfg.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if cfg.ResponseHeaderTimeout <= 0 {
		cfg.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if cfg.MaxResponseBytes > 16*1024*1024 {
		return nil, errCode(core.ErrInvalidArgument, "max response bytes too large")
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if cfg.MaxConcurrent > 4096 {
		return nil, errCode(core.ErrInvalidArgument, "max concurrent too large")
	}
	if cfg.MaxIdempotency <= 0 {
		cfg.MaxIdempotency = DefaultMaxIdempotency
	}
	if cfg.MaxIdempotency > 65536 {
		return nil, errCode(core.ErrInvalidArgument, "max idempotency too large")
	}
	if len(cfg.AllowPorts) == 0 {
		cfg.AllowPorts = []uint16{443}
	}
	for _, p := range cfg.AllowPorts {
		if p == 0 {
			return nil, errCode(core.ErrInvalidArgument, "port zero")
		}
	}
	if cfg.RequestTimeout < cfg.DialTimeout || cfg.RequestTimeout < cfg.TLSHandshakeTimeout || cfg.RequestTimeout < cfg.ResponseHeaderTimeout {
		return nil, errCode(core.ErrInvalidArgument, "request timeout shorter than phase timeout")
	}
	return &Sender{
		cfg:      cfg,
		sem:      make(chan struct{}, cfg.MaxConcurrent),
		inflight: make(map[[16]byte]*idemEntry),
	}, nil
}

func errCode(code, detail string) *core.Error {
	return &core.Error{Code: code, Detail: detail}
}

// Sentinel errors for static denial and failure reasons. Denial paths return
// these shared values so rejected requests perform zero heap allocations.
// Callers must treat returned errors as immutable.
var (
	errInvalidMethod    = errCode(core.ErrEgressRequestInvalid, "method")
	errHostLength       = errCode(core.ErrEgressRequestInvalid, "host length")
	errHostIPLiteral    = errCode(core.ErrEgressHostDenied, "host ip literal")
	errHostCharacter    = errCode(core.ErrEgressRequestInvalid, "host character")
	errHostLabels       = errCode(core.ErrEgressRequestInvalid, "host labels")
	errHostLabelLength  = errCode(core.ErrEgressRequestInvalid, "host label length")
	errHostLabelHyphen  = errCode(core.ErrEgressRequestInvalid, "host label hyphen")
	errHostMetadata     = errCode(core.ErrEgressHostDenied, "host metadata or localhost")
	errHostNumeric      = errCode(core.ErrEgressHostDenied, "host numeric literal")
	errHostAllowlist    = errCode(core.ErrEgressHostDenied, "host allowlist")
	errPortInvalid      = errCode(core.ErrEgressRequestInvalid, "port")
	errPathInvalid      = errCode(core.ErrEgressRequestInvalid, "path")
	errBodyLength       = errCode(core.ErrEgressRequestInvalid, "body length")
	errHeaderCount      = errCode(core.ErrEgressRequestInvalid, "header count")
	errHeaderName       = errCode(core.ErrEgressRequestInvalid, "header name")
	errHeaderValue      = errCode(core.ErrEgressRequestInvalid, "header value")
	errConcurrencyLimit = errCode(core.ErrEgressFailed, "concurrency limit")
	errResolveFailed    = errCode(core.ErrEgressFailed, "resolve failed")
	errResolveTooMany   = errCode(core.ErrEgressFailed, "resolve too many addresses")
	errResolvedDenied   = errCode(core.ErrEgressHostDenied, "resolved address denied")
	errDialFailed       = errCode(core.ErrEgressFailed, "dial failed")
	errTLSHandshake     = errCode(core.ErrEgressFailed, "tls handshake failed")
	errTLSVersion       = errCode(core.ErrEgressFailed, "tls version")
	errWriteFailed      = errCode(core.ErrEgressFailed, "write failed")
	errReadResponse     = errCode(core.ErrEgressFailed, "read response failed")
	errRedirectBlocked  = errCode(core.ErrEgressRedirectBlocked, "upstream redirect blocked")
	errUpstreamStatus   = errCode(core.ErrEgressFailed, "upstream status")
	errReadBodyFailed   = errCode(core.ErrEgressFailed, "read body failed")
	errResponseTooLarge = errCode(core.ErrEgressFailed, "response too large")
	errUpstreamHeader   = errCode(core.ErrEgressFailed, "upstream header name")
	errUpstreamValue    = errCode(core.ErrEgressFailed, "upstream header value")
	errDuplicateTimeout = errCode(core.ErrEgressFailed, "duplicate wait timeout")
)

var errPinnedMismatch = errors.New("pinned destination mismatch")

// pinnedControl returns a net.Dialer.Control hook that aborts before connect
// unless the socket destination equals the pinned IP.
func pinnedControl(pinned netip.Addr) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errPinnedMismatch
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return errPinnedMismatch
		}
		if ip.Unmap() != pinned {
			return errPinnedMismatch
		}
		return nil
	}
}

// IsPublicIP reports whether ip is a globally routable unicast address outside
// every private, loopback, link-local, metadata, reserved, and transition
// prefix denied by SPEC-005 §3.1.
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range deniedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var deniedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
	"100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7",
	"fe80::/10", "ff00::/8",
)

func mustPrefixes(items ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(items))
	for _, s := range items {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic("transport: bad built-in prefix " + s)
		}
		out = append(out, p)
	}
	return out
}

// ValidateHost enforces the SPEC-003/SPEC-005 egress host rules without
// allocating. Denied hosts return shared immutable sentinel errors.
func ValidateHost(host string) *core.Error {
	n := len(host)
	if n == 0 || n > core.EgressMaxHostLen {
		return errHostLength
	}
	if strings.ContainsAny(host, ":[]") {
		return errHostIPLiteral
	}
	for i := 0; i < n; i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return errHostCharacter
	}
	if host[0] == '.' || host[n-1] == '.' || strings.Contains(host, "..") {
		return errHostLabels
	}
	// Syntactic IPv4 literal check: only digits and dots with at least one
	// dot. Avoids netip.ParseAddr, which allocates an error on every valid
	// hostname and would break the zero-allocation denial contract.
	allDigitsDots := true
	hasDot := false
	for i := 0; i < n; i++ {
		c := host[i]
		if c == '.' {
			hasDot = true
			continue
		}
		if c < '0' || c > '9' {
			allDigitsDots = false
			break
		}
	}
	if allDigitsDots && hasDot {
		return errHostIPLiteral
	}
	start := 0
	lastStart := 0
	for i := 0; i <= n; i++ {
		if i == n || host[i] == '.' {
			label := host[start:i]
			if len(label) == 0 || len(label) > 63 {
				return errHostLabelLength
			}
			if label[0] == '-' || label[len(label)-1] == '-' {
				return errHostLabelHyphen
			}
			lastStart = start
			start = i + 1
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return errHostMetadata
	}
	last := host[lastStart:]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return errHostNumeric
	}
	return nil
}

func (s *Sender) hostAllowed(host string) bool {
	if len(s.cfg.AllowHosts) == 0 {
		return true
	}
	for _, h := range s.cfg.AllowHosts {
		if host == h {
			return true
		}
	}
	return false
}

func (s *Sender) portAllowed(port uint16) bool {
	for _, p := range s.cfg.AllowPorts {
		if p == port {
			return true
		}
	}
	return false
}

func methodString(m uint8) (string, bool) {
	switch m {
	case core.EgressMethodGET:
		return http.MethodGet, true
	case core.EgressMethodPOST:
		return http.MethodPost, true
	case core.EgressMethodPUT:
		return http.MethodPut, true
	case core.EgressMethodPATCH:
		return http.MethodPatch, true
	case core.EgressMethodDELETE:
		return http.MethodDelete, true
	default:
		return "", false
	}
}

var forbiddenReqHeaderNames = [...]string{
	"host", "content-length", "transfer-encoding",
	"connection", "keep-alive", "te", "trailer",
	"upgrade", "proxy-connection", "proxy-authorization",
	"cookie", "set-cookie", "authorization-proxy",
}

func isForbiddenReqHeader(name string) bool {
	for _, f := range forbiddenReqHeaderNames {
		if strings.EqualFold(name, f) {
			return true
		}
	}
	return false
}

var forbiddenRespHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true,
	"proxy-authorization": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true, "www-authenticate": true,
	"set-cookie": true, "proxy-connection": true, "content-length": true,
	"location": true,
}

func validToken(name string) bool {
	if len(name) == 0 || len(name) > core.EgressMaxHeaderNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(v []byte) bool {
	if len(v) > core.EgressMaxHeaderValueLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// Send executes one pinned upstream request. See SPEC-005 §3.1.
func (s *Sender) Send(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	var zero core.UpstreamResponse
	method, ok := methodString(req.Method)
	if !ok {
		return zero, s.fail(errInvalidMethod)
	}
	if err := ValidateHost(req.Host); err != nil {
		return zero, s.fail(err)
	}
	if !s.hostAllowed(req.Host) {
		return zero, s.fail(errHostAllowlist)
	}
	if req.Port == 0 || !s.portAllowed(req.Port) {
		return zero, s.fail(errPortInvalid)
	}
	if len(req.Path) < 1 || len(req.Path) > core.EgressMaxPathLen || req.Path[0] != '/' ||
		strings.ContainsAny(req.Path, " #\\%") || strings.Contains(req.Path, "..") {
		return zero, s.fail(errPathInvalid)
	}
	if len(req.Body) > core.EgressMaxBodyLen {
		return zero, s.fail(errBodyLength)
	}
	if len(req.Headers) > core.EgressMaxHeaders {
		return zero, s.fail(errHeaderCount)
	}
	for _, h := range req.Headers {
		if !validToken(h.Name) || isForbiddenReqHeader(h.Name) {
			return zero, s.fail(errHeaderName)
		}
		if !validHeaderValue(h.Value) {
			return zero, s.fail(errHeaderValue)
		}
	}

	key := req.IdempotencyKey
	if key == ([16]byte{}) {
		resp, err := s.execute(method, req)
		if err != nil {
			return zero, s.fail(err)
		}
		return resp, nil
	}
	return s.sendDeduped(method, req)
}

func (s *Sender) fail(err *core.Error) *core.Error {
	s.mu.Lock()
	s.stats.Errors++
	s.mu.Unlock()
	return err
}

func cloneResp(r core.UpstreamResponse) core.UpstreamResponse {
	out := core.UpstreamResponse{Status: r.Status}
	if len(r.Headers) > 0 {
		out.Headers = make([]core.EgressHeader, len(r.Headers))
		copy(out.Headers, r.Headers)
	}
	if len(r.Body) > 0 {
		out.Body = make([]byte, len(r.Body))
		copy(out.Body, r.Body)
	}
	return out
}

func (s *Sender) sendDeduped(method string, req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	key := req.IdempotencyKey
	s.mu.Lock()
	if e, ok := s.inflight[key]; ok {
		s.stats.Deduped++
		s.mu.Unlock()
		select {
		case <-e.done:
			if e.err != nil {
				return core.UpstreamResponse{}, e.err
			}
			return cloneResp(e.resp), nil
		case <-time.After(s.cfg.RequestTimeout):
			return core.UpstreamResponse{}, s.fail(errDuplicateTimeout)
		}
	}
	e := &idemEntry{done: make(chan struct{})}
	s.inflight[key] = e
	s.order = append(s.order, key)
	s.mu.Unlock()

	resp, err := s.execute(method, req)

	s.mu.Lock()
	if err != nil {
		e.err = err
	} else {
		e.resp = cloneResp(resp)
	}
	close(e.done)
	for len(s.order) > s.cfg.MaxIdempotency {
		old := s.order[0]
		s.order = s.order[1:]
		if old != key {
			delete(s.inflight, old)
		} else {
			// Keep the newest entry; drop the next oldest instead.
			if len(s.order) == 0 {
				break
			}
			old2 := s.order[0]
			s.order = s.order[1:]
			if old2 != key {
				delete(s.inflight, old2)
			}
		}
	}
	s.mu.Unlock()
	if err != nil {
		return core.UpstreamResponse{}, s.fail(err)
	}
	return resp, nil
}

func (s *Sender) execute(method string, req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	var zero core.UpstreamResponse
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return zero, errConcurrencyLimit
	}
	s.mu.Lock()
	s.stats.Calls++
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.RequestTimeout)
	defer cancel()

	addrs, derr := s.cfg.Resolver.LookupNetIP(ctx, "ip", req.Host)
	if derr != nil || len(addrs) == 0 {
		return zero, errResolveFailed
	}
	if len(addrs) > 16 {
		return zero, errResolveTooMany
	}
	for _, a := range addrs {
		if !IsPublicIP(a) {
			return zero, errResolvedDenied
		}
	}
	pinned := addrs[0].Unmap()
	portStr := strconv.Itoa(int(req.Port))
	dialAddr := net.JoinHostPort(pinned.String(), portStr)

	dialCtx, dcancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer dcancel()
	var conn net.Conn
	var dialErr error
	if s.cfg.dial != nil {
		conn, dialErr = s.cfg.dial(dialCtx, "tcp", dialAddr)
	} else {
		d := &net.Dialer{
			Timeout:   s.cfg.DialTimeout,
			KeepAlive: -1,
			Control:   pinnedControl(pinned),
		}
		conn, dialErr = d.DialContext(dialCtx, "tcp", dialAddr)
	}
	if dialErr != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return zero, errDialFailed
	}
	defer conn.Close()

	overall := time.Now().Add(s.cfg.RequestTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(overall) {
		overall = d
	}
	_ = conn.SetDeadline(overall)

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: req.Host,
		RootCAs:    s.cfg.RootCAs,
	})
	hsCtx, hcancel := context.WithTimeout(ctx, s.cfg.TLSHandshakeTimeout)
	herr := tlsConn.HandshakeContext(hsCtx)
	hcancel()
	if herr != nil {
		return zero, errTLSHandshake
	}
	if st := tlsConn.ConnectionState(); !st.HandshakeComplete || st.Version < tls.VersionTLS13 {
		return zero, errTLSVersion
	}

	var reqBuf strings.Builder
	reqBuf.Grow(256 + len(req.Path) + len(req.Body))
	reqBuf.WriteString(method)
	reqBuf.WriteByte(' ')
	reqBuf.WriteString(req.Path)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(req.Host)
	if req.Port != 443 {
		reqBuf.WriteByte(':')
		reqBuf.WriteString(portStr)
	}
	reqBuf.WriteString("\r\nConnection: close\r\nContent-Length: ")
	reqBuf.WriteString(strconv.Itoa(len(req.Body)))
	reqBuf.WriteString("\r\n")
	for _, h := range req.Headers {
		reqBuf.WriteString(h.Name)
		reqBuf.WriteString(": ")
		reqBuf.Write(h.Value)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")
	head := []byte(reqBuf.String())

	_ = tlsConn.SetWriteDeadline(time.Now().Add(s.cfg.ResponseHeaderTimeout))
	if _, werr := tlsConn.Write(head); werr != nil {
		return zero, errWriteFailed
	}
	if len(req.Body) > 0 {
		if _, werr := tlsConn.Write(req.Body); werr != nil {
			return zero, errWriteFailed
		}
	}
	s.mu.Lock()
	s.stats.BytesOut += uint64(len(head) + len(req.Body))
	s.mu.Unlock()

	headerDeadline := time.Now().Add(s.cfg.ResponseHeaderTimeout)
	if headerDeadline.After(overall) {
		headerDeadline = overall
	}
	_ = tlsConn.SetReadDeadline(headerDeadline)
	br := bufio.NewReaderSize(tlsConn, 8192)
	httpReq := &http.Request{Method: method}
	resp, rerr := http.ReadResponse(br, httpReq)
	if rerr != nil {
		return zero, errReadResponse
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return zero, errRedirectBlocked
	}
	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		return zero, errUpstreamStatus
	}
	_ = tlsConn.SetReadDeadline(overall)
	limit := int64(s.cfg.MaxResponseBytes) + 1
	body, berr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if berr != nil {
		return zero, errReadBodyFailed
	}
	if len(body) > s.cfg.MaxResponseBytes || len(body) > core.EgressMaxBodyLen {
		return zero, errResponseTooLarge
	}

	headers := make([]core.EgressHeader, 0, len(resp.Header))
	for name, vals := range resp.Header {
		low := strings.ToLower(name)
		if forbiddenRespHeaders[low] {
			continue
		}
		if !validToken(low) {
			return zero, errUpstreamHeader
		}
		for _, v := range vals {
			if !validHeaderValue([]byte(v)) {
				return zero, errUpstreamValue
			}
			headers = append(headers, core.EgressHeader{Name: low, Value: v})
		}
	}
	s.mu.Lock()
	s.stats.BytesIn += uint64(len(body))
	s.mu.Unlock()
	return core.UpstreamResponse{Status: uint16(resp.StatusCode), Headers: headers, Body: body}, nil
}

// Stats returns a snapshot of counters.
func (s *Sender) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
