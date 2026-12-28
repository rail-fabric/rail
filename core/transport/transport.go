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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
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
	// AllowPrivateHosts is an explicit development opt-in that permits
	// loopback and private destinations (for example a local downstream
	// verifier middleware). It is false by default.
	AllowPrivateHosts bool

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
	done      chan struct{}
	resp      core.UpstreamResponse
	err       *core.Error
	completed bool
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
	errInvalidMethod        = errCode(core.ErrEgressRequestInvalid, "method")
	errHostLength           = errCode(core.ErrEgressRequestInvalid, "host length")
	errHostIPLiteral        = errCode(core.ErrEgressHostDenied, "host ip literal")
	errHostCharacter        = errCode(core.ErrEgressRequestInvalid, "host character")
	errHostLabels           = errCode(core.ErrEgressRequestInvalid, "host labels")
	errHostLabelLength      = errCode(core.ErrEgressRequestInvalid, "host label length")
	errHostLabelHyphen      = errCode(core.ErrEgressRequestInvalid, "host label hyphen")
	errHostMetadata         = errCode(core.ErrEgressHostDenied, "host metadata or localhost")
	errHostNumeric          = errCode(core.ErrEgressHostDenied, "host numeric literal")
	errHostAllowlist        = errCode(core.ErrEgressHostDenied, "host allowlist")
	errPortInvalid          = errCode(core.ErrEgressRequestInvalid, "port")
	errPathInvalid          = errCode(core.ErrEgressRequestInvalid, "path")
	errBodyLength           = errCode(core.ErrEgressRequestInvalid, "body length")
	errHeaderCount          = errCode(core.ErrEgressRequestInvalid, "header count")
	errHeaderName           = errCode(core.ErrEgressRequestInvalid, "header name")
	errHeaderValue          = errCode(core.ErrEgressRequestInvalid, "header value")
	errConcurrencyLimit     = errCode(core.ErrEgressFailed, "concurrency limit")
	errResolveFailed        = errCode(core.ErrEgressFailed, "resolve failed")
	errResolveTooMany       = errCode(core.ErrEgressFailed, "resolve too many addresses")
	errResolvedDenied       = errCode(core.ErrEgressHostDenied, "resolved address denied")
	errDialFailed           = errCode(core.ErrEgressFailed, "dial failed")
	errTLSHandshake         = errCode(core.ErrEgressFailed, "tls handshake failed")
	errTLSVersion           = errCode(core.ErrEgressFailed, "tls version")
	errWriteFailed          = errCode(core.ErrEgressFailed, "write failed")
	errReadResponse         = errCode(core.ErrEgressFailed, "read response failed")
	errRedirectBlocked      = errCode(core.ErrEgressRedirectBlocked, "upstream redirect blocked")
	errUpstreamStatus       = errCode(core.ErrEgressFailed, "upstream status")
	errReadBodyFailed       = errCode(core.ErrEgressFailed, "read body failed")
	errResponseTooLarge     = errCode(core.ErrEgressFailed, "response too large")
	errUpstreamHeader       = errCode(core.ErrEgressFailed, "upstream header name")
	errUpstreamValue        = errCode(core.ErrEgressFailed, "upstream header value")
	errDuplicateTimeout     = errCode(core.ErrEgressFailed, "duplicate wait timeout")
	errContentDigestInvalid = errCode(core.ErrContentDigestInvalid, "content digest mismatch")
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
	return ValidateHostWithMode(host, false)
}

// ValidateHostWithMode applies strict egress host validation by default. With
// allowPrivate, loopback and private IP literals and localhost are accepted;
// link-local, metadata, unspecified, and multicast destinations remain denied.
func ValidateHostWithMode(host string, allowPrivate bool) *core.Error {
	if !allowPrivate {
		return validateHostStrict(host)
	}
	if len(host) == 0 || len(host) > core.EgressMaxHostLen {
		return errHostLength
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			return errHostIPLiteral
		}
		if ip.IsLoopback() || ip.IsPrivate() {
			return nil
		}
		return errHostIPLiteral
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil
	}
	return validateHostStrict(host)
}

func validateHostStrict(host string) *core.Error {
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

func (s *Sender) resolvedAllowed(ip netip.Addr) bool {
	if !s.cfg.AllowPrivateHosts {
		return IsPublicIP(ip)
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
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

// validHeaderValueFor permits the two Rail-injected clearing headers
// (Rail-Clearing-Receipt, Content-Digest) up to RailHeaderMaxValueLen while
// keeping the strict 1024-byte cap for all caller headers. Other reserved
// headers are rejected outright at the transport boundary.
func validHeaderValueFor(name string, v []byte) bool {
	if core.IsReservedRailHeader(name) {
		if name != core.ClearingHeaderReceipt && name != core.ClearingHeaderReceiptRef && name != core.ClearingHeaderContentDigest {
			return false
		}
		if len(v) == 0 || len(v) > core.RailHeaderMaxValueLen {
			return false
		}
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 || v[i] > 0x7e {
				return false
			}
		}
		return true
	}
	return validHeaderValue(v)
}

// validRequestPath enforces the same strict rule as core.validPath on every
// sender path: bytes 0x21..0x7E only, no '#', '\\', or '%', no ".." segment.
func validRequestPath(path string) bool {
	if len(path) < 1 || len(path) > core.EgressMaxPathLen || path[0] != '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c < 0x21 || c > 0x7e || c == '#' || c == '\\' || c == '%' {
			return false
		}
	}
	start := 0
	for i := 0; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' {
			if i-start == 2 && path[start] == '.' && path[start+1] == '.' {
				return false
			}
			start = i + 1
		}
	}
	return true
}

// Send executes one pinned upstream request. See SPEC-005 §3.1 and SPEC-007 §3.4.
func (s *Sender) Send(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	var zero core.UpstreamResponse
	method, ok := methodString(req.Method)
	if !ok {
		return zero, s.fail(errInvalidMethod)
	}
	if err := ValidateHostWithMode(req.Host, s.cfg.AllowPrivateHosts); err != nil {
		return zero, s.fail(err)
	}
	if !s.hostAllowed(req.Host) {
		return zero, s.fail(errHostAllowlist)
	}
	if req.Port == 0 || !s.portAllowed(req.Port) {
		return zero, s.fail(errPortInvalid)
	}
	if !validRequestPath(req.Path) {
		return zero, s.fail(errPathInvalid)
	}
	if len(req.Body) > core.EgressMaxBodyLen {
		return zero, s.fail(errBodyLength)
	}
	if len(req.Headers) > core.EgressMaxHeaders+core.MaxClearingHeaders {
		return zero, s.fail(errHeaderCount)
	}
	for _, h := range req.Headers {
		if !validToken(h.Name) || isForbiddenReqHeader(h.Name) {
			return zero, s.fail(errHeaderName)
		}
		if !validHeaderValueFor(h.Name, h.Value) {
			return zero, s.fail(errHeaderValue)
		}
	}

	key := req.IdempotencyKey
	if key == ([16]byte{}) {
		resp, err := s.execute(method, req, bytes.NewReader(req.Body), int64(len(req.Body)))
		if err != nil {
			return zero, s.fail(err)
		}
		return resp, nil
	}
	return s.sendDeduped(method, req)
}

// SendStream streams a content-addressed body of bodyLen bytes to the pinned
// upstream while computing its SHA-256 Content-Digest in O(1) memory. If the
// request carries a Content-Digest header, the streamed digest must match it
// or the call fails closed with CONTENT_DIGEST_INVALID.
func (s *Sender) SendStream(req core.UpstreamRequest, body io.Reader, bodyLen int64) (core.UpstreamResponse, *core.Error) {
	var zero core.UpstreamResponse
	method, ok := methodString(req.Method)
	if !ok {
		return zero, s.fail(errInvalidMethod)
	}
	if err := ValidateHostWithMode(req.Host, s.cfg.AllowPrivateHosts); err != nil {
		return zero, s.fail(err)
	}
	if !s.hostAllowed(req.Host) {
		return zero, s.fail(errHostAllowlist)
	}
	if req.Port == 0 || !s.portAllowed(req.Port) {
		return zero, s.fail(errPortInvalid)
	}
	if !validRequestPath(req.Path) {
		return zero, s.fail(errPathInvalid)
	}
	if bodyLen < 0 || bodyLen > core.MaxStreamBodyBytes || (bodyLen > 0 && body == nil) {
		return zero, s.fail(errBodyLength)
	}
	if len(req.Headers) > core.EgressMaxHeaders+core.MaxClearingHeaders {
		return zero, s.fail(errHeaderCount)
	}
	for _, h := range req.Headers {
		if !validToken(h.Name) || isForbiddenReqHeader(h.Name) {
			return zero, s.fail(errHeaderName)
		}
		if !validHeaderValueFor(h.Name, h.Value) {
			return zero, s.fail(errHeaderValue)
		}
	}
	key := req.IdempotencyKey
	if key == ([16]byte{}) {
		resp, err := s.execute(method, req, body, bodyLen)
		if err != nil {
			return zero, s.fail(err)
		}
		return resp, nil
	}
	return s.sendDedupedStream(method, req, body, bodyLen)
}

func (s *Sender) sendDedupedStream(method string, req core.UpstreamRequest, body io.Reader, bodyLen int64) (core.UpstreamResponse, *core.Error) {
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

	resp, err := s.execute(method, req, body, bodyLen)

	s.mu.Lock()
	if err != nil {
		e.err = err
	} else {
		e.resp = cloneResp(resp)
	}
	e.completed = true
	close(e.done)
	s.evictCompletedLocked()
	s.mu.Unlock()
	if err != nil {
		return core.UpstreamResponse{}, s.fail(err)
	}
	return resp, nil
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

	resp, err := s.execute(method, req, bytes.NewReader(req.Body), int64(len(req.Body)))

	s.mu.Lock()
	if err != nil {
		e.err = err
	} else {
		e.resp = cloneResp(resp)
	}
	e.completed = true
	close(e.done)
	// Only completed entries are eligible for FIFO eviction; an in-flight
	// entry must never be removed or a duplicate effect becomes possible.
	s.evictCompletedLocked()
	s.mu.Unlock()
	if err != nil {
		return core.UpstreamResponse{}, s.fail(err)
	}
	return resp, nil
}

func zeroizeBuf(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// dialPinnedAddrs implements RFC 8305-style Happy Eyeballs across every
// validated address with a 250 ms stagger. The first successful connection
// wins and all losing connections are closed (SPEC-007 §3.4).
func (s *Sender) dialPinnedAddrs(ctx context.Context, addrs []netip.Addr, portStr string) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	results := make(chan dialResult, len(addrs))
	var wg sync.WaitGroup
	for i := range addrs {
		addr := addrs[i].Unmap()
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * 250 * time.Millisecond)
				defer t.Stop()
				select {
				case <-ctx.Done():
					results <- dialResult{err: ctx.Err()}
					return
				case <-t.C:
				}
			}
			dialAddr := net.JoinHostPort(addr.String(), portStr)
			dctx, dcancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
			defer dcancel()
			var conn net.Conn
			var err error
			if s.cfg.dial != nil {
				conn, err = s.cfg.dial(dctx, "tcp", dialAddr)
			} else {
				d := &net.Dialer{Timeout: s.cfg.DialTimeout, KeepAlive: -1, Control: pinnedControl(addr)}
				conn, err = d.DialContext(dctx, "tcp", dialAddr)
			}
			if err == nil && conn == nil {
				err = errPinnedMismatch
			}
			results <- dialResult{conn: conn, err: err}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	var lastErr error
	for r := range results {
		if r.err == nil && r.conn != nil {
			cancel()
			go func() {
				for rest := range results {
					if rest.conn != nil {
						_ = rest.conn.Close()
					}
				}
			}()
			return r.conn, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = errPinnedMismatch
	}
	return nil, lastErr
}

// evictCompletedLocked removes completed entries until the table is within
// MaxIdempotency. In-flight entries are never evicted (SPEC-007 §3.4).
// Caller must hold s.mu.
func (s *Sender) evictCompletedLocked() {
	for len(s.order) > s.cfg.MaxIdempotency {
		evicted := false
		for i := 0; i < len(s.order); i++ {
			k := s.order[i]
			ent := s.inflight[k]
			if ent != nil && ent.completed {
				delete(s.inflight, k)
				s.order = append(s.order[:i], s.order[i+1:]...)
				evicted = true
				break
			}
		}
		if !evicted {
			break
		}
	}
}

func (s *Sender) execute(method string, req core.UpstreamRequest, bodyReader io.Reader, bodyLen int64) (core.UpstreamResponse, *core.Error) {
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
		if !s.resolvedAllowed(a) {
			return zero, errResolvedDenied
		}
	}
	portStr := strconv.Itoa(int(req.Port))
	dialCtx, dcancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	conn, dialErr := s.dialPinnedAddrs(dialCtx, addrs, portStr)
	dcancel()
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
		MinVersion:             tls.VersionTLS13,
		ServerName:             req.Host,
		RootCAs:                s.cfg.RootCAs,
		SessionTicketsDisabled: true,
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

	head := make([]byte, 0, 256+len(req.Path))
	head = append(head, method...)
	head = append(head, ' ')
	head = append(head, req.Path...)
	head = append(head, " HTTP/1.1\r\nHost: "...)
	head = append(head, req.Host...)
	if req.Port != 443 {
		head = append(head, ':')
		head = append(head, portStr...)
	}
	head = append(head, "\r\nConnection: close\r\nContent-Length: "...)
	head = append(head, strconv.FormatInt(bodyLen, 10)...)
	head = append(head, "\r\n"...)
	written := 0
	_ = tlsConn.SetWriteDeadline(time.Now().Add(s.cfg.ResponseHeaderTimeout))
	writeAll := func(b []byte) *core.Error {
		if len(b) == 0 {
			return nil
		}
		n, werr := tlsConn.Write(b)
		if werr != nil || n != len(b) {
			return errWriteFailed
		}
		written += n
		return nil
	}
	for _, h := range req.Headers {
		if h.Sensitive {
			// Flush the non-sensitive prefix, then write the credential
			// directly from the caller's locked buffer (SPEC-007 §3.3).
			if werr := writeAll(head); werr != nil {
				zeroizeBuf(head)
				return zero, werr
			}
			head = head[:0]
			if werr := writeAll([]byte(h.Name + ": ")); werr != nil {
				zeroizeBuf(head)
				return zero, werr
			}
			if werr := writeAll(h.Value); werr != nil {
				zeroizeBuf(head)
				return zero, werr
			}
			if werr := writeAll([]byte("\r\n")); werr != nil {
				zeroizeBuf(head)
				return zero, werr
			}
			continue
		}
		head = append(head, h.Name...)
		head = append(head, ": "...)
		head = append(head, h.Value...)
		head = append(head, "\r\n"...)
	}
	head = append(head, "\r\n"...)
	if werr := writeAll(head); werr != nil {
		zeroizeBuf(head)
		return zero, werr
	}
	zeroizeBuf(head)
	if bodyLen > 0 {
		h := sha256.New()
		n, cerr := io.Copy(io.MultiWriter(tlsConn, h), io.LimitReader(bodyReader, bodyLen+1))
		if cerr != nil || n != bodyLen {
			return zero, errWriteFailed
		}
		written += int(n)
		var got [32]byte
		copy(got[:], h.Sum(nil))
		for _, hdr := range req.Headers {
			if strings.EqualFold(hdr.Name, core.ClearingHeaderContentDigest) {
				want, perr := core.ParseContentDigestHeader(string(hdr.Value))
				if perr != nil {
					return zero, perr
				}
				if want != got {
					return zero, errContentDigestInvalid
				}
				break
			}
		}
	}
	s.mu.Lock()
	s.stats.BytesOut += uint64(written)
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
	sort.Slice(headers, func(i, j int) bool {
		if headers[i].Name != headers[j].Name {
			return headers[i].Name < headers[j].Name
		}
		return headers[i].Value < headers[j].Value
	})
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
