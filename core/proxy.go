// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Transparent HTTP(S) forward proxy (SPEC-007 §3.10).
//
// Plain HTTP proxy requests (absolute-form URIs) and CONNECT-intercepted TLS
// requests are mapped to EgressRequest frames and routed through the
// AgentEgressConfig pipeline, which enforces the secret host allowlist,
// capability pinning (method/path/body/schema), single-use lease binding, and
// JIT credential injection. CONNECT to a host outside the allowlist is
// refused with 403. CONNECT to an allowed host requires an operator-provided
// TLS termination certificate; without one the proxy fails closed with 501.

// ProxyConfig configures the forward proxy.
type ProxyConfig struct {
	Agent        AgentEgressConfig
	AllowedHosts []string
	SecretID     [16]byte
	ResourceID   uint64
	PathPrefix   string
	MaxBodyBytes int
	TLSConfig    *tls.Config
	// AllowPrivateHosts is an explicit development opt-in for loopback and
	// private proxy destinations (rail serve --allow-private-hosts).
	AllowPrivateHosts bool
	// AmountMinor is the default monetary amount (minor units) when a proxy
	// request body does not declare amount or amount_minor.
	AmountMinor int64
}

// ProxyHandler is an http.Handler implementing the Rail forward proxy.
type ProxyHandler struct {
	cfg     ProxyConfig
	allowed map[string]bool
	anyHost bool
}

// NewProxyHandler validates configuration.
func NewProxyHandler(cfg ProxyConfig) (*ProxyHandler, *Error) {
	if err := cfg.Agent.validate(); err != nil {
		return nil, err
	}
	if isZero16(cfg.SecretID) || len(cfg.AllowedHosts) == 0 || len(cfg.AllowedHosts) > MaxSecretHosts {
		return nil, errCode(ErrInvalidArgument, "proxy allowlist")
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = EgressMaxBodyLen
	}
	if cfg.MaxBodyBytes < 1 || cfg.MaxBodyBytes > MaxStreamBodyBytes {
		return nil, errCode(ErrInvalidArgument, "proxy body bound")
	}
	if cfg.AmountMinor < 0 {
		return nil, errCode(ErrInvalidArgument, "proxy amount")
	}
	if cfg.TLSConfig != nil && len(cfg.TLSConfig.Certificates) == 0 {
		return nil, errCode(ErrInvalidArgument, "proxy tls config requires certificates")
	}
	p := &ProxyHandler{cfg: cfg, allowed: map[string]bool{}}
	for _, h := range cfg.AllowedHosts {
		host, port, ok := splitHostPortDefault(h, 0)
		if !ok || host == "" {
			return nil, errCode(ErrInvalidArgument, "proxy allowed host")
		}
		if host != "*" {
			if verr := validateEgressHostWithMode(host, cfg.AllowPrivateHosts); verr != nil {
				return nil, errCode(ErrInvalidArgument, "proxy allowed host")
			}
		}
		if port == 0 {
			if p.allowed[host] {
				continue
			}
			p.allowed[host] = true
			if host == "*" {
				p.anyHost = true
			}
		} else {
			p.allowed[host+":"+strconv.Itoa(int(port))] = true
		}
	}
	return p, nil
}

func splitHostPortDefault(h string, defPort uint16) (string, uint16, bool) {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" || len(h) > 300 {
		return "", 0, false
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 1 {
			host := h[1:end]
			rest := h[end+1:]
			if rest == "" {
				return host, defPort, true
			}
			if strings.HasPrefix(rest, ":") {
				p, err := strconv.Atoi(rest[1:])
				if err != nil || p < 1 || p > 65535 {
					return "", 0, false
				}
				return host, uint16(p), true
			}
		}
		return "", 0, false
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		host := h[:i]
		p, err := strconv.Atoi(h[i+1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		return host, uint16(p), true
	}
	return h, defPort, true
}

func (p *ProxyHandler) hostAllowed(host string, port uint16) bool {
	if p.anyHost {
		return true
	}
	if port != 0 && p.allowed[host+":"+strconv.Itoa(int(port))] {
		return true
	}
	return p.allowed[host]
}

func egressMethodOf(m string) (uint8, bool) {
	switch strings.ToUpper(m) {
	case "GET":
		return EgressMethodGET, true
	case "POST":
		return EgressMethodPOST, true
	case "PUT":
		return EgressMethodPUT, true
	case "PATCH":
		return EgressMethodPATCH, true
	case "DELETE":
		return EgressMethodDELETE, true
	}
	return 0, false
}

func proxyRequestHeaders(h http.Header) []EgressHeader {
	names := make([]string, 0, len(h))
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, RailReservedHeaderPrefix) || lk == "content-digest" || lk == "x-rail-approval" {
			continue
		}
		switch lk {
		case "host", "authorization", "proxy-authorization", "proxy-connection", "connection",
			"keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "content-length",
			"cookie", "set-cookie":
			continue
		}
		names = append(names, k)
	}
	out := make([]EgressHeader, 0, len(names))
	for _, name := range names {
		for _, v := range h.Values(name) {
			out = append(out, EgressHeader{Name: strings.ToLower(name), Value: v})
		}
	}
	return out
}

// egressHeaderMap converts upstream EgressHeaders to an http.Header so every
// response passes through the same hop-by-hop and credential-leak filter.
func egressHeaderMap(hs []EgressHeader) http.Header {
	tmp := http.Header{}
	for _, h := range hs {
		tmp.Add(h.Name, h.Value)
	}
	return tmp
}

func proxyResponseHeaders(h http.Header) http.Header {
	out := http.Header{}
	for k, vals := range h {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
			"trailer", "transfer-encoding", "upgrade", "www-authenticate", "set-cookie",
			"proxy-connection", "content-length":
			continue
		}
		for _, v := range vals {
			out.Add(k, v)
		}
	}
	return out
}

// parseApprovalHeader decodes the optional X-Rail-Approval hex header.
func parseApprovalHeader(v string) ([]byte, *Error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	raw, err := HexKey(v, ApprovalSize)
	if err != nil {
		return nil, errCode(ErrApprovalInvalid, "approval header")
	}
	return raw, nil
}

// proxyAmountMinor resolves the monetary amount from a JSON request body
// ("amount" or "amount_minor", which must agree when both are present) and
// falls back to the configured default for non-JSON or amount-less bodies.
func (p *ProxyHandler) proxyAmountMinor(body []byte) (int64, *Error) {
	if len(body) == 0 || body[0] != '{' {
		return p.cfg.AmountMinor, nil
	}
	val, jerr := parseStrictJSON(body)
	if jerr != nil {
		return p.cfg.AmountMinor, nil
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return p.cfg.AmountMinor, nil
	}
	rawAmount, hasAmount := obj["amount"]
	rawMinor, hasMinor := obj["amount_minor"]
	if hasAmount && hasMinor {
		a, aok := jsonIntegerMinor(rawAmount)
		b, bok := jsonIntegerMinor(rawMinor)
		if !aok || !bok || a != b {
			return 0, errCode(ErrAmountInvalid, "amount and amount_minor disagree or are invalid")
		}
		return a, nil
	}
	if hasAmount {
		amt, iok := jsonIntegerMinor(rawAmount)
		if !iok {
			return 0, errCode(ErrAmountInvalid, "amount must be a non-negative integer")
		}
		return amt, nil
	}
	if hasMinor {
		amt, iok := jsonIntegerMinor(rawMinor)
		if !iok {
			return 0, errCode(ErrAmountInvalid, "amount_minor must be a non-negative integer")
		}
		return amt, nil
	}
	return p.cfg.AmountMinor, nil
}

func (p *ProxyHandler) call(method string, host string, port uint16, path string, headers http.Header, body []byte, idemHeader string, approval []byte) (EgressResult, *Error) {
	var out EgressResult
	em, ok := egressMethodOf(method)
	if !ok {
		return out, errCode(ErrEgressRequestInvalid, "proxy method")
	}
	if !p.hostAllowed(host, port) {
		return out, errCode(ErrEgressHostDenied, "proxy host not allowed")
	}
	if p.cfg.PathPrefix != "" && !strings.HasPrefix(path, p.cfg.PathPrefix) {
		return out, errCode(ErrCapabilityDenied, "proxy path prefix")
	}
	if len(body) > p.cfg.MaxBodyBytes {
		return out, errCode(ErrCapabilityDenied, "proxy body bound")
	}
	idemKey, ok := decodeIdempotencyHeader(idemHeader)
	if !ok {
		h := sha256.New()
		h.Write([]byte("RAIL-PROXY-IDEM-V1"))
		h.Write([]byte(method))
		h.Write([]byte(host))
		h.Write([]byte(path))
		h.Write(body)
		sum := h.Sum(nil)
		copy(idemKey[:], sum[0:16])
		if idemKey == ([16]byte{}) {
			idemKey[0] = 1
		}
	}
	amountMinor, aerr := p.proxyAmountMinor(body)
	if aerr != nil {
		return out, aerr
	}
	return p.cfg.Agent.executeEgressWithApprovalAmount(p.cfg.SecretID, p.cfg.ResourceID, em, host, port, path,
		proxyRequestHeaders(headers), body, idemKey, IdempotencyClassIdempotentSafe, approval, amountMinor)
}

// ServeHTTP dispatches CONNECT and plain HTTP forward-proxy requests.
func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	host := r.Host
	port := uint16(80)
	if r.URL != nil && r.URL.Host != "" {
		h, pt, ok := splitHostPortDefault(r.URL.Host, 80)
		if !ok {
			http.Error(w, "invalid target host", http.StatusBadRequest)
			return
		}
		host, port = h, pt
	} else if h, pt, ok := splitHostPortDefault(r.Host, 80); ok {
		host, port = h, pt
	} else {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}
	path := "/"
	if r.URL != nil {
		path = r.URL.RequestURI()
		if path == "" {
			path = "/"
		}
	}
	if !validPath(path) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(p.cfg.MaxBodyBytes)+1))
	if err != nil || len(body) > p.cfg.MaxBodyBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	approval, aerr := parseApprovalHeader(r.Header.Get(ClearingHeaderApproval))
	if aerr != nil {
		p.writeProxyError(w, aerr)
		return
	}
	res, cerr := p.call(r.Method, host, port, path, r.Header, body, r.Header.Get("Idempotency-Key"), approval)
	if cerr != nil {
		p.writeProxyError(w, cerr)
		return
	}
	if res.Encoded != nil {
		if decoded, derr := DecodeEgressResponse(res.Encoded); derr == nil {
			res = *decoded
		}
	}
	hdr := proxyResponseHeaders(egressHeaderMap(res.Headers))
	for k, vals := range hdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
	w.WriteHeader(int(res.Status))
	_, _ = w.Write(res.Body)
}

func (p *ProxyHandler) writeProxyError(w http.ResponseWriter, err *Error) {
	status := http.StatusForbidden
	switch err.Code {
	case ErrEgressHostDenied, ErrCapabilityDenied, ErrEscrowRequired, ErrEscrowInvalid, ErrApprovalInvalid, ErrApprovalExpired, ErrAmountInvalid, ErrSpendLimitExceeded, ErrReceiptExpired:
		status = http.StatusForbidden
	case ErrRateLimitExceeded:
		status = http.StatusTooManyRequests
	case ErrEgressRequestInvalid, ErrMalformed, ErrInvalidArgument:
		status = http.StatusBadRequest
	case ErrResourceExhausted:
		status = http.StatusTooManyRequests
	case ErrUnsupportedSubstrate:
		status = http.StatusNotImplemented
	case ErrCustodianDenied, ErrSecretNotFound, ErrSecretLeaseExpired, ErrSecretLeaseInvalid, ErrSecretLeaseReplayed, ErrAttestationRequired, ErrAttestationInvalid, ErrAttestationExpired:
		status = http.StatusBadGateway
	}
	body, merr := json.Marshal(map[string]string{"error": err.Code, "detail": err.Detail})
	if merr != nil {
		body = []byte(`{"error":"INTERNAL_ERROR"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (p *ProxyHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, ok := splitHostPortDefault(r.Host, 443)
	if !ok || host == "" {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if !p.hostAllowed(host, port) {
		p.writeProxyError(w, errCode(ErrEgressHostDenied, "CONNECT host not allowed"))
		return
	}
	if p.cfg.TLSConfig == nil {
		p.writeProxyError(w, errCode(ErrUnsupportedSubstrate, "CONNECT interception requires TLS termination config"))
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT not supported by server", http.StatusNotImplemented)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, werr := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
		return
	}
	if ferr := buf.Flush(); ferr != nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	tlsConn := tls.Server(conn, p.cfg.TLSConfig)
	if herr := tlsConn.Handshake(); herr != nil {
		return
	}
	defer tlsConn.Close()
	br := bufio.NewReader(tlsConn)
	for {
		req, rerr := http.ReadRequest(br)
		if rerr != nil {
			return
		}
		body, berr := io.ReadAll(io.LimitReader(req.Body, int64(p.cfg.MaxBodyBytes)+1))
		_ = req.Body.Close()
		if berr != nil || len(body) > p.cfg.MaxBodyBytes {
			writeRawProxyResponse(tlsConn, 413, "Request Entity Too Large", "application/json", []byte(`{"error":"EGRESS_REQUEST_INVALID"}`))
			return
		}
		path := req.URL.RequestURI()
		if path == "" {
			path = "/"
		}
		if !validPath(path) {
			writeRawProxyResponse(tlsConn, 400, "Bad Request", "application/json", []byte(`{"error":"EGRESS_REQUEST_INVALID"}`))
			return
		}
		approval, aerr := parseApprovalHeader(req.Header.Get(ClearingHeaderApproval))
		if aerr != nil {
			writeRawProxyResponse(tlsConn, 403, "Forbidden", "application/json", []byte(`{"error":"APPROVAL_INVALID"}`))
			return
		}
		res, cerr := p.call(req.Method, host, port, path, req.Header, body, req.Header.Get("Idempotency-Key"), approval)
		if cerr != nil {
			writeRawProxyResponse(tlsConn, 403, "Forbidden", "application/json", []byte(`{"error":"`+cerr.Code+`"}`))
			return
		}
		if res.Encoded != nil {
			if decoded, derr := DecodeEgressResponse(res.Encoded); derr == nil {
				res = *decoded
			}
		}
		resp := &http.Response{
			StatusCode:    int(res.Status),
			Status:        strconv.Itoa(int(res.Status)) + " " + http.StatusText(int(res.Status)),
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        proxyResponseHeaders(egressHeaderMap(res.Headers)),
			Body:          io.NopCloser(strings.NewReader(string(res.Body))),
			ContentLength: int64(len(res.Body)),
		}
		if werr := resp.Write(tlsConn); werr != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

func writeRawProxyResponse(conn net.Conn, status int, statusText, contentType string, body []byte) {
	hdr := "HTTP/1.1 " + strconv.Itoa(status) + " " + statusText + "\r\n" +
		"Content-Type: " + contentType + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Connection: close\r\n\r\n"
	_, _ = conn.Write([]byte(hdr))
	_, _ = conn.Write(body)
}
