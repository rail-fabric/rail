// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
)

// SPEC-003 §3.6 JIT egress request/response constants.
const (
	EgressRequestMagic       = "RAILJIT1"
	EgressRequestVersion     = 1
	EgressRequestHeaderSize  = 128
	EgressRequestMaxBytes    = 65536
	EgressResponseMagic      = "RAILRSP1"
	EgressResponseVersion    = 1
	EgressResponseHeaderSize = 32
	EgressResponseMaxBytes   = 65536
	EgressMaxHostLen         = 253
	EgressMaxPathLen         = 2048
	EgressMaxHeaders         = 64
	EgressMaxHeaderNameLen   = 64
	EgressMaxHeaderValueLen  = 1024
	EgressMaxBodyLen         = 65536
)

// Egress methods.
const (
	EgressMethodGET    uint8 = 1
	EgressMethodPOST   uint8 = 2
	EgressMethodPUT    uint8 = 3
	EgressMethodPATCH  uint8 = 4
	EgressMethodDELETE uint8 = 5
)

var forbiddenRequestHeaders = map[string]struct{}{
	"host": {}, "authorization": {}, "proxy-authorization": {}, "cookie": {},
	"set-cookie": {}, "content-length": {}, "transfer-encoding": {},
	"connection": {}, "keep-alive": {}, "te": {}, "trailer": {},
	"upgrade": {}, "proxy-connection": {},
}

var forbiddenResponseHeaders = map[string]struct{}{
	"connection": {}, "keep-alive": {}, "proxy-authenticate": {},
	"proxy-authorization": {}, "te": {}, "trailer": {}, "transfer-encoding": {},
	"upgrade": {}, "www-authenticate": {}, "set-cookie": {},
	"proxy-connection": {}, "content-length": {},
}

type EgressHeader struct {
	Name  string
	Value string
}

type EgressRequest struct {
	Method         uint8
	Scheme         uint8
	Host           string
	Port           uint16
	Path           string
	Headers        []EgressHeader
	Body           []byte
	WorkloadID     [16]byte
	SecretID       [16]byte
	IdempotencyKey [16]byte
	RequestDigest  [32]byte
	// Clearing carries Rail-injected clearing headers (Rail-Clearing-Receipt,
	// Content-Digest). It is in-process only and is never serialized in
	// RAILJIT1 frames (SPEC-009). Untrusted workloads cannot set it.
	Clearing []EgressHeader
}

type EgressResponse struct {
	Status  uint16
	Headers []EgressHeader
	Body    []byte
	// Encoded holds the canonical encoded response when produced by the JIT
	// injector. It is not part of the wire layout and is ignored on encode.
	Encoded []byte
}

// EgressResult is the redacted response returned by the custodian.
type EgressResult = EgressResponse

type UpstreamHeader struct {
	Name  string
	Value []byte
	// Sensitive marks the injected credential header so the transport writes it
	// directly from the caller's locked buffer without copying it into a
	// request assembly buffer (SPEC-007 §3.3).
	Sensitive bool
}

type UpstreamRequest struct {
	Method         uint8
	Host           string
	Port           uint16
	Path           string
	Headers        []UpstreamHeader
	Body           []byte
	IdempotencyKey [16]byte
}

type UpstreamResponse struct {
	Status  uint16
	Headers []EgressHeader
	Body    []byte
}

// EgressSender is the substrate transport boundary. It MUST NOT follow
// redirects, MUST pin connections to validated IPs, MUST deduplicate by
// IdempotencyKey, and MUST NOT log credential header values.
type EgressSender interface {
	Send(req UpstreamRequest) (UpstreamResponse, *Error)
}

func validHeaderName(name string) bool {
	if len(name) < 1 || len(name) > EgressMaxHeaderNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validHeaderValueBytes(v []byte) bool {
	if len(v) > EgressMaxHeaderValueLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func validPath(path string) bool {
	if len(path) < 1 || len(path) > EgressMaxPathLen || path[0] != '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c < 0x21 || c > 0x7e || c == '#' || c == '\\' || c == '%' {
			return false
		}
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// validateEgressHost enforces strict lowercase RFC 1123 DNS syntax and denies
// IP literals, localhost, metadata endpoints, and numeric-only final labels.
func validateEgressHost(host string) *Error {
	if len(host) == 0 || len(host) > EgressMaxHostLen {
		return errCode(ErrEgressRequestInvalid, "host length")
	}
	if strings.ContainsAny(host, ":[]") {
		return errCode(ErrEgressHostDenied, "host ip literal")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return errCode(ErrEgressRequestInvalid, "host character")
	}
	if host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return errCode(ErrEgressRequestInvalid, "host labels")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return errCode(ErrEgressHostDenied, "host ip literal")
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return errCode(ErrEgressRequestInvalid, "host label length")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return errCode(ErrEgressRequestInvalid, "host label hyphen")
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return errCode(ErrEgressHostDenied, "host metadata or localhost")
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return errCode(ErrEgressHostDenied, "host numeric literal")
	}
	return nil
}

func validateRequestHeaders(headers []EgressHeader) *Error {
	if len(headers) > EgressMaxHeaders {
		return errCode(ErrEgressRequestInvalid, "header count")
	}
	seen := make(map[string]struct{}, len(headers))
	for _, h := range headers {
		if !validHeaderName(h.Name) {
			return errCode(ErrEgressRequestInvalid, "header name")
		}
		if IsReservedRailHeader(h.Name) {
			return errCode(ErrEgressRequestInvalid, "reserved rail header")
		}
		if _, bad := forbiddenRequestHeaders[h.Name]; bad {
			return errCode(ErrEgressRequestInvalid, "forbidden header")
		}
		if _, dup := seen[h.Name]; dup {
			return errCode(ErrEgressRequestInvalid, "duplicate header")
		}
		seen[h.Name] = struct{}{}
		if len(h.Value) > EgressMaxHeaderValueLen || !validHeaderValueBytes([]byte(h.Value)) {
			return errCode(ErrEgressRequestInvalid, "header value")
		}
	}
	return nil
}

func validateResponseHeaders(headers []EgressHeader) *Error {
	if len(headers) > EgressMaxHeaders {
		return errCode(ErrEgressRequestInvalid, "response header count")
	}
	for _, h := range headers {
		if !validHeaderName(h.Name) {
			return errCode(ErrEgressRequestInvalid, "response header name")
		}
		if _, bad := forbiddenResponseHeaders[h.Name]; bad {
			return errCode(ErrEgressRequestInvalid, "forbidden response header")
		}
		if len(h.Value) > EgressMaxHeaderValueLen || !validHeaderValueBytes([]byte(h.Value)) {
			return errCode(ErrEgressRequestInvalid, "response header value")
		}
	}
	return nil
}

// validateEgressHostWithMode applies strict egress host validation by
// default. When allowPrivate is true (an explicit development opt-in such as
// `rail serve --allow-private-hosts`), loopback and RFC 1918/ULA literals and
// the localhost name are also accepted; link-local, metadata, unspecified, and
// multicast destinations remain denied.
func validateEgressHostWithMode(host string, allowPrivate bool) *Error {
	if !allowPrivate {
		return validateEgressHost(host)
	}
	if len(host) == 0 || len(host) > EgressMaxHostLen {
		return errCode(ErrEgressRequestInvalid, "host length")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			return errCode(ErrEgressHostDenied, "host ip literal")
		}
		if ip.IsLoopback() || ip.IsPrivate() {
			return nil
		}
		return errCode(ErrEgressHostDenied, "host ip literal")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil
	}
	return validateEgressHost(host)
}

func validateEgressRequestWithMode(req *EgressRequest, allowPrivate bool) *Error {
	if req == nil {
		return errCode(ErrEgressRequestInvalid, "nil request")
	}
	if req.Method < EgressMethodGET || req.Method > EgressMethodDELETE {
		return errCode(ErrEgressRequestInvalid, "method")
	}
	if req.Scheme != 1 {
		return errCode(ErrEgressRequestInvalid, "scheme")
	}
	if req.Port == 0 {
		return errCode(ErrEgressRequestInvalid, "port")
	}
	if isZero16(req.WorkloadID) || isZero16(req.SecretID) || isZero16(req.IdempotencyKey) || isZero32(req.RequestDigest) {
		return errCode(ErrEgressRequestInvalid, "request identifiers")
	}
	if err := validateEgressHostWithMode(req.Host, allowPrivate); err != nil {
		return err
	}
	if !validPath(req.Path) {
		return errCode(ErrEgressRequestInvalid, "path")
	}
	if err := validateRequestHeaders(req.Headers); err != nil {
		return err
	}
	if len(req.Body) > EgressMaxBodyLen {
		return errCode(ErrEgressRequestInvalid, "body length")
	}
	total := EgressRequestHeaderSize + len(req.Host) + len(req.Path) + len(req.Body)
	for _, h := range req.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	if total > EgressRequestMaxBytes {
		return errCode(ErrEgressRequestInvalid, "request too large")
	}
	return nil
}

func validateEgressRequest(req *EgressRequest) *Error {
	return validateEgressRequestWithMode(req, false)
}

func EncodeEgressRequest(req *EgressRequest) ([]byte, *Error) {
	if err := validateEgressRequest(req); err != nil {
		return nil, err
	}
	total := EgressRequestHeaderSize + len(req.Host) + len(req.Path) + len(req.Body)
	for _, h := range req.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	buf := make([]byte, total)
	copy(buf[0:8], EgressRequestMagic)
	buf[8] = EgressRequestVersion
	buf[9] = 1
	binary.LittleEndian.PutUint16(buf[10:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	buf[16] = req.Method
	buf[17] = req.Scheme
	binary.LittleEndian.PutUint16(buf[18:20], uint16(len(req.Host)))
	binary.LittleEndian.PutUint16(buf[20:22], req.Port)
	binary.LittleEndian.PutUint16(buf[22:24], uint16(len(req.Path)))
	binary.LittleEndian.PutUint16(buf[24:26], uint16(len(req.Headers)))
	binary.LittleEndian.PutUint16(buf[26:28], 0)
	binary.LittleEndian.PutUint32(buf[28:32], uint32(len(req.Body)))
	copy(buf[32:48], req.WorkloadID[:])
	copy(buf[48:64], req.SecretID[:])
	copy(buf[64:80], req.IdempotencyKey[:])
	copy(buf[80:112], req.RequestDigest[:])
	off := EgressRequestHeaderSize
	copy(buf[off:], req.Host)
	off += len(req.Host)
	copy(buf[off:], req.Path)
	off += len(req.Path)
	for _, h := range req.Headers {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(len(h.Name)))
		binary.LittleEndian.PutUint16(buf[off+2:off+4], uint16(len(h.Value)))
		off += 4
		copy(buf[off:], h.Name)
		off += len(h.Name)
		copy(buf[off:], h.Value)
		off += len(h.Value)
	}
	copy(buf[off:], req.Body)
	return buf, nil
}

func DecodeEgressRequest(b []byte) (*EgressRequest, *Error) {
	if len(b) < EgressRequestHeaderSize || len(b) > EgressRequestMaxBytes {
		return nil, errCode(ErrEgressRequestInvalid, "request length")
	}
	if string(b[0:8]) != EgressRequestMagic || b[8] != EgressRequestVersion || b[9] != 1 {
		return nil, errCode(ErrEgressRequestInvalid, "request magic or version")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 || binary.LittleEndian.Uint16(b[26:28]) != 0 {
		return nil, errCode(ErrEgressRequestInvalid, "request flags or reserved")
	}
	if binary.LittleEndian.Uint32(b[12:16]) != uint32(len(b)) {
		return nil, errCode(ErrEgressRequestInvalid, "request total length")
	}
	for i := 112; i < 128; i++ {
		if b[i] != 0 {
			return nil, errCode(ErrEgressRequestInvalid, "request reserved1")
		}
	}
	req := &EgressRequest{}
	req.Method = b[16]
	req.Scheme = b[17]
	hostLen := int(binary.LittleEndian.Uint16(b[18:20]))
	req.Port = binary.LittleEndian.Uint16(b[20:22])
	pathLen := int(binary.LittleEndian.Uint16(b[22:24]))
	headerCount := int(binary.LittleEndian.Uint16(b[24:26]))
	bodyLen := int(binary.LittleEndian.Uint32(b[28:32]))
	copy(req.WorkloadID[:], b[32:48])
	copy(req.SecretID[:], b[48:64])
	copy(req.IdempotencyKey[:], b[64:80])
	copy(req.RequestDigest[:], b[80:112])
	if hostLen < 1 || hostLen > EgressMaxHostLen || pathLen < 1 || pathLen > EgressMaxPathLen ||
		headerCount > EgressMaxHeaders || bodyLen > EgressMaxBodyLen {
		return nil, errCode(ErrEgressRequestInvalid, "request field bounds")
	}
	off := EgressRequestHeaderSize
	if off+hostLen+pathLen > len(b) {
		return nil, errCode(ErrEgressRequestInvalid, "request host or path truncated")
	}
	req.Host = string(b[off : off+hostLen])
	off += hostLen
	req.Path = string(b[off : off+pathLen])
	off += pathLen
	if headerCount > 0 {
		req.Headers = make([]EgressHeader, 0, headerCount)
	}
	for i := 0; i < headerCount; i++ {
		if off+4 > len(b) {
			return nil, errCode(ErrEgressRequestInvalid, "request header truncated")
		}
		nameLen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		valLen := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if nameLen < 1 || nameLen > EgressMaxHeaderNameLen || valLen > EgressMaxHeaderValueLen || off+nameLen+valLen > len(b) {
			return nil, errCode(ErrEgressRequestInvalid, "request header bounds")
		}
		name := string(b[off : off+nameLen])
		off += nameLen
		val := string(b[off : off+valLen])
		off += valLen
		req.Headers = append(req.Headers, EgressHeader{Name: name, Value: val})
	}
	if off+bodyLen != len(b) {
		return nil, errCode(ErrEgressRequestInvalid, "request body length")
	}
	if bodyLen > 0 {
		req.Body = make([]byte, bodyLen)
		copy(req.Body, b[off:off+bodyLen])
	}
	if err := validateEgressRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

func validateEgressResponse(resp *EgressResponse) *Error {
	if resp == nil {
		return errCode(ErrEgressRequestInvalid, "nil response")
	}
	if resp.Status < 100 || resp.Status > 599 {
		return errCode(ErrEgressRequestInvalid, "response status")
	}
	if resp.Status >= 300 && resp.Status <= 399 {
		return errCode(ErrEgressRedirectBlocked, "redirect response")
	}
	if err := validateResponseHeaders(resp.Headers); err != nil {
		return err
	}
	if len(resp.Body) > EgressMaxBodyLen {
		return errCode(ErrEgressRequestInvalid, "response body length")
	}
	total := EgressResponseHeaderSize + len(resp.Body)
	for _, h := range resp.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	if total > EgressResponseMaxBytes {
		return errCode(ErrEgressRequestInvalid, "response too large")
	}
	return nil
}

func EncodeEgressResponse(resp *EgressResponse) ([]byte, *Error) {
	if err := validateEgressResponse(resp); err != nil {
		return nil, err
	}
	total := EgressResponseHeaderSize + len(resp.Body)
	for _, h := range resp.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	buf := make([]byte, total)
	copy(buf[0:8], EgressResponseMagic)
	buf[8] = EgressResponseVersion
	buf[9] = 1
	binary.LittleEndian.PutUint16(buf[10:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	binary.LittleEndian.PutUint16(buf[16:18], resp.Status)
	binary.LittleEndian.PutUint16(buf[18:20], uint16(len(resp.Headers)))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(resp.Body)))
	binary.LittleEndian.PutUint64(buf[24:32], 0)
	off := EgressResponseHeaderSize
	for _, h := range resp.Headers {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(len(h.Name)))
		binary.LittleEndian.PutUint16(buf[off+2:off+4], uint16(len(h.Value)))
		off += 4
		copy(buf[off:], h.Name)
		off += len(h.Name)
		copy(buf[off:], h.Value)
		off += len(h.Value)
	}
	copy(buf[off:], resp.Body)
	return buf, nil
}

func DecodeEgressResponse(b []byte) (*EgressResponse, *Error) {
	if len(b) < EgressResponseHeaderSize || len(b) > EgressResponseMaxBytes {
		return nil, errCode(ErrEgressRequestInvalid, "response length")
	}
	if string(b[0:8]) != EgressResponseMagic || b[8] != EgressResponseVersion || b[9] != 1 {
		return nil, errCode(ErrEgressRequestInvalid, "response magic or version")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 || binary.LittleEndian.Uint64(b[24:32]) != 0 {
		return nil, errCode(ErrEgressRequestInvalid, "response flags or reserved")
	}
	if binary.LittleEndian.Uint32(b[12:16]) != uint32(len(b)) {
		return nil, errCode(ErrEgressRequestInvalid, "response total length")
	}
	resp := &EgressResponse{}
	resp.Status = binary.LittleEndian.Uint16(b[16:18])
	headerCount := int(binary.LittleEndian.Uint16(b[18:20]))
	bodyLen := int(binary.LittleEndian.Uint32(b[20:24]))
	if headerCount > EgressMaxHeaders || bodyLen > EgressMaxBodyLen {
		return nil, errCode(ErrEgressRequestInvalid, "response field bounds")
	}
	off := EgressResponseHeaderSize
	if headerCount > 0 {
		resp.Headers = make([]EgressHeader, 0, headerCount)
	}
	for i := 0; i < headerCount; i++ {
		if off+4 > len(b) {
			return nil, errCode(ErrEgressRequestInvalid, "response header truncated")
		}
		nameLen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		valLen := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if nameLen < 1 || nameLen > EgressMaxHeaderNameLen || valLen > EgressMaxHeaderValueLen || off+nameLen+valLen > len(b) {
			return nil, errCode(ErrEgressRequestInvalid, "response header bounds")
		}
		name := string(b[off : off+nameLen])
		off += nameLen
		val := string(b[off : off+valLen])
		off += valLen
		resp.Headers = append(resp.Headers, EgressHeader{Name: name, Value: val})
	}
	if off+bodyLen != len(b) {
		return nil, errCode(ErrEgressRequestInvalid, "response body length")
	}
	if bodyLen > 0 {
		resp.Body = make([]byte, bodyLen)
		copy(resp.Body, b[off:off+bodyLen])
	}
	if err := validateEgressResponse(resp); err != nil {
		return nil, err
	}
	enc := make([]byte, len(b))
	copy(enc, b)
	resp.Encoded = enc
	return resp, nil
}

var redactedMarker = []byte("[REDACTED]")

func redactBytes(data []byte, needles [][]byte) []byte {
	out := data
	for _, n := range needles {
		if len(n) == 0 || len(out) < len(n) {
			continue
		}
		if bytes.Contains(out, n) {
			out = bytes.ReplaceAll(out, n, redactedMarker)
		}
	}
	return out
}

// jitInject builds the upstream request with exactly one injected credential
// header inside a locked scratch buffer, calls the sender, refuses redirects,
// drops sensitive/hop-by-hop response headers, and redacts any echoed secret.
func jitInject(headerName, prefix string, secret []byte, req *EgressRequest, sender EgressSender) (EgressResult, *Error) {
	return jitInjectWithMode(headerName, prefix, secret, req, sender, false)
}

func jitInjectWithMode(headerName, prefix string, secret []byte, req *EgressRequest, sender EgressSender, allowPrivate bool) (EgressResult, *Error) {
	var out EgressResult
	if req == nil || sender == nil || len(secret) == 0 || !validSecretHeaderName(headerName) || !validSecretPrefix(prefix) {
		return out, errCode(ErrCustodianDenied, "jit arguments")
	}
	if err := validateEgressRequestWithMode(req, allowPrivate); err != nil {
		return out, err
	}
	credBuf, lerr := AllocLockedBuffer(len(prefix) + len(secret))
	if lerr != nil {
		return out, errCode(ErrCustodianDenied, "jit scratch lock")
	}
	defer credBuf.Zeroize()
	cred := credBuf.Bytes()
	copy(cred, prefix)
	copy(cred[len(prefix):], secret)
	headers := make([]UpstreamHeader, 0, len(req.Headers)+len(req.Clearing)+1)
	for _, h := range req.Headers {
		headers = append(headers, UpstreamHeader{Name: h.Name, Value: []byte(h.Value)})
	}
	if len(req.Clearing) > 0 {
		if cerr := ValidateClearingHeaders(req.Clearing); cerr != nil {
			return out, cerr
		}
		if len(headers)+len(req.Clearing)+1 > EgressMaxHeaders+MaxClearingHeaders {
			return out, errCode(ErrEgressRequestInvalid, "clearing header count")
		}
		for _, h := range req.Clearing {
			headers = append(headers, UpstreamHeader{Name: h.Name, Value: []byte(h.Value)})
		}
	}
	headers = append(headers, UpstreamHeader{Name: headerName, Value: cred, Sensitive: true})
	up := UpstreamRequest{
		Method:         req.Method,
		Host:           req.Host,
		Port:           req.Port,
		Path:           req.Path,
		Headers:        headers,
		Body:           req.Body,
		IdempotencyKey: req.IdempotencyKey,
	}
	resp, err := sender.Send(up)
	if err != nil {
		switch err.Code {
		case ErrEgressRedirectBlocked:
			return out, errCode(ErrEgressRedirectBlocked, "upstream redirect blocked")
		case ErrEgressHostDenied:
			return out, errCode(ErrEgressHostDenied, "upstream host denied")
		case ErrEgressRequestInvalid:
			return out, errCode(ErrEgressRequestInvalid, "upstream request invalid")
		default:
			return out, errCode(ErrEgressFailed, "sender failed")
		}
	}
	return finalizeEgressResponse(resp, cred, secret)
}

// finalizeEgressResponse enforces redirect/status/header/body bounds, redacts
// any echoed credential, and encodes the canonical response.
func finalizeEgressResponse(resp UpstreamResponse, cred, secret []byte) (EgressResult, *Error) {
	var out EgressResult
	if resp.Status >= 300 && resp.Status <= 399 {
		return out, errCode(ErrEgressRedirectBlocked, "upstream redirect blocked")
	}
	if resp.Status < 100 || resp.Status > 599 {
		return out, errCode(ErrEgressFailed, "upstream status")
	}
	if len(resp.Headers) > EgressMaxHeaders || len(resp.Body) > EgressResponseMaxBytes {
		return out, errCode(ErrEgressFailed, "upstream response bounds")
	}
	needles := [][]byte{cred, secret}
	filtered := make([]EgressHeader, 0, len(resp.Headers))
	for _, h := range resp.Headers {
		if _, drop := forbiddenResponseHeaders[h.Name]; drop {
			continue
		}
		if !validHeaderName(h.Name) || len(h.Value) > EgressMaxHeaderValueLen {
			return out, errCode(ErrEgressFailed, "upstream header")
		}
		v := redactBytes([]byte(h.Value), needles)
		if !validHeaderValueBytes(v) {
			return out, errCode(ErrEgressFailed, "upstream header value")
		}
		filtered = append(filtered, EgressHeader{Name: h.Name, Value: string(v)})
	}
	body := redactBytes(resp.Body, needles)
	if len(body) > EgressMaxBodyLen {
		return out, errCode(ErrEgressFailed, "upstream body")
	}
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)
	out = EgressResult{Status: resp.Status, Headers: filtered, Body: bodyCopy}
	enc, eerr := EncodeEgressResponse(&out)
	if eerr != nil {
		return EgressResult{}, errCode(ErrEgressFailed, "upstream response encode")
	}
	out.Encoded = enc
	return out, nil
}

// MemorySender is an idempotent in-memory EgressSender for tests, self-tests,
// and benchmarks. It deduplicates effects by UpstreamRequest.IdempotencyKey
// and never retains request headers (which contain the injected credential).
type MemorySender struct {
	mu      sync.Mutex
	handler func(UpstreamRequest) (UpstreamResponse, *Error)
	effects map[[16]byte]UpstreamResponse
	calls   int
	applied int
}

func NewMemorySender(handler func(UpstreamRequest) (UpstreamResponse, *Error)) *MemorySender {
	return &MemorySender{handler: handler, effects: make(map[[16]byte]UpstreamResponse)}
}

func cloneUpstreamResponse(r UpstreamResponse) UpstreamResponse {
	out := UpstreamResponse{Status: r.Status}
	if len(r.Headers) > 0 {
		out.Headers = make([]EgressHeader, len(r.Headers))
		copy(out.Headers, r.Headers)
	}
	if len(r.Body) > 0 {
		out.Body = make([]byte, len(r.Body))
		copy(out.Body, r.Body)
	}
	return out
}

func (s *MemorySender) Send(req UpstreamRequest) (UpstreamResponse, *Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if resp, ok := s.effects[req.IdempotencyKey]; ok {
		return cloneUpstreamResponse(resp), nil
	}
	var resp UpstreamResponse
	var err *Error
	if s.handler != nil {
		resp, err = s.handler(req)
	} else {
		resp.Status = 200
	}
	if err != nil {
		return UpstreamResponse{}, err
	}
	s.effects[req.IdempotencyKey] = cloneUpstreamResponse(resp)
	s.applied++
	return cloneUpstreamResponse(resp), nil
}

func (s *MemorySender) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *MemorySender) Applied() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied
}
