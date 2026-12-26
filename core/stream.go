// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
)

// SPEC-007 §3.6 content-addressed streaming payloads.
const (
	MaxStreamBodyBytes      = 16 << 20 // 16 MiB; covers 10 MiB+ tool payloads
	StreamRequestMagic      = "RAILSTR1"
	StreamRequestVersion    = 1
	StreamRequestHeaderSize = 160
	StreamChunkSize         = 64 * 1024
)

// StreamEgressRequest binds a large body by SHA-256 digest and length. The
// Decision Kernel never reads Body; only the custodian-side egress path does.
type StreamEgressRequest struct {
	EgressRequest
	BodyDigest [32]byte
}

// StreamingSender is implemented by transports that can stream a body to the
// pinned upstream without buffering it in a single heap allocation.
type StreamingSender interface {
	SendStream(req UpstreamRequest, body io.Reader, bodyLen int64) (UpstreamResponse, *Error)
}

// StreamingEgressInjector is implemented by injectors that accept streamed
// requests (SPEC-007 §3.6).
type StreamingEgressInjector interface {
	UseLeaseStream(token []byte, req *StreamEgressRequest, sender StreamingSender, nowTick uint64) (EgressResult, *Error)
}

func streamBodyDigest(body []byte) [32]byte {
	return sha256.Sum256(body)
}

// streamDigestBinds reports whether requestDigest commits to bodyDigest.
// Requests built by NewStreamEgressRequest use requestDigest == bodyDigest.
// Large agent-gateway payloads bind the 32-byte body digest as the
// ActionEnvelope payload, so requestDigest == SHA-256(bodyDigest).
func streamDigestBinds(bodyDigest, requestDigest [32]byte) bool {
	if bodyDigest == requestDigest {
		return true
	}
	return sha256.Sum256(bodyDigest[:]) == requestDigest
}

func validateStreamRequest(req *StreamEgressRequest) *Error {
	return validateStreamRequestWithMode(req, false)
}

func validateStreamRequestWithMode(req *StreamEgressRequest, allowPrivate bool) *Error {
	if req == nil {
		return errCode(ErrEgressRequestInvalid, "nil stream request")
	}
	if len(req.Body) == 0 || len(req.Body) > MaxStreamBodyBytes {
		return errCode(ErrEgressRequestInvalid, "stream body length")
	}
	if req.BodyDigest != streamBodyDigest(req.Body) {
		return errCode(ErrEgressRequestInvalid, "stream body digest")
	}
	if !streamDigestBinds(req.BodyDigest, req.RequestDigest) {
		return errCode(ErrEgressRequestInvalid, "stream request digest")
	}
	base := req.EgressRequest
	base.Body = nil
	if err := validateEgressRequestWithMode(&base, allowPrivate); err != nil {
		return err
	}
	if len(req.Headers) > EgressMaxHeaders {
		return errCode(ErrEgressRequestInvalid, "stream header count")
	}
	if len(req.Host) > EgressMaxHostLen || len(req.Path) > EgressMaxPathLen {
		return errCode(ErrEgressRequestInvalid, "stream host or path")
	}
	total := StreamRequestHeaderSize + len(req.Host) + len(req.Path) + len(req.Body)
	for _, h := range req.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	if total > StreamRequestHeaderSize+EgressMaxHostLen+EgressMaxPathLen+MaxStreamBodyBytes+EgressMaxHeaders*(4+EgressMaxHeaderNameLen+EgressMaxHeaderValueLen) {
		return errCode(ErrEgressRequestInvalid, "stream request too large")
	}
	return nil
}

// EncodeStreamEgressRequest emits a canonical RAILSTR1 frame.
func EncodeStreamEgressRequest(req *StreamEgressRequest) ([]byte, *Error) {
	if err := validateStreamRequest(req); err != nil {
		return nil, err
	}
	total := StreamRequestHeaderSize + len(req.Host) + len(req.Path) + len(req.Body)
	for _, h := range req.Headers {
		total += 4 + len(h.Name) + len(h.Value)
	}
	buf := make([]byte, total)
	copy(buf[0:8], StreamRequestMagic)
	buf[8] = StreamRequestVersion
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
	binary.LittleEndian.PutUint32(buf[32:36], StreamChunkSize)
	binary.LittleEndian.PutUint32(buf[36:40], 0)
	copy(buf[40:56], req.WorkloadID[:])
	copy(buf[56:72], req.SecretID[:])
	copy(buf[72:88], req.IdempotencyKey[:])
	copy(buf[88:120], req.RequestDigest[:])
	copy(buf[120:152], req.BodyDigest[:])
	// 152..160 reserved zero.
	off := StreamRequestHeaderSize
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

// DecodeStreamEgressRequest strictly parses a RAILSTR1 frame and verifies the
// content-addressed body digest.
func DecodeStreamEgressRequest(b []byte) (*StreamEgressRequest, *Error) {
	if len(b) < StreamRequestHeaderSize || len(b) > StreamRequestHeaderSize+EgressMaxHostLen+EgressMaxPathLen+MaxStreamBodyBytes+EgressMaxHeaders*(4+EgressMaxHeaderNameLen+EgressMaxHeaderValueLen) {
		return nil, errCode(ErrEgressRequestInvalid, "stream request length")
	}
	if string(b[0:8]) != StreamRequestMagic || b[8] != StreamRequestVersion || b[9] != 1 {
		return nil, errCode(ErrEgressRequestInvalid, "stream magic or version")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 || binary.LittleEndian.Uint32(b[12:16]) != uint32(len(b)) {
		return nil, errCode(ErrEgressRequestInvalid, "stream flags or total length")
	}
	if binary.LittleEndian.Uint32(b[36:40]) != 0 || binary.LittleEndian.Uint32(b[32:36]) != StreamChunkSize {
		return nil, errCode(ErrEgressRequestInvalid, "stream reserved or chunk size")
	}
	for i := 152; i < StreamRequestHeaderSize; i++ {
		if b[i] != 0 {
			return nil, errCode(ErrEgressRequestInvalid, "stream reserved nonzero")
		}
	}
	req := &StreamEgressRequest{}
	req.Method = b[16]
	req.Scheme = b[17]
	hostLen := int(binary.LittleEndian.Uint16(b[18:20]))
	req.Port = binary.LittleEndian.Uint16(b[20:22])
	pathLen := int(binary.LittleEndian.Uint16(b[22:24]))
	headerCount := int(binary.LittleEndian.Uint16(b[24:26]))
	bodyLen := int(binary.LittleEndian.Uint32(b[28:32]))
	if hostLen < 1 || hostLen > EgressMaxHostLen || pathLen < 1 || pathLen > EgressMaxPathLen ||
		headerCount > EgressMaxHeaders || bodyLen < 1 || bodyLen > MaxStreamBodyBytes {
		return nil, errCode(ErrEgressRequestInvalid, "stream field bounds")
	}
	copy(req.WorkloadID[:], b[40:56])
	copy(req.SecretID[:], b[56:72])
	copy(req.IdempotencyKey[:], b[72:88])
	copy(req.RequestDigest[:], b[88:120])
	copy(req.BodyDigest[:], b[120:152])
	off := StreamRequestHeaderSize
	if off+hostLen+pathLen > len(b) {
		return nil, errCode(ErrEgressRequestInvalid, "stream host or path truncated")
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
			return nil, errCode(ErrEgressRequestInvalid, "stream header truncated")
		}
		nameLen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		valLen := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if nameLen < 1 || nameLen > EgressMaxHeaderNameLen || valLen > EgressMaxHeaderValueLen || off+nameLen+valLen > len(b) {
			return nil, errCode(ErrEgressRequestInvalid, "stream header bounds")
		}
		name := string(b[off : off+nameLen])
		off += nameLen
		val := string(b[off : off+valLen])
		off += valLen
		req.Headers = append(req.Headers, EgressHeader{Name: name, Value: val})
	}
	if off+bodyLen != len(b) {
		return nil, errCode(ErrEgressRequestInvalid, "stream body length")
	}
	req.Body = make([]byte, bodyLen)
	copy(req.Body, b[off:off+bodyLen])
	if err := validateStreamRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// ReadStreamBody reads at most MaxStreamBodyBytes from r and returns the bytes
// and SHA-256 digest. It rejects oversized input without buffering past the cap.
func ReadStreamBody(r io.Reader) ([]byte, [32]byte, *Error) {
	if r == nil {
		return nil, [32]byte{}, errCode(ErrEgressRequestInvalid, "nil stream body")
	}
	h := sha256.New()
	var buf bytes.Buffer
	n, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(r, MaxStreamBodyBytes+1))
	if err != nil {
		return nil, [32]byte{}, errCode(ErrEgressFailed, "stream read failed")
	}
	if n == 0 || n > MaxStreamBodyBytes {
		return nil, [32]byte{}, errCode(ErrEgressRequestInvalid, "stream body size")
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return buf.Bytes(), digest, nil
}

// NewStreamEgressRequest builds a validated stream request from a base
// request and a body reader.
func NewStreamEgressRequest(base *EgressRequest, body io.Reader) (*StreamEgressRequest, *Error) {
	if base == nil {
		return nil, errCode(ErrEgressRequestInvalid, "nil base request")
	}
	data, digest, err := ReadStreamBody(body)
	if err != nil {
		return nil, err
	}
	req := &StreamEgressRequest{EgressRequest: *base, BodyDigest: digest}
	req.Body = data
	req.RequestDigest = digest
	if err := validateStreamRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// MemoryStreamingSender is an idempotent in-memory StreamingSender for tests,
// self-tests, and benchmarks. It streams the body in bounded chunks and never
// retains injected headers.
type MemoryStreamingSender struct {
	mu      sync.Mutex
	handler func(UpstreamRequest, []byte) (UpstreamResponse, *Error)
	effects map[[16]byte]UpstreamResponse
	calls   int
	applied int
}

func NewMemoryStreamingSender(handler func(UpstreamRequest, []byte) (UpstreamResponse, *Error)) *MemoryStreamingSender {
	return &MemoryStreamingSender{handler: handler, effects: make(map[[16]byte]UpstreamResponse)}
}

func (s *MemoryStreamingSender) Send(req UpstreamRequest) (UpstreamResponse, *Error) {
	return s.SendStream(req, bytes.NewReader(req.Body), int64(len(req.Body)))
}

func (s *MemoryStreamingSender) SendStream(req UpstreamRequest, body io.Reader, bodyLen int64) (UpstreamResponse, *Error) {
	if bodyLen < 0 || bodyLen > MaxStreamBodyBytes {
		return UpstreamResponse{}, errCode(ErrEgressRequestInvalid, "stream sender body length")
	}
	s.mu.Lock()
	s.calls++
	if resp, ok := s.effects[req.IdempotencyKey]; ok {
		s.mu.Unlock()
		return cloneUpstreamResponse(resp), nil
	}
	s.mu.Unlock()
	data, err := io.ReadAll(io.LimitReader(body, bodyLen+1))
	if err != nil || int64(len(data)) != bodyLen {
		return UpstreamResponse{}, errCode(ErrEgressFailed, "stream sender read")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if resp, ok := s.effects[req.IdempotencyKey]; ok {
		return cloneUpstreamResponse(resp), nil
	}
	var resp UpstreamResponse
	var rerr *Error
	if s.handler != nil {
		resp, rerr = s.handler(req, data)
	} else {
		resp.Status = 200
	}
	if rerr != nil {
		return UpstreamResponse{}, rerr
	}
	s.effects[req.IdempotencyKey] = cloneUpstreamResponse(resp)
	s.applied++
	return cloneUpstreamResponse(resp), nil
}

func (s *MemoryStreamingSender) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *MemoryStreamingSender) Applied() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied
}
