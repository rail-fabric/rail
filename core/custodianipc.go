// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"sync"
)

// SPEC-003 §3.5 custodian IPC frame constants.
const (
	CustodianFrameMagic        = "RAILCIP1"
	CustodianFrameVersion      = 1
	CustodianFrameKindRequest  = 1
	CustodianFrameKindResponse = 2
	CustodianFrameHeaderSize   = 64
	CustodianFrameMaxBytes     = 65536
	CustodianFrameMaxPayload   = CustodianFrameMaxBytes - CustodianFrameHeaderSize

	CustodianOpChallenge    = 1
	CustodianOpIssueLease   = 2
	CustodianOpJITCall      = 3
	CustodianOpRotateSecret = 4
	CustodianOpHealth       = 5

	CustodianStatusOK     = 0
	CustodianStatusDenied = 1
)

type CustodianFrame struct {
	Kind       uint8
	Op         uint8
	RequestID  uint64
	Reason     uint16
	Status     uint16
	WorkloadID [16]byte
	Payload    []byte
}

func validateCustodianFrame(f *CustodianFrame) *Error {
	if f == nil {
		return errCode(ErrMalformed, "nil custodian frame")
	}
	if f.Kind != CustodianFrameKindRequest && f.Kind != CustodianFrameKindResponse {
		return errCode(ErrMalformed, "custodian frame kind")
	}
	if f.Op < CustodianOpChallenge || f.Op > CustodianOpHealth {
		return errCode(ErrMalformed, "custodian frame op")
	}
	if len(f.Payload) > CustodianFrameMaxPayload {
		return errCode(ErrMalformed, "custodian frame payload length")
	}
	if f.Kind == CustodianFrameKindRequest {
		if f.Reason != 0 || f.Status != 0 {
			return errCode(ErrMalformed, "custodian request reason or status")
		}
	} else {
		if f.Status != CustodianStatusOK && f.Status != CustodianStatusDenied {
			return errCode(ErrMalformed, "custodian response status")
		}
		if f.Status == CustodianStatusOK && f.Reason != 0 {
			return errCode(ErrMalformed, "custodian response ok reason")
		}
		if f.Status == CustodianStatusDenied && (f.Reason == 0 || len(f.Payload) != 0) {
			return errCode(ErrMalformed, "custodian denied response")
		}
	}
	if f.Op != CustodianOpHealth && isZero16(f.WorkloadID) {
		return errCode(ErrMalformed, "custodian workload id")
	}
	if f.Kind == CustodianFrameKindRequest {
		switch f.Op {
		case CustodianOpChallenge, CustodianOpHealth:
			if len(f.Payload) != 0 {
				return errCode(ErrMalformed, "custodian empty payload op")
			}
		case CustodianOpIssueLease:
			if len(f.Payload) != 252 {
				return errCode(ErrMalformed, "custodian issue lease payload length")
			}
		case CustodianOpJITCall:
			if len(f.Payload) < SecretLeaseSize+EgressRequestHeaderSize {
				return errCode(ErrMalformed, "custodian jit call payload length")
			}
		case CustodianOpRotateSecret:
			if len(f.Payload) < 23 {
				return errCode(ErrMalformed, "custodian rotate payload length")
			}
		}
	} else if f.Status == CustodianStatusOK {
		switch f.Op {
		case CustodianOpChallenge:
			if len(f.Payload) != 24 {
				return errCode(ErrMalformed, "custodian challenge response length")
			}
		case CustodianOpIssueLease:
			if len(f.Payload) != SecretLeaseSize {
				return errCode(ErrMalformed, "custodian lease response length")
			}
		case CustodianOpJITCall:
			if len(f.Payload) < EgressResponseHeaderSize {
				return errCode(ErrMalformed, "custodian jit response length")
			}
		case CustodianOpRotateSecret:
			if len(f.Payload) != 0 {
				return errCode(ErrMalformed, "custodian rotate response length")
			}
		case CustodianOpHealth:
			if len(f.Payload) != 8 {
				return errCode(ErrMalformed, "custodian health response length")
			}
		}
	}
	return nil
}

func EncodeCustodianFrame(f *CustodianFrame) ([]byte, *Error) {
	if err := validateCustodianFrame(f); err != nil {
		return nil, err
	}
	total := CustodianFrameHeaderSize + len(f.Payload)
	buf := make([]byte, total)
	copy(buf[0:8], CustodianFrameMagic)
	buf[8] = CustodianFrameVersion
	buf[9] = f.Kind
	buf[10] = f.Op
	buf[11] = 0
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	binary.LittleEndian.PutUint64(buf[16:24], f.RequestID)
	binary.LittleEndian.PutUint16(buf[24:26], f.Reason)
	binary.LittleEndian.PutUint16(buf[26:28], f.Status)
	binary.LittleEndian.PutUint32(buf[28:32], uint32(len(f.Payload)))
	copy(buf[32:48], f.WorkloadID[:])
	for i := 48; i < 64; i++ {
		buf[i] = 0
	}
	copy(buf[CustodianFrameHeaderSize:], f.Payload)
	return buf, nil
}

func DecodeCustodianFrame(b []byte) (*CustodianFrame, *Error) {
	if len(b) < CustodianFrameHeaderSize || len(b) > CustodianFrameMaxBytes {
		return nil, errCode(ErrMalformed, "custodian frame length")
	}
	if string(b[0:8]) != CustodianFrameMagic || b[8] != CustodianFrameVersion {
		return nil, errCode(ErrMalformed, "custodian frame magic or version")
	}
	if b[11] != 0 {
		return nil, errCode(ErrMalformed, "custodian frame flags")
	}
	for i := 48; i < 64; i++ {
		if b[i] != 0 {
			return nil, errCode(ErrMalformed, "custodian frame reserved")
		}
	}
	if binary.LittleEndian.Uint32(b[12:16]) != uint32(len(b)) {
		return nil, errCode(ErrMalformed, "custodian frame total length")
	}
	payloadLen := binary.LittleEndian.Uint32(b[28:32])
	if int(payloadLen) != len(b)-CustodianFrameHeaderSize {
		return nil, errCode(ErrMalformed, "custodian frame payload length")
	}
	f := &CustodianFrame{
		Kind:      b[9],
		Op:        b[10],
		RequestID: binary.LittleEndian.Uint64(b[16:24]),
		Reason:    binary.LittleEndian.Uint16(b[24:26]),
		Status:    binary.LittleEndian.Uint16(b[26:28]),
	}
	copy(f.WorkloadID[:], b[32:48])
	if payloadLen > 0 {
		f.Payload = make([]byte, payloadLen)
		copy(f.Payload, b[CustodianFrameHeaderSize:])
	}
	if err := validateCustodianFrame(f); err != nil {
		return nil, err
	}
	return f, nil
}

// DenialEvent describes one denied custodian request. It carries only
// identifiers and the stable reason code; no payload or secret bytes.
type DenialEvent struct {
	Op         uint8
	RequestID  uint64
	WorkloadID [16]byte
	ReasonCode ReasonCode
	ReasonName string
	Detail     string
}

// CustodianServerConfig binds the custodian, attestation verifier, and egress
// sender behind the typed IPC boundary.
type CustodianServerConfig struct {
	Custodian          *Custodian
	Verifier           *AttestationVerifier
	Sender             EgressSender
	AllowRotateOverIPC bool
	// OnDenial, when set, is invoked after a denied response frame has been
	// encoded, with no custodian lock held. Panics inside it are suppressed.
	OnDenial func(DenialEvent)
}

type CustodianServer struct {
	mu          sync.Mutex
	cust        *Custodian
	verifier    *AttestationVerifier
	sender      EgressSender
	allowRotate bool
	onDenial    func(DenialEvent)
	handled     uint64
	denied      uint64
}

func NewCustodianServer(cfg CustodianServerConfig) (*CustodianServer, *Error) {
	if cfg.Custodian == nil {
		return nil, errCode(ErrInvalidArgument, "custodian server requires custodian")
	}
	return &CustodianServer{
		cust:        cfg.Custodian,
		verifier:    cfg.Verifier,
		sender:      cfg.Sender,
		allowRotate: cfg.AllowRotateOverIPC,
		onDenial:    cfg.OnDenial,
	}, nil
}

func (s *CustodianServer) notifyDenial(op uint8, requestID uint64, wid [16]byte, err *Error) {
	if s.onDenial == nil || err == nil {
		return
	}
	code := ReasonCodeOf(err)
	ev := DenialEvent{
		Op:         op,
		RequestID:  requestID,
		WorkloadID: wid,
		ReasonCode: code,
		ReasonName: ReasonName(code),
		Detail:     err.Detail,
	}
	func() {
		defer func() { _ = recover() }()
		s.onDenial(ev)
	}()
}

func (s *CustodianServer) Stats() (handled, denied uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handled, s.denied
}

func (s *CustodianServer) encodeResponse(req *CustodianFrame, payload []byte, err *Error) []byte {
	resp := &CustodianFrame{
		Kind:       CustodianFrameKindResponse,
		Op:         req.Op,
		RequestID:  req.RequestID,
		WorkloadID: req.WorkloadID,
	}
	if err != nil {
		resp.Status = CustodianStatusDenied
		resp.Reason = uint16(ReasonCodeOf(err))
		resp.Payload = nil
	} else {
		resp.Status = CustodianStatusOK
		resp.Reason = 0
		resp.Payload = payload
	}
	b, eerr := EncodeCustodianFrame(resp)
	if eerr != nil {
		// Fail closed with a structurally valid denied health response.
		fallback, _ := EncodeCustodianFrame(&CustodianFrame{
			Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, RequestID: req.RequestID,
			Status: CustodianStatusDenied, Reason: uint16(ReasonCustodianDenied),
		})
		return fallback
	}
	return b
}

func encodeRawDenial(frame []byte, err *Error) []byte {
	requestID := uint64(0)
	if len(frame) >= CustodianFrameHeaderSize && string(frame[0:8]) == CustodianFrameMagic {
		requestID = binary.LittleEndian.Uint64(frame[16:24])
	}
	b, _ := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, RequestID: requestID,
		Status: CustodianStatusDenied, Reason: uint16(ReasonCodeOf(err)),
	})
	return b
}

// Handle processes one canonical request frame and always returns a canonical
// response frame. Responses never contain raw secret bytes.
func (s *CustodianServer) Handle(frame []byte, nowTick uint64) []byte {
	req, derr := DecodeCustodianFrame(frame)
	if derr != nil {
		s.mu.Lock()
		s.handled++
		s.denied++
		s.mu.Unlock()
		resp := encodeRawDenial(frame, derr)
		requestID := uint64(0)
		var wid [16]byte
		op := uint8(0)
		if len(frame) >= CustodianFrameHeaderSize && string(frame[0:8]) == CustodianFrameMagic {
			requestID = binary.LittleEndian.Uint64(frame[16:24])
			op = frame[10]
			copy(wid[:], frame[32:48])
		}
		s.notifyDenial(op, requestID, wid, derr)
		return resp
	}
	if req.Kind != CustodianFrameKindRequest {
		err := errCode(ErrMalformed, "custodian frame is not a request")
		s.mu.Lock()
		s.handled++
		s.denied++
		s.mu.Unlock()
		resp := s.encodeResponse(req, nil, err)
		s.notifyDenial(req.Op, req.RequestID, req.WorkloadID, err)
		return resp
	}
	payload, herr := s.dispatch(req, nowTick)
	s.mu.Lock()
	s.handled++
	if herr != nil {
		s.denied++
	}
	s.mu.Unlock()
	resp := s.encodeResponse(req, payload, herr)
	if herr != nil {
		s.notifyDenial(req.Op, req.RequestID, req.WorkloadID, herr)
	}
	return resp
}

func (s *CustodianServer) dispatch(req *CustodianFrame, nowTick uint64) ([]byte, *Error) {
	switch req.Op {
	case CustodianOpChallenge:
		if s.verifier == nil {
			return nil, errCode(ErrCustodianDenied, "attestation verifier unavailable")
		}
		nonce, expires, err := s.verifier.Challenge(req.WorkloadID, nowTick)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 24)
		copy(out[0:16], nonce[:])
		binary.LittleEndian.PutUint64(out[16:24], expires)
		return out, nil

	case CustodianOpIssueLease:
		if s.verifier == nil {
			return nil, errCode(ErrCustodianDenied, "attestation verifier unavailable")
		}
		if len(req.Payload) != 252 {
			return nil, errCode(ErrMalformed, "issue lease payload")
		}
		p := req.Payload
		var leaseReq LeaseRequest
		leaseReq.WorkloadID = req.WorkloadID
		copy(leaseReq.SecretID[:], p[0:16])
		copy(leaseReq.RequestDigest[:], p[16:48])
		copy(leaseReq.IdempotencyKey[:], p[48:64])
		leaseReq.FencingToken = binary.LittleEndian.Uint64(p[64:72])
		leaseReq.PolicyEpoch = binary.LittleEndian.Uint64(p[72:80])
		leaseReq.AuthorityEpoch = binary.LittleEndian.Uint64(p[80:88])
		evLen := binary.LittleEndian.Uint32(p[88:92])
		if evLen != AttestationEvidenceSize {
			return nil, errCode(ErrAttestationInvalid, "evidence length")
		}
		result, err := s.verifier.Verify(p[92:252], nowTick)
		if err != nil {
			return nil, err
		}
		return s.cust.IssueLease(result, leaseReq, nowTick)

	case CustodianOpJITCall:
		if s.sender == nil {
			return nil, errCode(ErrCustodianDenied, "egress sender unavailable")
		}
		if len(req.Payload) < SecretLeaseSize+EgressRequestHeaderSize {
			return nil, errCode(ErrMalformed, "jit call payload")
		}
		token := req.Payload[:SecretLeaseSize]
		egress, err := DecodeEgressRequest(req.Payload[SecretLeaseSize:])
		if err != nil {
			return nil, err
		}
		if egress.WorkloadID != req.WorkloadID {
			return nil, errCode(ErrEgressRequestInvalid, "jit workload mismatch")
		}
		result, err := s.cust.UseLease(token, egress, s.sender, nowTick)
		if err != nil {
			return nil, err
		}
		if len(result.Encoded) > 0 {
			out := make([]byte, len(result.Encoded))
			copy(out, result.Encoded)
			return out, nil
		}
		return EncodeEgressResponse(&result)

	case CustodianOpRotateSecret:
		if !s.allowRotate {
			return nil, errCode(ErrCustodianDenied, "rotate secret over ipc disabled")
		}
		p := req.Payload
		off := 0
		if len(p) < 16+4+1+1+1 {
			return nil, errCode(ErrCustodianDenied, "rotate secret payload")
		}
		var id [16]byte
		copy(id[:], p[off:off+16])
		off += 16
		materialLen := int(binary.LittleEndian.Uint32(p[off : off+4]))
		off += 4
		if materialLen < 1 || materialLen > MaxSecretBytes || off+materialLen > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret material length")
		}
		material := p[off : off+materialLen]
		off += materialLen
		if off+1 > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret header name length")
		}
		nameLen := int(p[off])
		off++
		if nameLen < 1 || nameLen > 32 || off+nameLen > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret header name")
		}
		headerName := string(p[off : off+nameLen])
		off += nameLen
		if off+1 > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret prefix length")
		}
		prefixLen := int(p[off])
		off++
		if prefixLen > MaxSecretPrefixBytes || off+prefixLen > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret prefix")
		}
		prefix := string(p[off : off+prefixLen])
		off += prefixLen
		if off+1 > len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret host count")
		}
		hostCount := int(p[off])
		off++
		if hostCount < 1 || hostCount > MaxSecretHosts {
			return nil, errCode(ErrCustodianDenied, "rotate secret host count")
		}
		hosts := make([]string, 0, hostCount)
		for i := 0; i < hostCount; i++ {
			if off+1 > len(p) {
				return nil, errCode(ErrCustodianDenied, "rotate secret host length")
			}
			hl := int(p[off])
			off++
			if hl < 1 || hl > EgressMaxHostLen || off+hl > len(p) {
				return nil, errCode(ErrCustodianDenied, "rotate secret host")
			}
			hosts = append(hosts, string(p[off:off+hl]))
			off += hl
		}
		if off != len(p) {
			return nil, errCode(ErrCustodianDenied, "rotate secret trailing bytes")
		}
		if err := s.cust.RotateSecretWithMetadata(id, material, headerName, prefix, hosts, nowTick); err != nil {
			return nil, err
		}
		return nil, nil

	case CustodianOpHealth:
		out := make([]byte, 8)
		out[0] = 1
		locked := memoryLockSupported() && (s.cust.SecretCount() == 0 || s.cust.MemoryLockedCount() == s.cust.SecretCount())
		if locked {
			out[1] = 1
		}
		sc := s.cust.SecretCount()
		if sc > 0xffff {
			sc = 0xffff
		}
		lc := s.cust.LeaseCount()
		if lc > 0xffff {
			lc = 0xffff
		}
		binary.LittleEndian.PutUint16(out[2:4], uint16(sc))
		binary.LittleEndian.PutUint16(out[4:6], uint16(lc))
		binary.LittleEndian.PutUint16(out[6:8], 0)
		return out, nil
	}
	return nil, errCode(ErrMalformed, "custodian op")
}

// BuildIssueLeasePayload encodes the canonical ISSUE_LEASE request payload.
func BuildIssueLeasePayload(secretID [16]byte, requestDigest [32]byte, idempotencyKey [16]byte, fencingToken, policyEpoch, authorityEpoch uint64, evidence []byte) ([]byte, *Error) {
	if len(evidence) != AttestationEvidenceSize {
		return nil, errCode(ErrAttestationInvalid, "evidence length")
	}
	out := make([]byte, 252)
	copy(out[0:16], secretID[:])
	copy(out[16:48], requestDigest[:])
	copy(out[48:64], idempotencyKey[:])
	binary.LittleEndian.PutUint64(out[64:72], fencingToken)
	binary.LittleEndian.PutUint64(out[72:80], policyEpoch)
	binary.LittleEndian.PutUint64(out[80:88], authorityEpoch)
	binary.LittleEndian.PutUint32(out[88:92], AttestationEvidenceSize)
	copy(out[92:252], evidence)
	return out, nil
}

// BuildRotateSecretPayload encodes a canonical ROTATE_SECRET request payload.
func BuildRotateSecretPayload(secretID [16]byte, material []byte, headerName, prefix string, hosts []string) ([]byte, *Error) {
	if isZero16(secretID) || len(material) == 0 || len(material) > MaxSecretBytes || !validSecretHeaderName(headerName) ||
		!validSecretPrefix(prefix) || len(hosts) == 0 || len(hosts) > MaxSecretHosts {
		return nil, errCode(ErrCustodianDenied, "rotate payload arguments")
	}
	out := make([]byte, 0, 16+4+len(material)+1+len(headerName)+1+len(prefix)+1)
	out = append(out, secretID[:]...)
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(material)))
	out = append(out, tmp4[:]...)
	out = append(out, material...)
	out = append(out, byte(len(headerName)))
	out = append(out, headerName...)
	out = append(out, byte(len(prefix)))
	out = append(out, prefix...)
	out = append(out, byte(len(hosts)))
	for _, h := range hosts {
		if len(h) == 0 || len(h) > EgressMaxHostLen {
			return nil, errCode(ErrCustodianDenied, "rotate payload host")
		}
		out = append(out, byte(len(h)))
		out = append(out, h...)
	}
	return out, nil
}

// BuildJITCallPayload concatenates the lease token and canonical egress request.
func BuildJITCallPayload(leaseToken, egressRequest []byte) ([]byte, *Error) {
	if len(leaseToken) != SecretLeaseSize {
		return nil, errCode(ErrSecretLeaseInvalid, "lease token length")
	}
	if len(egressRequest) < EgressRequestHeaderSize || len(egressRequest) > EgressRequestMaxBytes {
		return nil, errCode(ErrEgressRequestInvalid, "egress request length")
	}
	if len(leaseToken)+len(egressRequest) > CustodianFrameMaxPayload {
		return nil, errCode(ErrEgressRequestInvalid, "jit call payload too large")
	}
	out := make([]byte, 0, len(leaseToken)+len(egressRequest))
	out = append(out, leaseToken...)
	out = append(out, egressRequest...)
	return out, nil
}

// BuildHealthRequestFrame builds a canonical HEALTH request frame.
func BuildHealthRequestFrame(requestID uint64) []byte {
	b, _ := EncodeCustodianFrame(&CustodianFrame{Kind: CustodianFrameKindRequest, Op: CustodianOpHealth, RequestID: requestID})
	return b
}
