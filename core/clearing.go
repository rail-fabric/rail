// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// SPEC-009 request-bound clearing handshake.
//
// Every outgoing agent egress mutation can carry a clearing receipt: a
// COSE_Sign1 (or tag-399 hybrid Ed25519 + ML-DSA-65) statement signed by the
// Rail log key that binds the exact canonical HTTP request metadata, headers
// digest, content digest, policy hash, attestation result, escrow approval,
// and receipt-chain action digest. Downstream APIs verify it offline.
const (
	ClearingStatementVersion  = 2
	ClearingStatementMaxBytes = 1024
	// ClearingReceiptTTLMs is the default receipt validity bound (5 minutes).
	ClearingReceiptTTLMs = 300000
	// ClearingMaxClockSkewMs is the maximum tolerated downstream clock skew
	// for a receipt issuance timestamp (5 seconds).
	ClearingMaxClockSkewMs = 5000
	// MaxClearingReceiptTTLMs bounds any issuer-declared expiry interval.
	MaxClearingReceiptTTLMs = 24 * 60 * 60 * 1000
	ClearingReceiptMaxBytes = 16384
	ClearingReceiptHardCap  = 16384

	ClearingHeaderReceipt       = "Rail-Clearing-Receipt"
	ClearingHeaderReceiptRef    = "Rail-Receipt-Ref"
	ClearingHeaderContentDigest = "Content-Digest"
	ClearingHeaderApproval      = "X-Rail-Approval"
	RailReservedHeaderPrefix    = "rail-"
	RailHeaderMaxValueLen       = 8192
	MaxClearingHeaders          = 2

	ClearingRequestMagic   = "RAILREQ1"
	ClearingRequestVersion = 1
	ClearingRequestHeader  = 96

	ClearingHeaderDomain     = "RAIL-REQHDR-V1"
	ClearingRequestDomain    = "RAIL-REQBIND-V1"
	ClearingReceiptDomain    = "RAIL-CLEARING-ID-V1"
	ClearingStatementMagic   = "RAILCLR1"
	ClearingCredentialHeader = "authorization"
	ReceiptRefMaxLen         = 256
	ReceiptRefPathPrefix     = "/.well-known/rail-receipt/"
)

// ClearingStatement is the canonical request-bound clearing payload. It is
// embedded in the clearing receipt COSE payload and signed by the Rail log
// key (Ed25519 and optionally ML-DSA-65).
type ClearingStatement struct {
	Version                 uint8
	ResourceID              uint64
	Method                  uint8
	Scheme                  uint8
	Host                    string
	Port                    uint16
	Path                    string
	HeadersDigest           [32]byte
	ContentDigest           [32]byte
	BodyLen                 uint64
	ActionDigest            [32]byte
	PolicyHash              [32]byte
	WorkloadID              [16]byte
	IdempotencyKey          [16]byte
	FencingToken            uint64
	PolicyEpoch             uint64
	AuthorityEpoch          uint64
	AttestationLevel        uint8
	AttestationMeasurement  [32]byte
	AttestationResultDigest [32]byte
	CredentialHeader        string
	EscrowApprovalDigest    [32]byte
	RequestDigest           [32]byte
	RequestBindingDigest    [32]byte
	IssuedAtMs              uint64
	ExpMs                   uint64
	// Extension carries optional signed metadata (SPEC-025/SPEC-026):
	// decision, escrow_resolution, parent_lease_id, delegation_depth, lease_id.
	ExtDecision         string
	ExtEscrowResolution string
	ExtParentLeaseID    string
	ExtDelegationDepth  uint64
	ExtLeaseID          string
}

func (s *ClearingStatement) extensionPairs() (keys []string, vals map[string]string) {
	vals = map[string]string{}
	if s.ExtDecision != "" {
		vals["decision"] = s.ExtDecision
	}
	if s.ExtEscrowResolution != "" {
		vals["escrow_resolution"] = s.ExtEscrowResolution
	}
	if s.ExtParentLeaseID != "" {
		vals["parent_lease_id"] = s.ExtParentLeaseID
	}
	if s.ExtDelegationDepth != 0 {
		vals["delegation_depth"] = strconv.FormatUint(s.ExtDelegationDepth, 10)
	}
	if s.ExtLeaseID != "" {
		vals["lease_id"] = s.ExtLeaseID
	}
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, vals
}

func validClearingExtensionKey(k string) bool {
	switch k {
	case "decision", "escrow_resolution", "parent_lease_id", "delegation_depth", "lease_id":
		return true
	}
	return false
}

func validClearingExtensionValue(k, v string) bool {
	if len(v) == 0 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	switch k {
	case "decision":
		return v == "ALLOW" || v == "DENY"
	case "escrow_resolution":
		return v == "AUTO_RELEASED" || v == "VETOED" || v == "APPROVED"
	case "parent_lease_id", "lease_id":
		if len(v) != 32 {
			return false
		}
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	case "delegation_depth":
		if len(v) > 3 {
			return false
		}
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// EncodeClearingStatement encodes the canonical 24-item deterministic CBOR
// array into dst.
func EncodeClearingStatement(s *ClearingStatement, dst []byte) (int, *Error) {
	return encodeClearingStatementWithMode(s, dst, false)
}

func encodeClearingStatementWithMode(s *ClearingStatement, dst []byte, allowPrivate bool) (int, *Error) {
	if s == nil {
		return 0, errCode(ErrMalformed, "nil clearing statement")
	}
	if s.Version != ClearingStatementVersion {
		return 0, errCode(ErrMalformed, "clearing statement version")
	}
	if s.ResourceID == 0 || s.Method < EgressMethodGET || s.Method > EgressMethodDELETE || s.Scheme != 1 || s.Port == 0 {
		return 0, errCode(ErrMalformed, "clearing statement request fields")
	}
	if err := validateEgressHostWithMode(s.Host, allowPrivate); err != nil {
		return 0, errCode(ErrMalformed, "clearing statement host")
	}
	if !validPath(s.Path) {
		return 0, errCode(ErrMalformed, "clearing statement path")
	}
	if len(s.CredentialHeader) == 0 || len(s.CredentialHeader) > EgressMaxHeaderNameLen || !validHeaderName(s.CredentialHeader) {
		return 0, errCode(ErrMalformed, "clearing statement credential header")
	}
	if s.AttestationLevel > uint8(AttestationLevelHardware) {
		return 0, errCode(ErrMalformed, "clearing statement attestation level")
	}
	if isZero16(s.WorkloadID) || isZero16(s.IdempotencyKey) || isZero32(s.ActionDigest) ||
		isZero32(s.PolicyHash) || isZero32(s.RequestDigest) || isZero32(s.RequestBindingDigest) {
		return 0, errCode(ErrMalformed, "clearing statement zero field")
	}
	if s.FencingToken == 0 || s.PolicyEpoch == 0 || s.AuthorityEpoch == 0 {
		return 0, errCode(ErrMalformed, "clearing statement epoch field")
	}
	if s.BodyLen > uint64(MaxStreamBodyBytes) {
		return 0, errCode(ErrMalformed, "clearing statement body length")
	}
	if s.IssuedAtMs == 0 || s.ExpMs < s.IssuedAtMs || s.ExpMs-s.IssuedAtMs > MaxClearingReceiptTTLMs {
		return 0, errCode(ErrMalformed, "clearing statement lifetime")
	}
	extKeys, extVals := s.extensionPairs()
	for _, k := range extKeys {
		if !validClearingExtensionKey(k) || !validClearingExtensionValue(k, extVals[k]) {
			return 0, errCode(ErrMalformed, "clearing statement extension field")
		}
	}
	arrN := 26
	if len(extKeys) > 0 {
		arrN = 27
	}
	w := newCBORWriter(dst)
	ok := w.ArrayHeader(arrN) &&
		w.Uint(uint64(s.Version)) &&
		w.Uint(s.ResourceID) &&
		w.Uint(uint64(s.Method)) &&
		w.Uint(uint64(s.Scheme)) &&
		w.Text(s.Host) &&
		w.Uint(uint64(s.Port)) &&
		w.Text(s.Path) &&
		w.Bstr(s.HeadersDigest[:]) &&
		w.Bstr(s.ContentDigest[:]) &&
		w.Uint(s.BodyLen) &&
		w.Bstr(s.ActionDigest[:]) &&
		w.Bstr(s.PolicyHash[:]) &&
		w.Bstr(s.WorkloadID[:]) &&
		w.Bstr(s.IdempotencyKey[:]) &&
		w.Uint(s.FencingToken) &&
		w.Uint(s.PolicyEpoch) &&
		w.Uint(s.AuthorityEpoch) &&
		w.Uint(uint64(s.AttestationLevel)) &&
		w.Bstr(s.AttestationMeasurement[:]) &&
		w.Bstr(s.AttestationResultDigest[:]) &&
		w.Text(s.CredentialHeader) &&
		w.Bstr(s.EscrowApprovalDigest[:]) &&
		w.Bstr(s.RequestDigest[:]) &&
		w.Bstr(s.RequestBindingDigest[:]) &&
		w.Uint(s.IssuedAtMs) &&
		w.Uint(s.ExpMs)
	if ok && len(extKeys) > 0 {
		ok = w.MapHeader(len(extKeys))
		for _, k := range extKeys {
			ok = ok && w.Text(k) && w.Text(extVals[k])
		}
	}
	if !ok {
		return 0, errCode(ErrReceiptTooLarge, "clearing statement buffer")
	}
	if w.off > ClearingStatementMaxBytes {
		return 0, errCode(ErrReceiptTooLarge, "clearing statement too large")
	}
	return w.off, nil
}

// EncodeClearingStatementAlloc encodes a statement into a new slice.
func EncodeClearingStatementAlloc(s *ClearingStatement) ([]byte, *Error) {
	return EncodeClearingStatementAllocWithMode(s, false)
}

// EncodeClearingStatementAllocWithMode encodes a statement with the explicit
// development allow-private host opt-in used by rail serve.
func EncodeClearingStatementAllocWithMode(s *ClearingStatement, allowPrivate bool) ([]byte, *Error) {
	var buf [ClearingStatementMaxBytes]byte
	n, err := encodeClearingStatementWithMode(s, buf[:], allowPrivate)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

// DecodeClearingStatement strictly decodes a canonical clearing statement and
// rejects non-canonical encodings and trailing bytes.
func DecodeClearingStatement(b []byte) (*ClearingStatement, *Error) {
	return DecodeClearingStatementWithMode(b, false)
}

// DecodeClearingStatementWithMode decodes a statement with the explicit
// development allow-private host opt-in.
func DecodeClearingStatementWithMode(b []byte, allowPrivate bool) (*ClearingStatement, *Error) {
	if len(b) == 0 || len(b) > ClearingStatementMaxBytes {
		return nil, errCode(ErrReceiptMalformed, "clearing statement length")
	}
	d := &cborDecoder{b: b}
	n, err := d.ArrayLen(27)
	if err != nil || (n != 26 && n != 27) {
		return nil, errCode(ErrReceiptMalformed, "clearing statement array")
	}
	s := &ClearingStatement{}
	fail := func() (*ClearingStatement, *Error) {
		return nil, errCode(ErrReceiptMalformed, "clearing statement field")
	}
	v, e := d.Uint()
	if e != nil {
		return fail()
	}
	s.Version = uint8(v)
	if v != ClearingStatementVersion {
		return nil, errCode(ErrMalformed, "clearing statement version")
	}
	if s.ResourceID, e = d.Uint(); e != nil || s.ResourceID == 0 {
		return fail()
	}
	mv, e := d.Uint()
	if e != nil {
		return fail()
	}
	s.Method = uint8(mv)
	sv, e := d.Uint()
	if e != nil {
		return fail()
	}
	s.Scheme = uint8(sv)
	if s.Host, e = d.Text(EgressMaxHostLen); e != nil {
		return fail()
	}
	pv, e := d.Uint()
	if e != nil {
		return fail()
	}
	s.Port = uint16(pv)
	if s.Path, e = d.Text(EgressMaxPathLen); e != nil {
		return fail()
	}
	take32 := func(dst *[32]byte) bool {
		raw, berr := d.Bstr(32)
		if berr != nil || len(raw) != 32 {
			return false
		}
		copy(dst[:], raw)
		return true
	}
	if !take32(&s.HeadersDigest) || !take32(&s.ContentDigest) {
		return fail()
	}
	if s.BodyLen, e = d.Uint(); e != nil {
		return fail()
	}
	if !take32(&s.ActionDigest) || !take32(&s.PolicyHash) {
		return fail()
	}
	raw16 := func(dst *[16]byte) bool {
		raw, berr := d.Bstr(16)
		if berr != nil || len(raw) != 16 {
			return false
		}
		copy(dst[:], raw)
		return true
	}
	if !raw16(&s.WorkloadID) || !raw16(&s.IdempotencyKey) {
		return fail()
	}
	if s.FencingToken, e = d.Uint(); e != nil {
		return fail()
	}
	if s.PolicyEpoch, e = d.Uint(); e != nil {
		return fail()
	}
	if s.AuthorityEpoch, e = d.Uint(); e != nil {
		return fail()
	}
	lv, e := d.Uint()
	if e != nil {
		return fail()
	}
	s.AttestationLevel = uint8(lv)
	if !take32(&s.AttestationMeasurement) || !take32(&s.AttestationResultDigest) {
		return fail()
	}
	if s.CredentialHeader, e = d.Text(EgressMaxHeaderNameLen); e != nil {
		return fail()
	}
	if !take32(&s.EscrowApprovalDigest) || !take32(&s.RequestDigest) || !take32(&s.RequestBindingDigest) {
		return fail()
	}
	if s.IssuedAtMs, e = d.Uint(); e != nil {
		return fail()
	}
	if s.ExpMs, e = d.Uint(); e != nil {
		return fail()
	}
	if n == 27 {
		mn, merr := d.MapLen(8)
		if merr != nil || mn < 1 {
			return fail()
		}
		var prevKey string
		for i := 0; i < mn; i++ {
			k, kerr := d.Text(64)
			if kerr != nil || !validClearingExtensionKey(k) || (i > 0 && k <= prevKey) {
				return fail()
			}
			v, verr := d.Text(128)
			if verr != nil || !validClearingExtensionValue(k, v) {
				return fail()
			}
			switch k {
			case "decision":
				s.ExtDecision = v
			case "escrow_resolution":
				s.ExtEscrowResolution = v
			case "parent_lease_id":
				s.ExtParentLeaseID = v
			case "delegation_depth":
				dv, derr := strconv.ParseUint(v, 10, 32)
				if derr != nil || dv == 0 || strconv.FormatUint(dv, 10) != v {
					return fail()
				}
				s.ExtDelegationDepth = dv
			case "lease_id":
				s.ExtLeaseID = v
			}
			prevKey = k
		}
	}
	if ferr := d.Finish(); ferr != nil {
		return nil, errCode(ErrReceiptMalformed, "clearing statement trailing bytes")
	}
	// Re-encode to enforce canonical deterministic CBOR.
	var buf [ClearingStatementMaxBytes]byte
	rn, rerr := encodeClearingStatementWithMode(s, buf[:], allowPrivate)
	if rerr != nil {
		return nil, rerr
	}
	if rn != len(b) || !bytes.Equal(buf[:rn], b) {
		return nil, errCode(ErrReceiptMalformed, "clearing statement non-canonical")
	}
	return s, nil
}

// CheckClearingReceiptLifetime enforces the receipt issuance/expiry window
// against a verifier clock. A zero replayWindowMs uses the 5-minute default;
// a negative value disables only the replay-age bound while still enforcing
// the issuer-declared exp_ms and future-clock-skew bound.
func CheckClearingReceiptLifetime(stmt *ClearingStatement, nowMs int64, replayWindowMs int64) *Error {
	if stmt == nil || stmt.IssuedAtMs == 0 || stmt.ExpMs < stmt.IssuedAtMs {
		return errCode(ErrReceiptMalformed, "clearing statement lifetime")
	}
	if nowMs < 0 {
		return errCode(ErrReceiptExpired, "receipt verifier clock invalid")
	}
	now := uint64(nowMs)
	if stmt.IssuedAtMs > now+ClearingMaxClockSkewMs {
		return errCode(ErrReceiptExpired, "receipt issued in future")
	}
	if now > stmt.ExpMs {
		return errCode(ErrReceiptExpired, "receipt expired")
	}
	if replayWindowMs < 0 {
		return nil
	}
	window := replayWindowMs
	if window == 0 {
		window = ClearingReceiptTTLMs
	}
	if now > stmt.IssuedAtMs && now-stmt.IssuedAtMs > uint64(window) {
		return errCode(ErrReceiptExpired, "receipt outside replay window")
	}
	return nil
}

// clearingHeaderExcluded reports whether an HTTP header is excluded from the
// canonical request headers digest. Hop-by-hop, credential, Rail-reserved, and
// approval headers are excluded because Rail injects or strips them.
func clearingHeaderExcluded(name, credentialHeader string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	if credentialHeader != "" && n == strings.ToLower(strings.TrimSpace(credentialHeader)) {
		return true
	}
	if strings.HasPrefix(n, RailReservedHeaderPrefix) {
		return true
	}
	switch n {
	case "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding",
		"upgrade", "cookie", "set-cookie", "www-authenticate", "content-digest",
		"x-rail-approval":
		return true
	}
	return false
}

// CanonicalHeadersDigest returns SHA-256("RAIL-REQHDR-V1" || canonical header
// list) over all non-excluded headers, sorted by lowercase name then value.
func CanonicalHeadersDigest(headers []EgressHeader, credentialHeader string) ([32]byte, *Error) {
	var zero [32]byte
	if len(headers) > EgressMaxHeaders*2 {
		return zero, errCode(ErrEgressRequestInvalid, "clearing header count")
	}
	type pair struct{ name, value string }
	pairs := make([]pair, 0, len(headers))
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if clearingHeaderExcluded(name, credentialHeader) {
			continue
		}
		if !validHeaderName(name) {
			return zero, errCode(ErrEgressRequestInvalid, "clearing header name")
		}
		val := strings.Trim(h.Value, " \t")
		if len(val) > EgressMaxHeaderValueLen || !validHeaderValueBytes([]byte(val)) {
			return zero, errCode(ErrEgressRequestInvalid, "clearing header value")
		}
		pairs = append(pairs, pair{name: name, value: val})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})
	if len(pairs) > 128 {
		return zero, errCode(ErrEgressRequestInvalid, "clearing header count")
	}
	h := sha256.New()
	h.Write([]byte(ClearingHeaderDomain))
	var lenBuf [4]byte
	for _, p := range pairs {
		binary.LittleEndian.PutUint16(lenBuf[0:2], uint16(len(p.name)))
		binary.LittleEndian.PutUint16(lenBuf[2:4], uint16(len(p.value)))
		h.Write(lenBuf[:])
		h.Write([]byte(p.name))
		h.Write([]byte(p.value))
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

// CanonicalRequestBindingDigest hashes the canonical RAILREQ1 request binding
// with domain separation "RAIL-REQBIND-V1".
func CanonicalRequestBindingDigest(method uint8, scheme uint8, host string, port uint16, path string, headersDigest, contentDigest [32]byte, bodyLen uint64) ([32]byte, *Error) {
	return CanonicalRequestBindingDigestWithMode(method, scheme, host, port, path, headersDigest, contentDigest, bodyLen, false)
}

// CanonicalRequestBindingDigestWithMode applies the explicit development
// allow-private host opt-in when hashing the canonical RAILREQ1 binding.
func CanonicalRequestBindingDigestWithMode(method uint8, scheme uint8, host string, port uint16, path string, headersDigest, contentDigest [32]byte, bodyLen uint64, allowPrivate bool) ([32]byte, *Error) {
	var zero [32]byte
	if method < EgressMethodGET || method > EgressMethodDELETE || scheme != 1 || port == 0 {
		return zero, errCode(ErrEgressRequestInvalid, "clearing request fields")
	}
	if err := validateEgressHostWithMode(host, allowPrivate); err != nil {
		return zero, errCode(ErrEgressRequestInvalid, "clearing request host")
	}
	if !validPath(path) || len(host) > EgressMaxHostLen || len(path) > EgressMaxPathLen {
		return zero, errCode(ErrEgressRequestInvalid, "clearing request path")
	}
	if bodyLen > uint64(MaxStreamBodyBytes) {
		return zero, errCode(ErrEgressRequestInvalid, "clearing request body length")
	}
	buf := make([]byte, ClearingRequestHeader+len(host)+len(path))
	copy(buf[0:8], ClearingRequestMagic)
	buf[8] = ClearingRequestVersion
	buf[9] = 0
	buf[10] = method
	buf[11] = scheme
	binary.LittleEndian.PutUint16(buf[12:14], port)
	binary.LittleEndian.PutUint16(buf[14:16], 0)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(len(host)))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(len(path)))
	binary.LittleEndian.PutUint64(buf[20:28], bodyLen)
	binary.LittleEndian.PutUint32(buf[28:32], 0)
	copy(buf[32:64], headersDigest[:])
	copy(buf[64:96], contentDigest[:])
	copy(buf[96:], host)
	copy(buf[96+len(host):], path)
	h := sha256.New()
	h.Write([]byte(ClearingRequestDomain))
	h.Write(buf)
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

// RequestBindingDigest computes the request-bound clearing digest over an
// egress request body and headers.
func RequestBindingDigest(method uint8, scheme uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, credentialHeader string) ([32]byte, *Error) {
	return RequestBindingDigestWithMode(method, scheme, host, port, path, headers, body, credentialHeader, false)
}

// RequestBindingDigestWithMode computes the request-bound clearing digest with
// the explicit development allow-private host opt-in.
func RequestBindingDigestWithMode(method uint8, scheme uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, credentialHeader string, allowPrivate bool) ([32]byte, *Error) {
	if credentialHeader == "" {
		credentialHeader = ClearingCredentialHeader
	}
	if len(body) > MaxStreamBodyBytes {
		return [32]byte{}, errCode(ErrEgressRequestInvalid, "clearing body too large")
	}
	hd, err := CanonicalHeadersDigest(headers, credentialHeader)
	if err != nil {
		return [32]byte{}, err
	}
	cd := sha256.Sum256(body)
	return CanonicalRequestBindingDigestWithMode(method, scheme, host, port, path, hd, cd, uint64(len(body)), allowPrivate)
}

// ContentDigestHeader formats a SHA-256 digest as an RFC 9530 Content-Digest
// field value: sha-256=:<base64>:
func ContentDigestHeader(digest [32]byte) string {
	return "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
}

// ParseContentDigestHeader parses the strict single-value RFC 9530
// sha-256 Content-Digest field. Other algorithms or malformed values fail.
func ParseContentDigestHeader(v string) ([32]byte, *Error) {
	var out [32]byte
	v = strings.TrimSpace(v)
	const prefix = "sha-256=:"
	if len(v) < len(prefix)+2 || !strings.HasPrefix(strings.ToLower(v), prefix) || !strings.HasSuffix(v, ":") {
		return out, errCode(ErrEgressRequestInvalid, "content-digest format")
	}
	b64 := v[len(prefix) : len(v)-1]
	if len(b64) > 64 {
		return out, errCode(ErrEgressRequestInvalid, "content-digest length")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return out, errCode(ErrEgressRequestInvalid, "content-digest value")
	}
	copy(out[:], raw)
	return out, nil
}

func encodeClearingProtected(alg int64, dst []byte) (int, *Error) {
	if alg != COSEAlgEd25519 && alg != COSEAlgEdDSA && alg != COSEAlgMLDSA65 {
		return 0, errCode(ErrAlgorithmUnsupported, "clearing alg")
	}
	w := newCBORWriter(dst)
	if !w.MapHeader(1) || !w.Int(COSEHeaderAlg) || !w.Int(alg) {
		return 0, errCode(ErrReceiptTooLarge, "clearing protected buffer")
	}
	return w.off, nil
}

func buildClearingCOSESign1(statement []byte, alg int64, sign func(msg []byte) ([]byte, *Error)) ([]byte, *Error) {
	var prot [16]byte
	pn, err := encodeClearingProtected(alg, prot[:])
	if err != nil {
		return nil, err
	}
	var sigStruct [2048]byte
	ss, err := encodeSigStructure(prot[:pn], statement, sigStruct[:])
	if err != nil {
		return nil, err
	}
	sig, err := sign(sigStruct[:ss])
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 256+len(statement)+len(sig)+32)
	w := newCBORWriter(buf)
	ok := w.Tag(COSETagSign1) &&
		w.ArrayHeader(4) &&
		w.Bstr(prot[:pn]) &&
		w.MapHeader(0) &&
		w.Bstr(statement) &&
		w.Bstr(sig)
	if !ok || w.off > ClearingReceiptMaxBytes {
		return nil, errCode(ErrReceiptTooLarge, "clearing receipt encode")
	}
	res := make([]byte, w.off)
	copy(res, buf[:w.off])
	return res, nil
}

// BuildClearingReceipt signs a canonical clearing statement. With a nil
// ML-DSA signer it emits a single Ed25519 COSE_Sign1; with a signer it emits
// a tag-399 hybrid [bstr(Ed25519 COSE_Sign1), bstr(ML-DSA-65 COSE_Sign1)].
func BuildClearingReceipt(statement []byte, edSigner ed25519.PrivateKey, mldsaSigner *mldsa65.PrivateKey) ([]byte, *Error) {
	return BuildClearingReceiptWithMode(statement, edSigner, mldsaSigner, false)
}

// BuildClearingReceiptWithMode signs a canonical clearing statement with the
// explicit development allow-private host opt-in.
func BuildClearingReceiptWithMode(statement []byte, edSigner ed25519.PrivateKey, mldsaSigner *mldsa65.PrivateKey, allowPrivate bool) ([]byte, *Error) {
	if len(edSigner) != ed25519.PrivateKeySize {
		return nil, errCode(ErrInvalidArgument, "clearing ed signer")
	}
	if _, err := DecodeClearingStatementWithMode(statement, allowPrivate); err != nil {
		return nil, err
	}
	edReceipt, err := buildClearingCOSESign1(statement, COSEAlgEd25519, func(msg []byte) ([]byte, *Error) {
		return ed25519.Sign(edSigner, msg), nil
	})
	if err != nil {
		return nil, err
	}
	if mldsaSigner == nil {
		return edReceipt, nil
	}
	mlReceipt, err := buildClearingCOSESign1(statement, COSEAlgMLDSA65, mldsaSignFunc(mldsaSigner))
	if err != nil {
		return nil, err
	}
	buf := make([]byte, len(edReceipt)+len(mlReceipt)+32)
	w := newCBORWriter(buf)
	ok := w.Tag(HybridReceiptTag) && w.ArrayHeader(2) && w.Bstr(edReceipt) && w.Bstr(mlReceipt)
	if !ok || w.off > ClearingReceiptMaxBytes {
		return nil, errCode(ErrReceiptTooLarge, "hybrid clearing receipt encode")
	}
	res := make([]byte, w.off)
	copy(res, buf[:w.off])
	return res, nil
}

type parsedClearingCOSE struct {
	alg       int64
	protected []byte
	payload   []byte
	signature []byte
}

func decodeClearingCOSESign1(raw []byte, maxPayload int) (*parsedClearingCOSE, *Error) {
	if len(raw) == 0 || len(raw) > ClearingReceiptMaxBytes {
		return nil, errCode(ErrReceiptTooLarge, "clearing receipt length")
	}
	d := &cborDecoder{b: raw}
	if err := d.Tag(COSETagSign1); err != nil {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt tag")
	}
	n, err := d.ArrayLen(4)
	if err != nil || n != 4 {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt array")
	}
	prot, err := d.Bstr(64)
	if err != nil || len(prot) == 0 {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt protected")
	}
	pd := &cborDecoder{b: prot}
	mn, perr := pd.MapLen(2)
	if perr != nil || mn != 1 {
		return nil, errCode(ErrReceiptMalformed, "clearing protected map")
	}
	key, kerr := pd.Int()
	if kerr != nil || key != COSEHeaderAlg {
		return nil, errCode(ErrReceiptMalformed, "clearing protected alg key")
	}
	alg, aerr := pd.Int()
	if aerr != nil {
		return nil, errCode(ErrReceiptMalformed, "clearing protected alg")
	}
	if ferr := pd.Finish(); ferr != nil {
		return nil, errCode(ErrReceiptMalformed, "clearing protected trailing bytes")
	}
	un, uerr := d.MapLen(1)
	if uerr != nil || un != 0 {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt unprotected map")
	}
	payload, berr := d.Bstr(maxPayload)
	if berr != nil || len(payload) == 0 {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt payload")
	}
	sig, serr := d.Bstr(MLDSA65SignatureMax)
	if serr != nil || len(sig) == 0 {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt signature")
	}
	if ferr := d.Finish(); ferr != nil {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt trailing bytes")
	}
	return &parsedClearingCOSE{alg: alg, protected: prot, payload: payload, signature: sig}, nil
}

const MLDSA65SignatureMax = 4096

func verifyClearingCOSESign1(raw []byte, edPub ed25519.PublicKey, mldsaPub *mldsa65.PublicKey, policy SuitePolicy, wantHybrid bool) (*parsedClearingCOSE, *Error) {
	pc, err := decodeClearingCOSESign1(raw, ClearingStatementMaxBytes)
	if err != nil {
		return nil, err
	}
	if !policy.Allows(pc.alg) {
		return nil, errCode(ErrAlgorithmUnsupported, "clearing receipt alg not allowed")
	}
	if pc.alg == COSEAlgMLDSA65 {
		return nil, errCode(ErrAlgorithmUnsupported, "single ML-DSA clearing receipt requires hybrid verifier")
	}
	if wantHybrid && pc.alg == COSEAlgMLDSA65 {
		return nil, errCode(ErrAlgorithmUnsupported, "clearing alg")
	}
	var sigStruct [2048]byte
	sn, serr := encodeSigStructure(pc.protected, pc.payload, sigStruct[:])
	if serr != nil {
		return nil, serr
	}
	if len(edPub) != ed25519.PublicKeySize || len(pc.signature) != ed25519.SignatureSize {
		return nil, errCode(ErrReceiptSignature, "clearing ed signature size")
	}
	if !ed25519.Verify(edPub, sigStruct[:sn], pc.signature) {
		return nil, errCode(ErrReceiptSignature, "clearing ed signature invalid")
	}
	_ = mldsaPub
	return pc, nil
}

// VerifyClearingReceipt verifies a clearing receipt (single Ed25519 or hybrid
// tag 399 when mldsaPub is supplied), enforces the suite policy, decodes the
// embedded canonical statement, and returns the statement and raw payload.
func VerifyClearingReceipt(receipt []byte, edPub ed25519.PublicKey, mldsaPub *mldsa65.PublicKey, policy SuitePolicy) (*ClearingStatement, []byte, *Error) {
	return VerifyClearingReceiptWithMode(receipt, edPub, mldsaPub, policy, false)
}

// VerifyClearingReceiptWithMode verifies a clearing receipt with the explicit
// development allow-private host opt-in.
func VerifyClearingReceiptWithMode(receipt []byte, edPub ed25519.PublicKey, mldsaPub *mldsa65.PublicKey, policy SuitePolicy, allowPrivate bool) (*ClearingStatement, []byte, *Error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, nil, errCode(ErrInvalidArgument, "clearing verify key")
	}
	if len(receipt) == 0 || len(receipt) > ClearingReceiptMaxBytes {
		return nil, nil, errCode(ErrReceiptTooLarge, "clearing receipt length")
	}
	// Detect hybrid wrapper tag 399.
	d := &cborDecoder{b: receipt}
	if tagErr := d.Tag(HybridReceiptTag); tagErr == nil {
		n, aerr := d.ArrayLen(2)
		if aerr != nil || n != 2 {
			return nil, nil, errCode(ErrReceiptMalformed, "hybrid clearing receipt array")
		}
		edRaw, e1 := d.Bstr(ClearingReceiptMaxBytes)
		mlRaw, e2 := d.Bstr(ClearingReceiptMaxBytes)
		if e1 != nil || e2 != nil || len(edRaw) == 0 || len(mlRaw) == 0 {
			return nil, nil, errCode(ErrReceiptMalformed, "hybrid clearing receipt parts")
		}
		if ferr := d.Finish(); ferr != nil {
			return nil, nil, errCode(ErrReceiptMalformed, "hybrid clearing receipt trailing bytes")
		}
		if mldsaPub == nil {
			return nil, nil, errCode(ErrAlgorithmUnsupported, "hybrid clearing receipt requires mldsa key")
		}
		edPC, err := verifyClearingCOSESign1(edRaw, edPub, mldsaPub, policy, true)
		if err != nil {
			return nil, nil, err
		}
		mlPC, err := decodeClearingCOSESign1(mlRaw, ClearingStatementMaxBytes)
		if err != nil {
			return nil, nil, err
		}
		if mlPC.alg != COSEAlgMLDSA65 || (edPC.alg != COSEAlgEd25519 && edPC.alg != COSEAlgEdDSA) {
			return nil, nil, errCode(ErrAlgorithmUnsupported, "hybrid clearing alg mismatch")
		}
		if !policy.Allows(COSEAlgMLDSA65) {
			return nil, nil, errCode(ErrAlgorithmUnsupported, "clearing alg not allowed")
		}
		if !bytes.Equal(edPC.payload, mlPC.payload) {
			return nil, nil, errCode(ErrReceiptMalformed, "hybrid clearing payload mismatch")
		}
		var sigStruct [2048]byte
		sn, serr := encodeSigStructure(mlPC.protected, mlPC.payload, sigStruct[:])
		if serr != nil {
			return nil, nil, serr
		}
		if len(mlPC.signature) != mldsa65.SignatureSize || !mldsa65.Verify(mldsaPub, sigStruct[:sn], nil, mlPC.signature) {
			return nil, nil, errCode(ErrReceiptSignature, "clearing mldsa signature invalid")
		}
		st, derr := DecodeClearingStatementWithMode(edPC.payload, allowPrivate)
		if derr != nil {
			return nil, nil, derr
		}
		return st, edPC.payload, nil
	}
	if policy.RequireHybrid {
		return nil, nil, errCode(ErrHybridRequired, "hybrid clearing receipt required")
	}
	pc, err := verifyClearingCOSESign1(receipt, edPub, mldsaPub, policy, false)
	if err != nil {
		return nil, nil, err
	}
	st, derr := DecodeClearingStatementWithMode(pc.payload, allowPrivate)
	if derr != nil {
		return nil, nil, derr
	}
	return st, pc.payload, nil
}

// ClearingReceiptID returns SHA-256("RAIL-CLEARING-ID-V1" || receipt).
func ClearingReceiptID(receipt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(ClearingReceiptDomain))
	h.Write(receipt)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// FormatClearingReceiptHeader encodes a clearing receipt for the
// Rail-Clearing-Receipt header as unpadded base64url.
func FormatClearingReceiptHeader(receipt []byte) string {
	return base64.RawURLEncoding.EncodeToString(receipt)
}

// ParseClearingReceiptHeader decodes a Rail-Clearing-Receipt header value.
func ParseClearingReceiptHeader(v string) ([]byte, *Error) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > base64.RawURLEncoding.EncodedLen(ClearingReceiptMaxBytes) {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt header length")
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, errCode(ErrReceiptMalformed, "clearing receipt header alphabet")
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) == 0 || len(raw) > ClearingReceiptMaxBytes {
		return nil, errCode(ErrReceiptMalformed, "clearing receipt header decode")
	}
	return raw, nil
}

// ValidateClearingHeaders validates the Rail-injected clearing headers.
func ValidateClearingHeaders(headers []EgressHeader) *Error {
	if len(headers) > MaxClearingHeaders {
		return errCode(ErrEgressRequestInvalid, "clearing header count")
	}
	seen := map[string]bool{}
	for _, h := range headers {
		switch h.Name {
		case ClearingHeaderReceipt:
			if seen[h.Name] || len(h.Value) == 0 || len(h.Value) > RailHeaderMaxValueLen {
				return errCode(ErrEgressRequestInvalid, "clearing receipt header")
			}
			if _, err := ParseClearingReceiptHeader(h.Value); err != nil {
				return err
			}
		case ClearingHeaderReceiptRef:
			if seen[h.Name] || len(h.Value) == 0 || len(h.Value) > ReceiptRefMaxLen {
				return errCode(ErrEgressRequestInvalid, "receipt-ref header")
			}
			if _, _, err := ParseReceiptRef(h.Value); err != nil {
				return err
			}
		case ClearingHeaderContentDigest:
			if seen[h.Name] || len(h.Value) == 0 || len(h.Value) > 128 {
				return errCode(ErrEgressRequestInvalid, "content-digest header")
			}
			if _, err := ParseContentDigestHeader(h.Value); err != nil {
				return err
			}
		default:
			return errCode(ErrEgressRequestInvalid, "clearing header name")
		}
		seen[h.Name] = true
	}
	return nil
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func asciiHasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return asciiEqualFold(s[:len(prefix)], prefix)
}

// IsReservedRailHeader reports whether a header is reserved for Rail
// injection and must never be accepted from an untrusted workload. It is
// allocation-free for zero-allocation denied hot paths.
func IsReservedRailHeader(name string) bool {
	if asciiHasPrefixFold(name, RailReservedHeaderPrefix) {
		return true
	}
	return asciiEqualFold(name, "content-digest") || asciiEqualFold(name, "x-rail-approval")
}

// StripReservedRailHeaders removes Rail-reserved headers from a header list.
func StripReservedRailHeaders(headers []EgressHeader) []EgressHeader {
	out := make([]EgressHeader, 0, len(headers))
	for _, h := range headers {
		if IsReservedRailHeader(h.Name) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// HexKey decodes a lowercase/uppercase hex string into exactly n bytes.
func HexKey(s string, n int) ([]byte, *Error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != n {
		return nil, errCode(ErrInvalidArgument, "hex key length")
	}
	return b, nil
}

// PolicyRequiresEscrow reports whether the policy snapshot marks the resource
// as requiring human escrow approval before mutation (SPEC-009).
func PolicyRequiresEscrow(snap *Snapshot, resourceID uint64) bool {
	if snap == nil || resourceID == 0 {
		return false
	}
	rule, _, _, ok := snap.lookupRule(resourceID)
	if !ok {
		return false
	}
	return rule.Flags&PolicyRuleFlagRequireEscrow != 0
}

// PolicyRuleLimits returns the effective policy rule for resourceID.
func PolicyRuleLimits(snap *Snapshot, resourceID uint64) (PolicyRule, bool) {
	if snap == nil || resourceID == 0 {
		return PolicyRule{}, false
	}
	rule, _, _, ok := snap.lookupRule(resourceID)
	return rule, ok
}

// PolicyRuleHasAmountLimits reports whether a rule constrains monetary
// amounts or escrow thresholds and therefore requires a declared amount.
func PolicyRuleHasAmountLimits(rule PolicyRule) bool {
	return rule.MaxAmountMinor > 0 || rule.SpendLimitMinor > 0 ||
		rule.EscrowThresholdMinor > 0 || rule.Flags&PolicyRuleFlagRequireEscrow != 0
}

// VerifyClearingReceiptWithKeySet verifies a clearing receipt with the
// trust bundle's current key, falling back to previous keys inside their
// signed grace window and rejecting revoked keys immediately.
func VerifyClearingReceiptWithKeySet(receipt []byte, ks *TrustBundleKeySet, policy SuitePolicy, allowPrivate bool) (*ClearingStatement, []byte, *Error) {
	if ks == nil || len(ks.LogPub) != ed25519.PublicKeySize {
		return nil, nil, errCode(ErrInvalidArgument, "clearing key set required")
	}
	st, payload, err := VerifyClearingReceiptWithMode(receipt, ks.LogPub, ks.MLDSAPub, policy, allowPrivate)
	if err == nil {
		return st, payload, nil
	}
	for _, pk := range ks.PreviousKeys {
		if ks.RevokedKeyIDs[pk.KeyID] {
			continue
		}
		st2, p2, e2 := VerifyClearingReceiptWithMode(receipt, pk.LogPub, pk.MLDSAPub, policy, allowPrivate)
		if e2 == nil {
			if st2.IssuedAtMs > pk.ValidUntilMs {
				return nil, nil, errCode(ErrKeyGraceExpired, "receipt signed by rotated key outside grace window")
			}
			return st2, p2, nil
		}
	}
	for _, pk := range ks.PreviousKeys {
		if !ks.RevokedKeyIDs[pk.KeyID] {
			continue
		}
		if _, _, e2 := VerifyClearingReceiptWithMode(receipt, pk.LogPub, pk.MLDSAPub, policy, allowPrivate); e2 == nil {
			return nil, nil, errCode(ErrKeyRevoked, "receipt signed by revoked key")
		}
	}
	return nil, nil, err
}
