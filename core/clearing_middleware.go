// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// SPEC-009 zero-friction downstream verifier middleware.
//
// A downstream API wraps its handler in ClearingMiddleware(cfg, handler) and
// requires every request to carry a Rail clearing receipt (Rail-Clearing-Receipt)
// and RFC 9530 Content-Digest that bind the exact request metadata and body.
// Verification is offline: only the trust bundle keys are required.

// ClearingMiddlewareConfig configures the Go net/http verifier middleware.
type ClearingMiddlewareConfig struct {
	// Trust is the verified trust-bundle key set (required).
	Trust *TrustBundleKeySet
	// TrustBundleRaw, when Trust is nil, is parsed and self-verified.
	TrustBundleRaw []byte
	// RequireHardware rejects software-only attestation results.
	RequireHardware bool
	// RequireHybrid requires tag-399 hybrid receipts. When Trust carries an
	// ML-DSA-65 key, hybrid receipts are required by default to prevent
	// classical downgrade.
	RequireHybrid bool
	// AllowClassicalDowngrade permits single Ed25519 receipts even when the
	// trust bundle publishes an ML-DSA-65 key.
	AllowClassicalDowngrade bool
	// RequireEscrow requires a non-zero escrow approval digest.
	RequireEscrow bool
	// ReplayWindow rejects duplicate identical receipts within the window.
	// Zero uses the 5-minute default; negative disables replay caching.
	ReplayWindow time.Duration
	// MaxBodyBytes bounds buffered request bodies (default 16 MiB).
	MaxBodyBytes int
	// Now supplies wall-clock time for replay expiry (default time.Now).
	Now func() time.Time
	// OnDeny optionally overrides the default JSON denial response.
	OnDeny func(http.ResponseWriter, *http.Request, *Error)
	// AllowPrivateHosts permits loopback and private IP literal hosts in
	// clearing statements for local development middleware tests. False by
	// default.
	AllowPrivateHosts bool
	// AllowedReceiptOrigins enables opt-in Rail-Receipt-Ref resolution against
	// an explicit list of pinned HTTPS origins. Empty refuses pointer mode.
	AllowedReceiptOrigins []string
	// ReceiptOriginRootCAs pins the CA bundle used for receipt-origin fetches.
	ReceiptOriginRootCAs *x509.CertPool
}

type replayEntry struct {
	bindingDigest [32]byte
	receiptID     [32]byte
	expires       time.Time
}

// ClearingVerifier is the reusable middleware instance.
type ClearingVerifier struct {
	cfg    ClearingMiddlewareConfig
	mu     sync.Mutex
	replay map[[16]byte]replayEntry
}

// NewClearingMiddleware validates configuration and returns a middleware that
// wraps the next handler.
func NewClearingMiddleware(cfg ClearingMiddlewareConfig) (func(http.Handler) http.Handler, *Error) {
	mw, err := newClearingMiddleware(cfg)
	if err != nil {
		return nil, err
	}
	return mw.wrap, nil
}

// ClearingMiddleware wraps next with one-line request-bound clearing
// verification.
func ClearingMiddleware(cfg ClearingMiddlewareConfig, next http.Handler) http.Handler {
	mw, err := newClearingMiddleware(cfg)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeClearingDeny(w, err)
		})
	}
	return mw.wrap(next)
}

func newClearingMiddleware(cfg ClearingMiddlewareConfig) (*ClearingVerifier, *Error) {
	if cfg.Trust == nil {
		if len(cfg.TrustBundleRaw) == 0 {
			return nil, errCode(ErrInvalidArgument, "clearing middleware trust required")
		}
		b, err := VerifyTrustBundle(cfg.TrustBundleRaw, nil, nil, DefaultSuitePolicy())
		if err != nil {
			return nil, err
		}
		ks, kerr := b.Keys()
		if kerr != nil {
			return nil, kerr
		}
		cfg.Trust = ks
	}
	if cfg.Trust.LogPub == nil || len(cfg.Trust.LogPub) != ed25519.PublicKeySize {
		return nil, errCode(ErrInvalidArgument, "clearing middleware trust key")
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = MaxStreamBodyBytes
	}
	if cfg.MaxBodyBytes < 1 || cfg.MaxBodyBytes > MaxStreamBodyBytes {
		return nil, errCode(ErrInvalidArgument, "clearing middleware body bound")
	}
	if cfg.ReplayWindow == 0 {
		cfg.ReplayWindow = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ClearingVerifier{cfg: cfg, replay: map[[16]byte]replayEntry{}}, nil
}

func (m *ClearingVerifier) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyMem, bodyFile, bodyDigest, bodyLen, err := m.spoolClearingBody(r)
		if err != nil {
			m.deny(w, r, err)
			return
		}
		if bodyFile != nil {
			defer func() {
				name := bodyFile.Name()
				_ = bodyFile.Close()
				_ = os.Remove(name)
			}()
		}
		stmt, receiptID, verr := m.verifyRequestDigest(r, bodyDigest, bodyLen)
		if verr != nil {
			m.deny(w, r, verr)
			return
		}
		windowMs := int64(m.cfg.ReplayWindow / time.Millisecond)
		if m.cfg.ReplayWindow < 0 {
			windowMs = -1
		}
		if lerr := CheckClearingReceiptLifetime(stmt, m.cfg.Now().UnixMilli(), windowMs); lerr != nil {
			m.deny(w, r, lerr)
			return
		}
		if rerr := m.checkReplay(stmt, receiptID); rerr != nil {
			m.deny(w, r, rerr)
			return
		}
		if bodyFile != nil {
			if _, serr := bodyFile.Seek(0, io.SeekStart); serr != nil {
				m.deny(w, r, errCode(ErrClearingDenied, "request body replay unavailable"))
				return
			}
			r.Body = bodyFile
		} else {
			r.Body = io.NopCloser(bytes.NewReader(bodyMem))
		}
		ctx := context.WithValue(r.Context(), clearingContextKey{}, clearingContextValue{stmt: stmt, receiptID: receiptID})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *ClearingVerifier) deny(w http.ResponseWriter, r *http.Request, err *Error) {
	if m.cfg.OnDeny != nil {
		m.cfg.OnDeny(w, r, err)
		return
	}
	writeClearingDeny(w, err)
}

func writeClearingDeny(w http.ResponseWriter, err *Error) {
	status := http.StatusForbidden
	code := ErrClearingDenied
	if err != nil {
		code = err.Code
		switch err.Code {
		case ErrMalformed, ErrEgressRequestInvalid, ErrReceiptMalformed:
			status = http.StatusBadRequest
		case ErrReplayDetected, ErrIdempotencyConflict:
			status = http.StatusConflict
		case ErrResourceExhausted:
			status = http.StatusRequestEntityTooLarge
		case ErrReceiptUnavailable:
			status = http.StatusUnauthorized
		}
		if err.Code == ErrClearingDenied {
			status = http.StatusForbidden
		}
	}
	body, _ := json.Marshal(map[string]string{"error": code})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

const clearingSpoolMemoryThreshold = 64 * 1024

// spoolClearingBody streams the request body through SHA-256. Small bodies
// stay in a bounded 64 KiB buffer; larger bodies spill to a temporary file so
// multi-megabyte payloads are hashed and replayed in O(1) heap memory.
func (m *ClearingVerifier) spoolClearingBody(r *http.Request) ([]byte, *os.File, [32]byte, int64, *Error) {
	if r == nil || r.Body == nil {
		return nil, nil, sha256.Sum256(nil), 0, nil
	}
	h := sha256.New()
	head, rerr := io.ReadAll(io.LimitReader(r.Body, clearingSpoolMemoryThreshold+1))
	if rerr != nil {
		_ = r.Body.Close()
		return nil, nil, [32]byte{}, 0, errCode(ErrEgressRequestInvalid, "request body read")
	}
	n := len(head)
	if n <= clearingSpoolMemoryThreshold {
		_ = r.Body.Close()
		if n > m.cfg.MaxBodyBytes {
			return nil, nil, [32]byte{}, 0, errCode(ErrResourceExhausted, "request body too large")
		}
		_, _ = h.Write(head)
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		return head, nil, digest, int64(n), nil
	}
	if int64(n) > int64(m.cfg.MaxBodyBytes) {
		_ = r.Body.Close()
		return nil, nil, [32]byte{}, 0, errCode(ErrResourceExhausted, "request body too large")
	}
	tmp, terr := os.CreateTemp("", "rail-clearing-body-*")
	if terr != nil {
		_ = r.Body.Close()
		return nil, nil, [32]byte{}, 0, errCode(ErrClearingDenied, "request body spool unavailable")
	}
	cleanup := func() {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, werr := tmp.Write(head[:n]); werr != nil {
		cleanup()
		_ = r.Body.Close()
		return nil, nil, [32]byte{}, 0, errCode(ErrClearingDenied, "request body spool write")
	}
	_, _ = h.Write(head[:n])
	remaining := int64(m.cfg.MaxBodyBytes) + 1 - int64(n)
	rest, cerr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, remaining))
	_ = r.Body.Close()
	if cerr != nil {
		cleanup()
		return nil, nil, [32]byte{}, 0, errCode(ErrEgressRequestInvalid, "request body read")
	}
	total := int64(n) + rest
	if total > int64(m.cfg.MaxBodyBytes) {
		cleanup()
		return nil, nil, [32]byte{}, 0, errCode(ErrResourceExhausted, "request body too large")
	}
	if _, serr := tmp.Seek(0, io.SeekStart); serr != nil {
		cleanup()
		return nil, nil, [32]byte{}, 0, errCode(ErrClearingDenied, "request body spool seek")
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return nil, tmp, digest, total, nil
}

type clearingContextKey struct{}

type clearingContextValue struct {
	stmt      *ClearingStatement
	receiptID [32]byte
}

// ClearingStatementFromContext returns the verified statement set by
// ClearingMiddleware.
func ClearingStatementFromContext(ctx context.Context) (*ClearingStatement, bool) {
	v, ok := ctx.Value(clearingContextKey{}).(clearingContextValue)
	if !ok || v.stmt == nil {
		return nil, false
	}
	cp := *v.stmt
	return &cp, true
}

// ClearingReceiptIDFromContext returns the verified clearing receipt id.
func ClearingReceiptIDFromContext(ctx context.Context) ([32]byte, bool) {
	v, ok := ctx.Value(clearingContextKey{}).(clearingContextValue)
	if !ok {
		return [32]byte{}, false
	}
	return v.receiptID, true
}

func headersFromHTTP(h http.Header) []EgressHeader {
	out := make([]EgressHeader, 0, len(h))
	for name, vals := range h {
		ln := strings.ToLower(name)
		for _, v := range vals {
			out = append(out, EgressHeader{Name: ln, Value: v})
		}
	}
	return out
}

func requestHostPort(host string, defaultPort uint16) (string, uint16, bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, false
	}
	return splitHostPortDefault(host, defaultPort)
}

// VerifyClearingHTTPRequest verifies a clearing receipt and Content-Digest
// against the exact HTTP request. It is shared by the middleware and the
// `rail verify request` offline CLI.
func VerifyClearingHTTPRequest(method, host, path string, headers []EgressHeader, body []byte, receiptHeader, contentDigestHeader string, trust *TrustBundleKeySet, requireHybrid, requireHardware, requireEscrow bool) (*ClearingStatement, [32]byte, *Error) {
	var zero [32]byte
	if trust == nil || len(trust.LogPub) != ed25519.PublicKeySize {
		return nil, zero, errCode(ErrInvalidArgument, "clearing trust required")
	}
	em, ok := egressMethodOf(method)
	if !ok {
		return nil, zero, errCode(ErrEgressRequestInvalid, "clearing method")
	}
	hostName, port, hok := requestHostPort(host, 443)
	if !hok || hostName == "" {
		return nil, zero, errCode(ErrEgressRequestInvalid, "clearing host")
	}
	if path == "" {
		path = "/"
	}
	receipt, rerr := ParseClearingReceiptHeader(receiptHeader)
	if rerr != nil {
		return nil, zero, rerr
	}
	policy := DefaultSuitePolicy()
	needHybrid := requireHybrid
	if needHybrid {
		policy.RequireHybrid = true
	}
	stmt, _, verr := VerifyClearingReceipt(receipt, trust.LogPub, trust.MLDSAPub, policy)
	if verr != nil {
		return nil, zero, verr
	}
	if trust.Credential != "" && strings.ToLower(stmt.CredentialHeader) != trust.Credential {
		return nil, zero, errCode(ErrClearingDenied, "clearing credential header mismatch")
	}
	bodyDigest := sha256.Sum256(body)
	cd, cerr := ParseContentDigestHeader(contentDigestHeader)
	if cerr != nil {
		return nil, zero, cerr
	}
	if cd != bodyDigest {
		return nil, zero, errCode(ErrContentDigestInvalid, "content-digest mismatch")
	}
	if stmt.ContentDigest != bodyDigest || stmt.BodyLen != uint64(len(body)) {
		return nil, zero, errCode(ErrContentDigestInvalid, "clearing content binding mismatch")
	}
	if stmt.Method != em || stmt.Port != port || strings.ToLower(stmt.Host) != strings.ToLower(hostName) || stmt.Path != path {
		return nil, zero, errCode(ErrClearingDenied, "clearing request line mismatch")
	}
	hd, herr := CanonicalHeadersDigest(headers, stmt.CredentialHeader)
	if herr != nil {
		return nil, zero, herr
	}
	if hd != stmt.HeadersDigest {
		return nil, zero, errCode(ErrClearingDenied, "clearing headers mismatch")
	}
	binding, berr := CanonicalRequestBindingDigest(stmt.Method, stmt.Scheme, stmt.Host, stmt.Port, stmt.Path, hd, bodyDigest, stmt.BodyLen)
	if berr != nil {
		return nil, zero, berr
	}
	if binding != stmt.RequestBindingDigest {
		return nil, zero, errCode(ErrClearingDenied, "clearing request binding mismatch")
	}
	if !isZero32(trust.PolicyHash) && stmt.PolicyHash != trust.PolicyHash {
		return nil, zero, errCode(ErrPolicyHashMismatch, "clearing policy hash mismatch")
	}
	if len(trust.AttestationLevels) > 0 && !trust.AttestationLevels[stmt.AttestationLevel] {
		return nil, zero, errCode(ErrAttestationRequired, "clearing attestation level not trusted")
	}
	if requireHardware && stmt.AttestationLevel < uint8(AttestationLevelHardware) {
		return nil, zero, errCode(ErrAttestationRequired, "clearing hardware attestation required")
	}
	if len(trust.Measurements) > 0 {
		found := false
		for _, m := range trust.Measurements {
			if m == stmt.AttestationMeasurement {
				found = true
				break
			}
		}
		if !found {
			return nil, zero, errCode(ErrAttestationInvalid, "clearing measurement not trusted")
		}
	}
	if requireEscrow && isZero32(stmt.EscrowApprovalDigest) {
		return nil, zero, errCode(ErrEscrowRequired, "clearing escrow approval required")
	}
	return stmt, ClearingReceiptID(receipt), nil
}

func (m *ClearingVerifier) verifyRequestDigest(r *http.Request, bodyDigest [32]byte, bodyLen int64) (*ClearingStatement, [32]byte, *Error) {
	receiptHeader := r.Header.Get(ClearingHeaderReceipt)
	refHeader := r.Header.Get(ClearingHeaderReceiptRef)
	digestHeader := r.Header.Get(ClearingHeaderContentDigest)
	if strings.TrimSpace(receiptHeader) != "" && strings.TrimSpace(refHeader) != "" {
		return nil, [32]byte{}, errCode(ErrReceiptRefInvalid, "conflicting clearing receipt headers")
	}
	if strings.TrimSpace(receiptHeader) == "" && strings.TrimSpace(refHeader) != "" {
		if len(m.cfg.AllowedReceiptOrigins) == 0 {
			return nil, [32]byte{}, errCode(ErrReceiptOriginDenied, "receipt pointer origins not configured")
		}
		resolved, rferr := ResolveReceiptRef(refHeader, m.cfg.AllowedReceiptOrigins, m.cfg.ReceiptOriginRootCAs, ClearingReceiptMaxBytes)
		if rferr != nil {
			return nil, [32]byte{}, rferr
		}
		receiptHeader = FormatClearingReceiptHeader(resolved)
	}
	if strings.TrimSpace(receiptHeader) == "" || strings.TrimSpace(digestHeader) == "" {
		return nil, [32]byte{}, errCode(ErrReceiptUnavailable, "clearing headers missing")
	}
	path := "/"
	if r.URL != nil {
		if p := r.URL.RequestURI(); p != "" {
			path = p
		}
	}
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	trust := m.cfg.Trust
	needHybrid := m.cfg.RequireHybrid || (trust.MLDSAPub != nil && !m.cfg.AllowClassicalDowngrade)
	policy := DefaultSuitePolicy()
	if needHybrid {
		policy.RequireHybrid = true
	}
	receipt, rerr := ParseClearingReceiptHeader(receiptHeader)
	if rerr != nil {
		return nil, [32]byte{}, rerr
	}
	stmt, _, verr := VerifyClearingReceiptWithKeySet(receipt, trust, policy, m.cfg.AllowPrivateHosts)
	if verr != nil {
		return nil, [32]byte{}, verr
	}
	receiptID := ClearingReceiptID(receipt)
	if trust.Credential != "" && strings.ToLower(stmt.CredentialHeader) != trust.Credential {
		return nil, [32]byte{}, errCode(ErrClearingDenied, "clearing credential header mismatch")
	}
	em, ok := egressMethodOf(r.Method)
	if !ok {
		return nil, [32]byte{}, errCode(ErrEgressRequestInvalid, "clearing method")
	}
	hostName, port, hok := requestHostPort(host, 443)
	if !hok || hostName == "" {
		return nil, [32]byte{}, errCode(ErrEgressRequestInvalid, "clearing host")
	}
	cd, cerr := ParseContentDigestHeader(digestHeader)
	if cerr != nil {
		return nil, [32]byte{}, cerr
	}
	if cd != bodyDigest || stmt.ContentDigest != bodyDigest || stmt.BodyLen != uint64(bodyLen) {
		return nil, [32]byte{}, errCode(ErrContentDigestInvalid, "content-digest mismatch")
	}
	if stmt.Method != em || stmt.Port != port || strings.ToLower(stmt.Host) != strings.ToLower(hostName) || stmt.Path != path {
		return nil, [32]byte{}, errCode(ErrClearingDenied, "clearing request line mismatch")
	}
	hd, herr := CanonicalHeadersDigest(headersFromHTTP(r.Header), stmt.CredentialHeader)
	if herr != nil {
		return nil, [32]byte{}, herr
	}
	if hd != stmt.HeadersDigest {
		return nil, [32]byte{}, errCode(ErrClearingDenied, "clearing headers mismatch")
	}
	binding, berr := CanonicalRequestBindingDigestWithMode(stmt.Method, stmt.Scheme, stmt.Host, stmt.Port, stmt.Path, hd, bodyDigest, stmt.BodyLen, m.cfg.AllowPrivateHosts)
	if berr != nil {
		return nil, [32]byte{}, berr
	}
	if binding != stmt.RequestBindingDigest {
		return nil, [32]byte{}, errCode(ErrClearingDenied, "clearing request binding mismatch")
	}
	if !isZero32(trust.PolicyHash) && stmt.PolicyHash != trust.PolicyHash {
		return nil, [32]byte{}, errCode(ErrPolicyHashMismatch, "clearing policy hash mismatch")
	}
	if len(trust.AttestationLevels) > 0 && !trust.AttestationLevels[stmt.AttestationLevel] {
		return nil, [32]byte{}, errCode(ErrAttestationRequired, "clearing attestation level not trusted")
	}
	if m.cfg.RequireHardware && stmt.AttestationLevel < uint8(AttestationLevelHardware) {
		return nil, [32]byte{}, errCode(ErrAttestationRequired, "clearing hardware attestation required")
	}
	if len(trust.Measurements) > 0 {
		found := false
		for _, mm := range trust.Measurements {
			if mm == stmt.AttestationMeasurement {
				found = true
				break
			}
		}
		if !found {
			return nil, [32]byte{}, errCode(ErrAttestationInvalid, "clearing measurement not trusted")
		}
	}
	if m.cfg.RequireEscrow && isZero32(stmt.EscrowApprovalDigest) {
		return nil, [32]byte{}, errCode(ErrEscrowRequired, "clearing escrow approval required")
	}
	return stmt, receiptID, nil
}

func (m *ClearingVerifier) checkReplay(stmt *ClearingStatement, receiptID [32]byte) *Error {
	if m.cfg.ReplayWindow < 0 {
		return nil
	}
	now := m.cfg.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.replay) >= 8192 {
		for k, e := range m.replay {
			if !now.Before(e.expires) {
				delete(m.replay, k)
			}
		}
		if len(m.replay) >= 8192 {
			return errCode(ErrResourceExhausted, "replay cache full")
		}
	}
	if e, ok := m.replay[stmt.IdempotencyKey]; ok {
		if !now.Before(e.expires) {
			delete(m.replay, stmt.IdempotencyKey)
		} else if e.bindingDigest != stmt.RequestBindingDigest || e.receiptID != receiptID {
			return errCode(ErrIdempotencyConflict, "clearing idempotency conflict")
		} else {
			return errCode(ErrReplayDetected, "clearing receipt replay")
		}
	}
	m.replay[stmt.IdempotencyKey] = replayEntry{
		bindingDigest: stmt.RequestBindingDigest,
		receiptID:     receiptID,
		expires:       now.Add(m.cfg.ReplayWindow),
	}
	return nil
}
