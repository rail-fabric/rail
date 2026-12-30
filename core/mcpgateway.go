// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MCP 2026-07-28 stateless Streamable HTTP gateway (SPEC-007 §3.10).
//
// The gateway accepts JSON-RPC 2.0 `tools/call` requests with the required
// `Mcp-Method: tools/call` and `Mcp-Name: <tool>` headers, maps each call to a
// canonical ActionEnvelope plus a capability-pinned single-use secret lease,
// and executes it through the EgressPipeline. No session state is kept.

// MCPProtocolVersion is the stateless MCP specification revision implemented
// by the gateway.
const MCPProtocolVersion = "2026-07-28"

// MCPMaxRequestBytes bounds inbound JSON-RPC bodies. It accommodates a
// maximum-size streaming tool payload plus JSON-RPC framing.
const MCPMaxRequestBytes = MaxStreamBodyBytes + (1 << 20)

// AgentEgressConfig carries the identity and custody binding shared by the
// MCP gateway and the HTTP(S) proxy.
type AgentEgressConfig struct {
	Pipeline    *EgressPipeline
	Custodian   *Custodian
	Attestation *AttestationResult
	// AttestationSource, when non-nil, produces a fresh attestation result
	// for each egress call so long-lived servers never reuse stale
	// attestations (SPEC-007 §3.10, SPEC-008 §11). Attestation may be nil in
	// that case.
	AttestationSource func(nowTick uint64) (*AttestationResult, *Error)
	WorkloadID        [16]byte
	FencingToken      uint64
	PolicyEpoch       uint64
	AuthorityEpoch    uint64
	Tick              TickSource
	// Policy optionally binds RAILPOL2 destination constraints
	// (method/path/body limits) to every agent egress call.
	Policy *Snapshot
	// CredentialHeader is the header name Rail injects with the secret; it is
	// excluded from the request-bound clearing headers digest. Defaults to
	// "authorization".
	CredentialHeader string
	// EscrowApprover, when set, verifies human escrow Approval bytes supplied
	// for policy rules that require escrow (SPEC-009).
	EscrowApprover ed25519.PublicKey
	// OnClearing, when set, receives each committed request-bound clearing
	// receipt keyed by receipt sequence for proof export.
	OnClearing func(sequence uint64, receipt []byte, statement *ClearingStatement, attestation *AttestationResult)
	// AllowPrivateHosts mirrors the explicit development opt-in used by
	// rail serve --allow-private-hosts. It is false by default.
	AllowPrivateHosts bool
	// CompactReceiptPointers emits Rail-Receipt-Ref instead of the full
	// Rail-Clearing-Receipt header; the full receipt is served by the origin.
	CompactReceiptPointers bool
	// Authority, when non-nil, enforces policy, amount, cumulative spend,
	// escrow threshold, and rate limits identically to rail exec before any
	// egress mutation is authorized.
	Authority *MutationAuthority
	// NextSequence supplies strictly increasing per-workload envelope
	// sequences for MutationAuthority submissions. Required with Authority.
	NextSequence func() uint64
	// NowMs supplies the wall-clock issuance timestamp in Unix milliseconds.
	// Nil uses time.Now().UnixMilli().
	NowMs func() int64
	// AuthorityMu serializes sequence allocation and MutationAuthority
	// submissions so concurrent MCP/proxy calls cannot submit sequences out
	// of order. It does not cover egress or upstream I/O.
	AuthorityMu *sync.Mutex
	// EscrowTicketPath enables SPEC-025 autonomous escrow tickets for rules
	// with auto_release_after_ms. Empty keeps fail-closed ESCROW_REQUIRED.
	EscrowTicketPath string
	// OnEscrowRequired, when set, is called after a new ticket is recorded.
	OnEscrowRequired func(ticket EscrowTicket)
	// LeaseID, ParentLeaseID, and DelegationDepth are embedded into clearing
	// receipt extension metadata for offline delegation-chain audit (SPEC-026).
	LeaseID         string
	ParentLeaseID   string
	DelegationDepth uint64
	// OnDeny, when set, is called for every denied egress attempt with the
	// stable error code (used for DENY webhook events, SPEC-026).
	OnDeny func(resourceID uint64, code string)
	// ScrubResponseSecrets redacts registered canary/secret values from
	// upstream response bodies and headers before returning to the workload.
	ScrubResponseSecrets bool
	// SecretValues and CanaryTokens are registered values checked by the
	// egress guard and scrubbed when ScrubResponseSecrets is enabled.
	SecretValues [][]byte
	CanaryTokens []string
	// OnEgressGuardBlocked is invoked when the egress guard denies a request.
	OnEgressGuardBlocked func(resourceID uint64, detail string)
	// OnDecision, when set, observes every clearing attempt decision, reason,
	// and latency for bounded-cardinality telemetry (SPEC-027).
	OnDecision func(decision uint8, reason ReasonCode, latency time.Duration)
}

func (c *AgentEgressConfig) validate() *Error {
	if c == nil || c.Pipeline == nil || c.Custodian == nil || (c.Attestation == nil && c.AttestationSource == nil) || c.Tick == nil {
		return errCode(ErrInvalidArgument, "agent egress config")
	}
	if isZero16(c.WorkloadID) || c.FencingToken == 0 || c.PolicyEpoch == 0 || c.AuthorityEpoch == 0 {
		return errCode(ErrInvalidArgument, "agent egress identity")
	}
	if c.CredentialHeader != "" {
		ch := strings.ToLower(strings.TrimSpace(c.CredentialHeader))
		if !validHeaderName(ch) || IsReservedRailHeader(ch) {
			return errCode(ErrInvalidArgument, "agent credential header")
		}
	}
	if len(c.EscrowApprover) > 0 && len(c.EscrowApprover) != ed25519.PublicKeySize {
		return errCode(ErrInvalidArgument, "agent escrow approver")
	}
	if c.Authority != nil && c.NextSequence == nil {
		return errCode(ErrInvalidArgument, "agent authority sequence source")
	}
	return nil
}

// envelopePayloadForBody returns the envelope payload (bounded to 3952 bytes)
// and the RequestDigest binding it. Large bodies are represented by their
// SHA-256 digest inside the envelope while the full body travels in the
// content-addressed egress/stream frame.
func envelopePayloadForBody(body []byte) ([]byte, [32]byte) {
	if len(body) <= MaxPayloadSize {
		return body, sha256.Sum256(body)
	}
	d := sha256.Sum256(body)
	payload := make([]byte, 32)
	copy(payload, d[:])
	return payload, sha256.Sum256(payload)
}

func egressHeadersCanonical(h []EgressHeader) []EgressHeader {
	out := append([]EgressHeader(nil), h...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// executeEgress runs one tool/proxy call through lease issuance, envelope
// binding, request-bound clearing receipt generation, WAL durability, and JIT
// egress injection.
func (c *AgentEgressConfig) executeEgress(secretID [16]byte, resourceID uint64, method uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, idemKey [16]byte, class IdempotencyClass) (EgressResult, *Error) {
	return c.executeEgressWithApprovalAmount(secretID, resourceID, method, host, port, path, headers, body, idemKey, class, nil, 0)
}

// executeEgressWithApproval extends executeEgress with optional human escrow
// Approval bytes (192-byte RAILAPR1) for rules with require_escrow.
func (c *AgentEgressConfig) executeEgressWithApproval(secretID [16]byte, resourceID uint64, method uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, idemKey [16]byte, class IdempotencyClass, approval []byte) (EgressResult, *Error) {
	return c.executeEgressWithApprovalAmount(secretID, resourceID, method, host, port, path, headers, body, idemKey, class, approval, 0)
}

func reasonToEgressError(reason ReasonCode) *Error {
	switch reason {
	case ReasonAmountInvalid:
		return errCode(ErrAmountInvalid, "amount rejected by policy")
	case ReasonSpendLimit:
		return errCode(ErrSpendLimitExceeded, "spend limit exceeded")
	case ReasonRateLimit:
		return errCode(ErrRateLimitExceeded, "rate limit exceeded")
	case ReasonResourceNotAllowed, ReasonCapabilityDenied:
		return errCode(ErrCapabilityDenied, "policy resource not allowed")
	case ReasonEscrowExpired:
		return errCode(ErrEscrowExpired, "escrow expired")
	case ReasonEscrowInvalid:
		return errCode(ErrEscrowInvalid, "escrow invalid")
	case ReasonEscrowRequired:
		return errCode(ErrEscrowRequired, "escrow approval required")
	case ReasonStaleEpoch:
		return errCode(ErrStaleEpoch, "policy epoch stale")
	case ReasonLeaseExpired:
		return errCode(ErrLeaseExpired, "authority lease expired")
	case ReasonVelocityTripped:
		return errCode(ErrVelocityTripped, "velocity circuit breaker tripped")
	case ReasonEscrowPending:
		return errCode(ErrEscrowPending, "escrow pending")
	case ReasonIdempotencyConflict, ReasonSequenceReplay:
		return errCode(ErrIdempotencyConflict, "idempotency conflict")
	default:
		return errCode(ErrCapabilityDenied, "policy denied request")
	}
}

func policyEscrowRequiredAtAmount(snap *Snapshot, resourceID uint64, amountMinor int64) bool {
	rule, ok := PolicyRuleLimits(snap, resourceID)
	if !ok {
		return false
	}
	return rule.Flags&PolicyRuleFlagRequireEscrow != 0 ||
		(rule.EscrowThresholdMinor > 0 && amountMinor >= rule.EscrowThresholdMinor)
}

func (c *AgentEgressConfig) verifyEgressApproval(approval []byte, digest [32]byte, idemKey [16]byte, fencingToken, policyEpoch, authorityEpoch uint64, nowTick uint64) ([32]byte, *Error) {
	var zero [32]byte
	if len(c.EscrowApprover) != ed25519.PublicKeySize {
		return zero, errCode(ErrEscrowInvalid, "escrow approver not configured")
	}
	a, aerr := VerifyApproval(approval, c.EscrowApprover)
	if aerr != nil {
		return zero, aerr
	}
	if a.RequestDigest != digest || a.IdempotencyKey != idemKey || a.FencingToken != fencingToken ||
		a.PolicyEpoch != policyEpoch || a.AuthorityEpoch != authorityEpoch {
		return zero, errCode(ErrApprovalInvalid, "approval binding mismatch")
	}
	if nowTick >= a.ExpiresTick {
		return zero, errCode(ErrApprovalExpired, "approval expired")
	}
	return ApprovalDigest(approval), nil
}

// executeEgressWithApprovalAmount extends executeEgressWithApproval with the
// monetary amount (minor units) that policy max_amount_minor, cumulative
// spend_limit_minor, escrow_threshold_minor, and rate_limit are evaluated on.
func (c *AgentEgressConfig) executeEgressWithApprovalAmount(secretID [16]byte, resourceID uint64, method uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, idemKey [16]byte, class IdempotencyClass, approval []byte, amountMinor int64) (EgressResult, *Error) {
	start := time.Now()
	res, err := c.executeEgressCore(secretID, resourceID, method, host, port, path, headers, body, idemKey, class, approval, amountMinor)
	if err != nil && c.OnDeny != nil {
		c.OnDeny(resourceID, err.Code)
	}
	if c.OnDecision != nil {
		decision := uint8(DecisionAllow)
		reason := ReasonOK
		if err != nil {
			decision = DecisionDeny
			if err.Code == ErrEscrowPending || err.Code == ErrEscrowRequired {
				decision = DecisionEscrow
			}
			reason = ReasonCodeOf(err)
		}
		c.OnDecision(decision, reason, time.Since(start))
	}
	return res, err
}

func (c *AgentEgressConfig) executeEgressCore(secretID [16]byte, resourceID uint64, method uint8, host string, port uint16, path string, headers []EgressHeader, body []byte, idemKey [16]byte, class IdempotencyClass, approval []byte, amountMinor int64) (EgressResult, *Error) {
	var out EgressResult
	if err := c.validate(); err != nil {
		return out, err
	}
	if amountMinor < 0 {
		return out, errCode(ErrAmountInvalid, "negative amount")
	}
	if isZero16(secretID) || isZero16(idemKey) || host == "" || path == "" {
		return out, errCode(ErrInvalidArgument, "egress call arguments")
	}
	if len(body) > MaxStreamBodyBytes {
		return out, errCode(ErrEgressRequestInvalid, "agent egress body too large")
	}
	if c.Policy != nil {
		if code := CheckRuleConstraints(c.Policy, resourceID, method, path, len(body)); code != ReasonOK {
			if code == ReasonResourceNotAllowed {
				return out, errCode(ErrCapabilityDenied, "policy resource not allowed")
			}
			return out, errCode(ErrCapabilityDenied, "policy rule constraint")
		}
	}
	if c.Policy != nil {
		if rule, ok := PolicyRuleLimits(c.Policy, resourceID); ok {
			if gerr := CheckEgressGuard(&rule, headers, body, c.CanaryTokens, c.SecretValues); gerr != nil {
				if c.OnEgressGuardBlocked != nil {
					c.OnEgressGuardBlocked(resourceID, gerr.Detail)
				}
				return out, gerr
			}
		}
	}
	if port == 0 {
		port = 443
	}
	nowTick := c.Tick.NowTick()
	nowMs := time.Now().UnixMilli()
	if c.NowMs != nil {
		nowMs = c.NowMs()
	}
	if nowMs <= 0 || nowMs > (1<<62) {
		return out, errCode(ErrInvalidArgument, "egress wall clock")
	}
	attestation := c.Attestation
	if c.AttestationSource != nil {
		var aerr *Error
		attestation, aerr = c.AttestationSource(nowTick)
		if aerr != nil {
			return out, aerr
		}
		if attestation == nil {
			return out, errCode(ErrAttestationInvalid, "agent attestation source")
		}
	}
	credHeader := strings.ToLower(strings.TrimSpace(c.CredentialHeader))
	if credHeader == "" {
		credHeader = ClearingCredentialHeader
	}
	canonHeaders := egressHeadersCanonical(headers)
	payload, digest := envelopePayloadForBody(body)
	bodyDigest := sha256.Sum256(body)
	headersDigest, hderr := CanonicalHeadersDigest(canonHeaders, credHeader)
	if hderr != nil {
		return out, hderr
	}
	bindingDigest, bderr := CanonicalRequestBindingDigestWithMode(method, 1, host, port, path, headersDigest, bodyDigest, uint64(len(body)), c.AllowPrivateHosts)
	if bderr != nil {
		return out, bderr
	}

	policyHash := sha256.Sum256([]byte("RAIL-AGENT-POLICY-V1" + strconv.FormatUint(resourceID, 10)))
	if c.Policy != nil && !isZero32(c.Policy.PolicyHash) {
		policyHash = c.Policy.PolicyHash
	}
	policyEpoch := c.PolicyEpoch
	authorityEpoch := c.AuthorityEpoch
	fencingToken := c.FencingToken
	var actionEnv []byte
	var approvalDigest [32]byte

	if c.Authority != nil {
		var authErr *Error
		func() {
			if c.AuthorityMu != nil {
				c.AuthorityMu.Lock()
				defer c.AuthorityMu.Unlock()
			}
			if snap := c.Authority.Snapshot(); snap != nil {
				policyEpoch = snap.PolicyEpoch
				authorityEpoch = snap.AuthorityEpoch
				if !isZero32(snap.PolicyHash) {
					policyHash = snap.PolicyHash
				}
			}
			seq := c.NextSequence()
			if seq == 0 {
				authErr = errCode(ErrInvalidArgument, "authority sequence exhausted")
				return
			}
			authEnv, berr := BuildEnvelope(OpcodeAuthorizeMutation, 0, policyEpoch, 0, seq, amountMinor, c.WorkloadID, resourceID, idemKey, payload)
			if berr != nil {
				authErr = berr
				return
			}
			resp, aerr := c.Authority.Submit(authEnv)
			if aerr != nil {
				authErr = aerr
				return
			}
			if resp.Decision() == DecisionDeny {
				authErr = reasonToEgressError(resp.Reason())
				return
			}
			escrowRequired := policyEscrowRequiredAtAmount(c.Policy, resourceID, amountMinor)
			if escrowRequired && resp.Decision() == DecisionAllow && len(approval) == 0 {
				// An idempotent replay of a previously released escrow must still
				// present the approval so the clearing statement binds it.
				authErr = errCode(ErrEscrowRequired, "escrow approval required")
				return
			}
			if resp.Decision() == DecisionEscrow {
				if len(approval) == 0 {
					rule, _ := PolicyRuleLimits(c.Policy, resourceID)
					if rule.AutoReleaseAfterMs > 0 && c.EscrowTicketPath != "" {
						attDigest := attestation.ResultDigest
						if isZero32(attDigest) {
							attDigest = computeAttestationResultDigest(attestation)
						}
						actDigest := ActionDigest(authEnv)
						ticket := EscrowTicket{
							EscrowID:       EscrowTicketID(digest, idemKey),
							RequestDigest:  hex.EncodeToString(digest[:]),
							IdempotencyKey: hex.EncodeToString(idemKey[:]),
							WorkloadID:     hex.EncodeToString(c.WorkloadID[:]),
							Scope:          hex.EncodeToString(c.WorkloadID[:]),
							ResourceID:     resourceID, AmountMinor: amountMinor,
							FencingToken: resp.FencingToken(), PolicyEpoch: policyEpoch,
							AuthorityEpoch:     authorityEpoch,
							CreatedMonoNs:      nowTick * 1_000_000,
							ReleaseAtUnixMs:    uint64(nowMs) + rule.AutoReleaseAfterMs,
							AutoReleaseAfterMs: rule.AutoReleaseAfterMs,
							Method:             method, Host: host, Port: port, Path: path,
							HeadersDigest:           hex.EncodeToString(headersDigest[:]),
							ContentDigest:           hex.EncodeToString(bodyDigest[:]),
							BodyLen:                 uint64(len(body)),
							ActionDigest:            hex.EncodeToString(actDigest[:]),
							PolicyHash:              hex.EncodeToString(policyHash[:]),
							AttestationLevel:        uint8(attestation.Level),
							AttestationMeasurement:  hex.EncodeToString(attestation.Measurement[:]),
							AttestationResultDigest: hex.EncodeToString(attDigest[:]),
							CredentialHeader:        credHeader,
							RequestBindingDigest:    hex.EncodeToString(bindingDigest[:]),
							IssuedAtMs:              uint64(nowMs), ExpMs: uint64(nowMs) + ClearingReceiptTTLMs,
						}
						saved, terr := CreateEscrowTicket(c.EscrowTicketPath, ticket)
						if terr != nil {
							authErr = terr
							return
						}
						if c.OnEscrowRequired != nil && saved.Status == EscrowStatusPending {
							c.OnEscrowRequired(*saved)
						}
						authErr = errCode(ErrEscrowPending, "escrow ticket "+saved.EscrowID+" pending")
						return
					}
					authErr = errCode(ErrEscrowRequired, "escrow approval required")
					return
				}
				ad, verr := c.verifyEgressApproval(approval, digest, idemKey, resp.FencingToken(), policyEpoch, authorityEpoch, nowTick)
				if verr != nil {
					authErr = verr
					return
				}
				if aerr := c.Authority.Approve(approval); aerr != nil {
					authErr = aerr
					return
				}
				relSeq := c.NextSequence()
				if relSeq == 0 {
					authErr = errCode(ErrInvalidArgument, "authority sequence exhausted")
					return
				}
				relEnv, berr := BuildEnvelope(OpcodeEscrowRelease, 0, policyEpoch, resp.FencingToken(), relSeq, amountMinor, c.WorkloadID, resourceID, idemKey, payload)
				if berr != nil {
					authErr = berr
					return
				}
				relResp, rerr := c.Authority.Submit(relEnv)
				if rerr != nil {
					authErr = rerr
					return
				}
				if relResp.Decision() != DecisionAllow {
					authErr = reasonToEgressError(relResp.Reason())
					return
				}
				authEnv = relEnv
				resp = relResp
				approvalDigest = ad
			} else if len(approval) > 0 {
				ad, verr := c.verifyEgressApproval(approval, digest, idemKey, resp.FencingToken(), policyEpoch, authorityEpoch, nowTick)
				if verr != nil {
					authErr = verr
					return
				}
				approvalDigest = ad
			}
			fencingToken = resp.FencingToken()
			if fencingToken == 0 {
				authErr = errCode(ErrFencingRegression, "authority returned zero fencing token")
				return
			}
			if resp.AuthorityEpoch() != 0 {
				authorityEpoch = resp.AuthorityEpoch()
			}
			actionEnv = authEnv
			if stored, ok := c.Authority.EnvelopeFor(idemKey); ok {
				actionEnv = stored
			}
		}()
		if authErr != nil {
			return out, authErr
		}
	} else {
		env, berr := BuildEnvelope(OpcodeAuthorizeRead, 0, c.PolicyEpoch, 0, 1, 0, c.WorkloadID, resourceID, idemKey, payload)
		if berr != nil {
			return out, berr
		}
		requiresEscrow := PolicyRequiresEscrow(c.Policy, resourceID)
		if len(approval) > 0 {
			ad, verr := c.verifyEgressApproval(approval, digest, idemKey, c.FencingToken, c.PolicyEpoch, c.AuthorityEpoch, nowTick)
			if verr != nil {
				return out, verr
			}
			approvalDigest = ad
		}
		if requiresEscrow && isZero32(approvalDigest) {
			return out, errCode(ErrEscrowRequired, "escrow approval required")
		}
		actionEnv = env
	}
	actionDigest := ActionDigest(actionEnv)

	resultDigest := attestation.ResultDigest
	if isZero32(resultDigest) {
		resultDigest = computeAttestationResultDigest(attestation)
	}
	issuedAtMs := uint64(nowMs)
	statement := &ClearingStatement{
		Version: ClearingStatementVersion, ResourceID: resourceID, Method: method, Scheme: 1,
		Host: host, Port: port, Path: path, HeadersDigest: headersDigest, ContentDigest: bodyDigest,
		BodyLen: uint64(len(body)), ActionDigest: actionDigest, PolicyHash: policyHash,
		WorkloadID: c.WorkloadID, IdempotencyKey: idemKey, FencingToken: fencingToken,
		PolicyEpoch: policyEpoch, AuthorityEpoch: authorityEpoch,
		AttestationLevel: uint8(attestation.Level), AttestationMeasurement: attestation.Measurement,
		AttestationResultDigest: resultDigest, CredentialHeader: credHeader,
		EscrowApprovalDigest: approvalDigest, RequestDigest: digest, RequestBindingDigest: bindingDigest,
		IssuedAtMs: issuedAtMs, ExpMs: issuedAtMs + ClearingReceiptTTLMs,
		ExtLeaseID: c.LeaseID, ExtParentLeaseID: c.ParentLeaseID, ExtDelegationDepth: c.DelegationDepth,
	}
	statementRaw, sterr := EncodeClearingStatementAllocWithMode(statement, c.AllowPrivateHosts)
	if sterr != nil {
		return out, sterr
	}
	clearingReceipt, rerr := c.Pipeline.SignClearingWithMode(statementRaw, c.AllowPrivateHosts)
	if rerr != nil {
		return out, rerr
	}
	receiptHeader := EgressHeader{Name: ClearingHeaderReceipt, Value: FormatClearingReceiptHeader(clearingReceipt)}
	if c.CompactReceiptPointers {
		receiptHeader = EgressHeader{Name: ClearingHeaderReceiptRef, Value: FormatReceiptRef(clearingReceipt)}
	}
	req := &EgressRequest{
		Method:         method,
		Scheme:         1,
		Host:           host,
		Port:           port,
		Path:           path,
		Headers:        canonHeaders,
		Body:           body,
		WorkloadID:     c.WorkloadID,
		SecretID:       secretID,
		IdempotencyKey: idemKey,
		RequestDigest:  digest,
		Clearing: []EgressHeader{
			receiptHeader,
			{Name: ClearingHeaderContentDigest, Value: ContentDigestHeader(bodyDigest)},
		},
	}
	leaseReq := LeaseRequest{
		WorkloadID: c.WorkloadID, SecretID: secretID, RequestDigest: digest,
		IdempotencyKey: idemKey, FencingToken: fencingToken,
		PolicyEpoch: policyEpoch, AuthorityEpoch: authorityEpoch,
	}
	token, lerr := c.Custodian.IssueLease(attestation, leaseReq, nowTick)
	if lerr != nil {
		return out, lerr
	}
	decisionDigest := sha256.Sum256(append(append([]byte("RAIL-AGENT-DECISION-V1"), actionDigest[:]...), digest[:]...))
	preq := &PipelineRequest{
		WorkloadID:       c.WorkloadID,
		SecretID:         secretID,
		IdempotencyKey:   idemKey,
		RequestDigest:    digest,
		ActionDigest:     actionDigest,
		DecisionDigest:   decisionDigest,
		PolicyHash:       policyHash,
		FencingToken:     fencingToken,
		PolicyEpoch:      policyEpoch,
		AuthorityEpoch:   authorityEpoch,
		IdempotencyClass: class,
		Envelope:         actionEnv,
		LeaseToken:       token,
	}
	if len(body) > EgressMaxBodyLen {
		// Bodies above the 64 KiB egress frame ceiling travel through the
		// content-addressed streaming path; the envelope carries only the
		// 32-byte body digest.
		sreq := &StreamEgressRequest{EgressRequest: *req, BodyDigest: bodyDigest}
		sreq.Body = body
		sreq.RequestDigest = digest
		if serr := validateStreamRequestWithMode(sreq, c.AllowPrivateHosts); serr != nil {
			return out, serr
		}
		preq.Stream = sreq
	} else {
		preq.Egress = req
	}
	resp, perr := c.Pipeline.Submit(preq)
	if perr != nil {
		return out, perr
	}
	if c.ScrubResponseSecrets {
		var values [][]byte
		for _, v := range c.SecretValues {
			if len(v) > 0 {
				values = append(values, v)
			}
		}
		for _, t := range c.CanaryTokens {
			if t != "" {
				values = append(values, []byte(t))
			}
		}
		ScrubEgressResult(&resp.Egress, values)
	}
	if c.OnClearing != nil {
		c.OnClearing(resp.ReceiptSequence, clearingReceipt, statement, attestation)
	}
	return resp.Egress, nil
}

// MCPToolBinding maps one MCP tool name to a policy resource and egress
// target. Arguments are canonical JSON encoded as the request body and pinned
// by the tool's optional ArgumentsSchema.
type MCPToolBinding struct {
	Name             string
	ResourceID       uint64
	Host             string
	Port             uint16
	Method           uint8
	Path             string
	SecretID         [16]byte
	IdempotencyClass IdempotencyClass
	ArgumentsSchema  *CapabilitySchema
	// AmountField names the canonical argument that carries the monetary
	// amount in minor units. Empty auto-detects "amount"/"amount_minor".
	AmountField string
	// Amount, when non-nil, fixes the monetary amount for every call.
	Amount *int64
}

// MCPGatewayConfig configures the stateless MCP gateway.
type MCPGatewayConfig struct {
	Agent             AgentEgressConfig
	Tools             []MCPToolBinding
	MaxRequest        int
	AllowPrivateHosts bool
}

// MCPGateway serves stateless MCP tools/call requests.
type MCPGateway struct {
	cfg   MCPGatewayConfig
	tools map[string]MCPToolBinding
}

// NewMCPGateway validates configuration.
func NewMCPGateway(cfg MCPGatewayConfig) (*MCPGateway, *Error) {
	if err := cfg.Agent.validate(); err != nil {
		return nil, err
	}
	if len(cfg.Tools) == 0 {
		return nil, errCode(ErrInvalidArgument, "mcp gateway requires tools")
	}
	if cfg.MaxRequest == 0 {
		cfg.MaxRequest = MCPMaxRequestBytes
	}
	if cfg.MaxRequest < 256 || cfg.MaxRequest > MCPMaxRequestBytes {
		return nil, errCode(ErrInvalidArgument, "mcp gateway request bound")
	}
	g := &MCPGateway{cfg: cfg, tools: map[string]MCPToolBinding{}}
	for _, t := range cfg.Tools {
		if t.Name == "" || len(t.Name) > 128 || strings.ContainsAny(t.Name, " \t\r\n") {
			return nil, errCode(ErrInvalidArgument, "mcp tool name")
		}
		if _, dup := g.tools[t.Name]; dup {
			return nil, errCode(ErrInvalidArgument, "duplicate mcp tool")
		}
		if t.ResourceID == 0 || t.Host == "" || t.Path == "" || t.Method < EgressMethodGET || t.Method > EgressMethodDELETE || isZero16(t.SecretID) {
			return nil, errCode(ErrInvalidArgument, "mcp tool binding")
		}
		if t.AmountField != "" && (len(t.AmountField) > 128 || strings.ContainsAny(t.AmountField, " \t\r\n")) {
			return nil, errCode(ErrInvalidArgument, "mcp tool amount field")
		}
		if t.AmountField != "" && t.Amount != nil {
			return nil, errCode(ErrInvalidArgument, "mcp tool amount and amount_field are mutually exclusive")
		}
		if t.Amount != nil && *t.Amount < 0 {
			return nil, errCode(ErrInvalidArgument, "mcp tool amount")
		}
		if verr := validateEgressHostWithMode(t.Host, cfg.AllowPrivateHosts); verr != nil {
			return nil, errCode(ErrInvalidArgument, "mcp tool host")
		}
		if !validPath(t.Path) {
			return nil, errCode(ErrInvalidArgument, "mcp tool path")
		}
		g.tools[t.Name] = t
	}
	return g, nil
}

// MCPRequest is the parsed JSON-RPC request after header validation.
type MCPRequest struct {
	ID       json.RawMessage
	Method   string
	Tool     string
	Args     []byte
	IdemKey  [16]byte
	HasIdem  bool
	Approval []byte
}

// MCPResponse is a JSON-RPC response.
type MCPResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *MCPError       `json:"error,omitempty"`
}

// MCPError is a JSON-RPC error object.
type MCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

// canonicalJSON encodes a parsed JSON value with sorted object keys and no
// insignificant whitespace.
func canonicalJSON(v any) []byte {
	var b bytes.Buffer
	writeCanonicalJSON(&b, v)
	return b.Bytes()
}

func writeCanonicalJSON(b *bytes.Buffer, v any) {
	switch tv := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if tv {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		enc, _ := json.Marshal(tv)
		b.Write(enc)
	case json.Number:
		b.WriteString(string(tv))
	case []any:
		b.WriteByte('[')
		for i, item := range tv {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalJSON(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalJSON(b, k)
			b.WriteByte(':')
			writeCanonicalJSON(b, tv[k])
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

func mcpHeader(r *http.Request, name string) string {
	return strings.TrimSpace(r.Header.Get(name))
}

// extractMCPRequestID returns the JSON-RPC request id when the body is a
// strict JSON object with a valid string, number, or null id. It is used to
// echo the request id on validation errors per JSON-RPC 2.0 section 5.
func extractMCPRequestID(body []byte) json.RawMessage {
	val, err := parseStrictJSON(body)
	if err != nil {
		return nil
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := obj["id"]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case string:
		b, merr := json.Marshal(v)
		if merr != nil {
			return nil
		}
		return json.RawMessage(b)
	case json.Number:
		return json.RawMessage(v.String())
	case nil:
		return json.RawMessage("null")
	default:
		return nil
	}
}

type mcpRPCError struct {
	code    int
	message string
}

type mcpToolDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ServeHTTP implements the stateless Streamable HTTP endpoint. All requests
// are POST /mcp (any path is accepted for compatibility with mount points).
// Standard JSON-RPC 2.0 initialize and tools/list are read-only and accepted
// with or without the Mcp-Method header; tools/call preserves fail-closed
// Rail policy, clearing, and idempotency enforcement.
func (g *MCPGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limited := io.LimitReader(r.Body, int64(g.cfg.MaxRequest)+1)
	body, err := io.ReadAll(limited)
	if err != nil || len(body) > g.cfg.MaxRequest {
		g.writeError(w, nil, -32600, "request body too large")
		return
	}
	reqID := extractMCPRequestID(body)
	if r.Header.Get("Mcp-Session-Id") != "" {
		g.writeError(w, reqID, -32600, "MCP sessions are not supported (stateless 2026-07-28)")
		return
	}
	if pv := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); pv != "" && pv != MCPProtocolVersion {
		g.writeError(w, reqID, -32600, "unsupported MCP protocol version")
		return
	}
	req, rpcErr := g.parseRequestRPC(r.Header, body)
	if rpcErr != nil {
		g.writeError(w, reqID, rpcErr.code, rpcErr.message)
		return
	}
	switch req.Method {
	case "initialize":
		g.writeJSON(w, MCPResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"serverInfo": map[string]any{
					"name":    "rail-mcp-gateway",
					"version": Version,
				},
				"capabilities": map[string]any{"tools": map[string]any{}},
			},
		})
		return
	case "tools/list":
		g.writeJSON(w, MCPResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": g.toolDescriptors()},
		})
		return
	}
	resp := g.ExecuteRequest(req, g.cfg.Agent.Tick.NowTick())
	g.writeJSON(w, resp)
}

// toolDescriptors returns deterministic MCP tools/list descriptors sorted by
// tool name. Configured argument schemas are exposed verbatim; otherwise a
// permissive object schema is advertised.
func (g *MCPGateway) toolDescriptors() []mcpToolDescriptor {
	names := make([]string, 0, len(g.tools))
	for name := range g.tools {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]mcpToolDescriptor, 0, len(names))
	for _, name := range names {
		t := g.tools[name]
		schema := json.RawMessage(`{"type":"object"}`)
		if t.ArgumentsSchema != nil && len(t.ArgumentsSchema.raw) > 0 {
			schema = append(json.RawMessage(nil), t.ArgumentsSchema.raw...)
		}
		out = append(out, mcpToolDescriptor{
			Name:        t.Name,
			Description: "Rail-mediated tool bound to resource " + strconv.FormatUint(t.ResourceID, 10),
			InputSchema: schema,
		})
	}
	return out
}

// ParseRequest validates the MCP headers and JSON-RPC body.
func (g *MCPGateway) ParseRequest(h http.Header, body []byte) (*MCPRequest, *Error) {
	req, rpcErr := g.parseRequestRPC(h, body)
	if rpcErr != nil {
		return nil, errCode(ErrMalformed, rpcErr.message)
	}
	return req, nil
}

// parseRequestRPC validates headers/body and preserves JSON-RPC error codes:
// malformed requests or header/method mismatches are -32600; missing tool
// names and unknown tools are -32602.
func (g *MCPGateway) parseRequestRPC(h http.Header, body []byte) (*MCPRequest, *mcpRPCError) {
	if len(body) == 0 || len(body) > g.cfg.MaxRequest {
		return nil, &mcpRPCError{code: -32600, message: "mcp request length"}
	}
	val, jerr := parseStrictJSON(body)
	if jerr != nil {
		return nil, &mcpRPCError{code: -32600, message: "mcp request is not strict json"}
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, &mcpRPCError{code: -32600, message: "mcp request must be an object"}
	}
	if jv, ok := obj["jsonrpc"].(string); !ok || jv != "2.0" {
		return nil, &mcpRPCError{code: -32600, message: "mcp jsonrpc version"}
	}
	mv, ok := obj["method"].(string)
	if !ok || mv == "" {
		return nil, &mcpRPCError{code: -32600, message: "mcp method required"}
	}
	switch mv {
	case "initialize", "tools/list", "tools/call":
	default:
		return nil, &mcpRPCError{code: -32600, message: "unsupported mcp method"}
	}
	methodHeader := strings.TrimSpace(h.Get("Mcp-Method"))
	if methodHeader != "" && methodHeader != mv {
		return nil, &mcpRPCError{code: -32600, message: "Mcp-Method header mismatch"}
	}
	idRaw, hasID := obj["id"]
	if !hasID {
		return nil, &mcpRPCError{code: -32600, message: "mcp request id required"}
	}
	var id json.RawMessage
	switch idRaw.(type) {
	case string, json.Number, nil:
		b, _ := json.Marshal(idRaw)
		id = json.RawMessage(b)
	default:
		return nil, &mcpRPCError{code: -32600, message: "mcp request id type"}
	}
	paramsVal, hasParams := obj["params"]
	var params map[string]any
	if hasParams && paramsVal != nil {
		p, pok := paramsVal.(map[string]any)
		if !pok {
			return nil, &mcpRPCError{code: -32600, message: "mcp params must be an object"}
		}
		params = p
	}
	if mv == "initialize" || mv == "tools/list" {
		return &MCPRequest{ID: id, Method: mv}, nil
	}
	if params == nil {
		return nil, &mcpRPCError{code: -32600, message: "mcp params must be an object"}
	}
	nameHeader := strings.TrimSpace(h.Get("Mcp-Name"))
	if len(nameHeader) > 128 || strings.ContainsAny(nameHeader, " \t\r\n") {
		return nil, &mcpRPCError{code: -32600, message: "Mcp-Name header invalid"}
	}
	paramsName, _ := params["name"].(string)
	if paramsName != "" && (len(paramsName) > 128 || strings.ContainsAny(paramsName, " \t\r\n")) {
		return nil, &mcpRPCError{code: -32600, message: "mcp tool name invalid"}
	}
	if nameHeader == "" && paramsName == "" {
		return nil, &mcpRPCError{code: -32602, message: "mcp tool name required"}
	}
	if nameHeader != "" && paramsName != "" && nameHeader != paramsName {
		return nil, &mcpRPCError{code: -32600, message: "Mcp-Name header mismatch"}
	}
	name := nameHeader
	if name == "" {
		name = paramsName
	}
	if _, ok := g.tools[name]; !ok {
		return nil, &mcpRPCError{code: -32602, message: "unknown mcp tool"}
	}
	argsVal, hasArgs := params["arguments"]
	if !hasArgs || argsVal == nil {
		argsVal = map[string]any{}
	}
	if _, ok := argsVal.(map[string]any); !ok {
		return nil, &mcpRPCError{code: -32600, message: "mcp arguments must be an object"}
	}
	out := &MCPRequest{ID: id, Method: mv, Tool: name, Args: canonicalJSON(argsVal)}
	if k, ok := decodeIdempotencyHeader(h.Get("Idempotency-Key")); ok {
		out.IdemKey = k
		out.HasIdem = true
	}
	if ap := strings.TrimSpace(h.Get(ClearingHeaderApproval)); ap != "" {
		raw, aerr := HexKey(ap, ApprovalSize)
		if aerr != nil {
			return nil, &mcpRPCError{code: -32600, message: "approval header"}
		}
		out.Approval = raw
	}
	return out, nil
}

func jsonIntegerMinor(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := n.String()
	if s == "" || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseInt(s, 10, 64)
	if err != nil || parsed < 0 {
		return 0, false
	}
	return parsed, true
}

// extractMCPAmountMinor resolves the monetary amount bound to a tool call.
// Explicit fixed amounts and amount_field take precedence; otherwise the
// integer arguments "amount" and "amount_minor" are auto-detected. When the
// policy rule sets amount, spend, escrow, or rate constraints, a missing or
// malformed amount fails closed.
func extractMCPAmountMinor(t *MCPToolBinding, args []byte, snap *Snapshot) (int64, *Error) {
	if t.Amount != nil {
		if *t.Amount < 0 {
			return 0, errCode(ErrAmountInvalid, "negative tool amount")
		}
		return *t.Amount, nil
	}
	rule, hasRule := PolicyRuleLimits(snap, t.ResourceID)
	limits := hasRule && PolicyRuleHasAmountLimits(rule)
	val, jerr := parseStrictJSON(args)
	if jerr != nil {
		return 0, errCode(ErrMalformed, "mcp arguments")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return 0, errCode(ErrMalformed, "mcp arguments")
	}
	if t.AmountField != "" {
		raw, exists := obj[t.AmountField]
		if !exists {
			return 0, errCode(ErrAmountInvalid, "amount_field missing")
		}
		amt, iok := jsonIntegerMinor(raw)
		if !iok {
			return 0, errCode(ErrAmountInvalid, "amount_field must be a non-negative integer")
		}
		return amt, nil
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
	if limits {
		return 0, errCode(ErrAmountInvalid, "policy limits require a monetary amount")
	}
	return 0, nil
}

// ExecuteRequest dispatches a validated tools/call request through Rail.
func (g *MCPGateway) ExecuteRequest(req *MCPRequest, nowTick uint64) MCPResponse {
	resp := MCPResponse{JSONRPC: "2.0"}
	if req == nil {
		resp.ID = json.RawMessage("null")
		resp.Error = &MCPError{Code: -32600, Message: "invalid request"}
		return resp
	}
	resp.ID = req.ID
	t, ok := g.tools[req.Tool]
	if !ok {
		resp.Error = &MCPError{Code: -32602, Message: "unknown tool"}
		return resp
	}
	if t.ArgumentsSchema != nil {
		if serr := t.ArgumentsSchema.ValidateBody(req.Args); serr != nil {
			resp.Error = &MCPError{Code: -32003, Message: "arguments rejected", Data: serr.Code}
			return resp
		}
	}
	amountMinor, aerr := extractMCPAmountMinor(&t, req.Args, g.cfg.Agent.Policy)
	if aerr != nil {
		resp.Error = &MCPError{Code: -32000, Message: "rail denied request", Data: aerr.Code}
		return resp
	}
	idemKey := req.IdemKey
	if !req.HasIdem {
		idemInput := append([]byte("RAIL-MCP-IDEM-V1"+req.Tool), req.Args...)
		idemInput = append(idemInput, req.ID...)
		idemSum := sha256.Sum256(idemInput)
		copy(idemKey[:], idemSum[0:16])
		if idemKey == ([16]byte{}) {
			idemKey[0] = 1
		}
	}
	result, eerr := g.cfg.Agent.executeEgressWithApprovalAmount(t.SecretID, t.ResourceID, t.Method, t.Host, t.Port, t.Path,
		[]EgressHeader{{Name: "content-type", Value: "application/json"}}, req.Args, idemKey, t.IdempotencyClass, req.Approval, amountMinor)
	if eerr != nil {
		resp.Error = &MCPError{Code: -32000, Message: "rail denied request", Data: eerr.Code}
		return resp
	}
	resp.Result = map[string]any{
		"content": []any{map[string]any{
			"type": "text",
			"text": string(result.Body),
		}},
		"isError": false,
	}
	return resp
}

func (g *MCPGateway) writeJSON(w http.ResponseWriter, resp MCPResponse) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}

func (g *MCPGateway) writeError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	g.writeJSON(w, MCPResponse{JSONRPC: "2.0", ID: id, Error: &MCPError{Code: code, Message: msg}})
}

// decodeIdempotencyHeader parses an optional Idempotency-Key header (hex or
// arbitrary token) into a 16-byte key.
func decodeIdempotencyHeader(v string) ([16]byte, bool) {
	var out [16]byte
	v = strings.TrimSpace(v)
	if v == "" {
		return out, false
	}
	if len(v) == 32 {
		if b, err := hex.DecodeString(v); err == nil && len(b) == 16 {
			copy(out[:], b)
			return out, true
		}
	}
	sum := sha256.Sum256([]byte("RAIL-IDEM-HEADER-V1" + v))
	copy(out[:], sum[0:16])
	if out == ([16]byte{}) {
		out[0] = 1
	}
	return out, true
}
