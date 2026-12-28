// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

// ReasonCode is the stable u16 reason code carried in DecisionResponse and
// returned by the Decision Kernel (SPEC-002 §3.11).
type ReasonCode uint16

const (
	ReasonOK                    ReasonCode = 0
	ReasonEscrowRequired        ReasonCode = 1
	ReasonMalformed             ReasonCode = 100
	ReasonUnknownVersion        ReasonCode = 101
	ReasonUnknownKind           ReasonCode = 102
	ReasonUnknownOpcode         ReasonCode = 103
	ReasonUnknownFlag           ReasonCode = 104
	ReasonReservedNonzero       ReasonCode = 105
	ReasonPayloadTooLarge       ReasonCode = 106
	ReasonEnvelopeTooLarge      ReasonCode = 107
	ReasonRequestDigestMismatch ReasonCode = 108
	ReasonStaleEpoch            ReasonCode = 109
	ReasonAuthorityEpoch        ReasonCode = 110
	ReasonLeaseExpired          ReasonCode = 111
	ReasonSequenceReplay        ReasonCode = 112
	ReasonResourceNotAllowed    ReasonCode = 113
	ReasonAmountInvalid         ReasonCode = 114
	ReasonSpendLimit            ReasonCode = 115
	ReasonRateLimit             ReasonCode = 116
	ReasonPolicyUnavailable     ReasonCode = 117
	ReasonPolicyHash            ReasonCode = 118
	ReasonFencingRegression     ReasonCode = 119
	ReasonIdempotencyConflict   ReasonCode = 120
	ReasonEscrowExpired         ReasonCode = 121
	ReasonEscrowInvalid         ReasonCode = 122
	ReasonAlgorithmUnsupported  ReasonCode = 123
	ReasonReceiptMalformed      ReasonCode = 124
	ReasonReceiptSignature      ReasonCode = 125
	ReasonReceiptRoot           ReasonCode = 126
	ReasonReceiptProof          ReasonCode = 127
	ReasonCheckpointInvalid     ReasonCode = 128
	ReasonCheckpointNoQuorum    ReasonCode = 129
	ReasonLogFork               ReasonCode = 130
	ReasonQueueFull             ReasonCode = 131
	ReasonResourceExhausted     ReasonCode = 132
	ReasonUnsupportedSubstrate  ReasonCode = 133
	// SPEC-003 custodian, egress, WAL, witness, and self-test reason codes.
	ReasonCustodianDenied       ReasonCode = 134
	ReasonSecretNotFound        ReasonCode = 135
	ReasonSecretLeaseExpired    ReasonCode = 136
	ReasonSecretLeaseInvalid    ReasonCode = 137
	ReasonSecretLeaseReplayed   ReasonCode = 138
	ReasonAttestationInvalid    ReasonCode = 139
	ReasonAttestationExpired    ReasonCode = 140
	ReasonAttestationReplayed   ReasonCode = 141
	ReasonSecretRotationOverdue ReasonCode = 142
	ReasonEgressRedirectBlocked ReasonCode = 143
	ReasonEgressHostDenied      ReasonCode = 144
	ReasonEgressRequestInvalid  ReasonCode = 145
	ReasonEgressFailed          ReasonCode = 146
	ReasonWALCorrupt            ReasonCode = 147
	ReasonWALTornTail           ReasonCode = 148
	ReasonWALIOError            ReasonCode = 149
	ReasonWitnessTimeout        ReasonCode = 150
	ReasonSelfTestFailed        ReasonCode = 151
	ReasonSecretLeakDetected    ReasonCode = 152
	// SPEC-007 production hardening reason codes.
	ReasonIndeterminateHalt   ReasonCode = 153
	ReasonAttestationRequired ReasonCode = 154
	ReasonCapabilityDenied    ReasonCode = 155
	ReasonHybridRequired      ReasonCode = 156
	ReasonReceiptExpired      ReasonCode = 157
	// SPEC-025 velocity circuit breaker and autonomous escrow reason codes.
	ReasonVelocityTripped   ReasonCode = 158
	ReasonEscrowPending     ReasonCode = 159
	ReasonDelegationInvalid ReasonCode = 160
	// SPEC-027 egress guard reason code.
	ReasonEgressGuardBlocked ReasonCode = 161
)

var reasonNames = [...]string{
	ReasonOK:                    "OK",
	ReasonEscrowRequired:        "ESCROW_REQUIRED",
	ReasonMalformed:             "MALFORMED",
	ReasonUnknownVersion:        "UNKNOWN_VERSION",
	ReasonUnknownKind:           "UNKNOWN_KIND",
	ReasonUnknownOpcode:         "UNKNOWN_OPCODE",
	ReasonUnknownFlag:           "UNKNOWN_FLAG",
	ReasonReservedNonzero:       "RESERVED_NONZERO",
	ReasonPayloadTooLarge:       "PAYLOAD_TOO_LARGE",
	ReasonEnvelopeTooLarge:      "ENVELOPE_TOO_LARGE",
	ReasonRequestDigestMismatch: "REQUEST_DIGEST_MISMATCH",
	ReasonStaleEpoch:            "STALE_EPOCH",
	ReasonAuthorityEpoch:        "AUTHORITY_EPOCH_MISMATCH",
	ReasonLeaseExpired:          "LEASE_EXPIRED",
	ReasonSequenceReplay:        "SEQUENCE_REPLAY",
	ReasonResourceNotAllowed:    "RESOURCE_NOT_ALLOWED",
	ReasonAmountInvalid:         "AMOUNT_INVALID",
	ReasonSpendLimit:            "SPEND_LIMIT_EXCEEDED",
	ReasonRateLimit:             "RATE_LIMIT_EXCEEDED",
	ReasonPolicyUnavailable:     "POLICY_UNAVAILABLE",
	ReasonPolicyHash:            "POLICY_HASH_MISMATCH",
	ReasonFencingRegression:     "FENCING_REGRESSION",
	ReasonIdempotencyConflict:   "IDEMPOTENCY_CONFLICT",
	ReasonEscrowExpired:         "ESCROW_EXPIRED",
	ReasonEscrowInvalid:         "ESCROW_INVALID",
	ReasonAlgorithmUnsupported:  "ALGORITHM_UNSUPPORTED",
	ReasonReceiptMalformed:      "RECEIPT_MALFORMED",
	ReasonReceiptSignature:      "RECEIPT_SIGNATURE_INVALID",
	ReasonReceiptRoot:           "RECEIPT_ROOT_MISMATCH",
	ReasonReceiptProof:          "RECEIPT_PROOF_INVALID",
	ReasonCheckpointInvalid:     "CHECKPOINT_INVALID",
	ReasonCheckpointNoQuorum:    "CHECKPOINT_NO_QUORUM",
	ReasonLogFork:               "LOG_FORK",
	ReasonQueueFull:             "QUEUE_FULL",
	ReasonResourceExhausted:     "RESOURCE_EXHAUSTED",
	ReasonUnsupportedSubstrate:  "UNSUPPORTED_SUBSTRATE",
	ReasonCustodianDenied:       "CUSTODIAN_DENIED",
	ReasonSecretNotFound:        "SECRET_NOT_FOUND",
	ReasonSecretLeaseExpired:    "SECRET_LEASE_EXPIRED",
	ReasonSecretLeaseInvalid:    "SECRET_LEASE_INVALID",
	ReasonSecretLeaseReplayed:   "SECRET_LEASE_REPLAYED",
	ReasonAttestationInvalid:    "ATTESTATION_INVALID",
	ReasonAttestationExpired:    "ATTESTATION_EXPIRED",
	ReasonAttestationReplayed:   "ATTESTATION_REPLAYED",
	ReasonSecretRotationOverdue: "SECRET_ROTATION_OVERDUE",
	ReasonEgressRedirectBlocked: "EGRESS_REDIRECT_BLOCKED",
	ReasonEgressHostDenied:      "EGRESS_HOST_DENIED",
	ReasonEgressRequestInvalid:  "EGRESS_REQUEST_INVALID",
	ReasonEgressFailed:          "EGRESS_FAILED",
	ReasonWALCorrupt:            "WAL_CORRUPT",
	ReasonWALTornTail:           "WAL_TORN_TAIL",
	ReasonWALIOError:            "WAL_IO_ERROR",
	ReasonWitnessTimeout:        "WITNESS_TIMEOUT",
	ReasonSelfTestFailed:        "SELFTEST_FAILED",
	ReasonSecretLeakDetected:    "SECRET_LEAK_DETECTED",
	ReasonIndeterminateHalt:     "INDETERMINATE_HALT",
	ReasonAttestationRequired:   "ATTESTATION_REQUIRED",
	ReasonCapabilityDenied:      "CAPABILITY_DENIED",
	ReasonHybridRequired:        "HYBRID_REQUIRED",
	ReasonReceiptExpired:        "RECEIPT_EXPIRED",
	ReasonVelocityTripped:       "VELOCITY_TRIPPED",
	ReasonEscrowPending:         "ESCROW_PENDING",
	ReasonDelegationInvalid:     "DELEGATION_INVALID",
	ReasonEgressGuardBlocked:    "EGRESS_GUARD_BLOCKED",
}

// ReasonName returns the stable ASCII name for a reason code.
func ReasonName(r ReasonCode) string {
	if int(r) < len(reasonNames) && reasonNames[r] != "" {
		return reasonNames[r]
	}
	return "UNKNOWN_REASON"
}

// Error is the deterministic ASCII error returned by off-path APIs.
// Code is a stable string code from SPEC-002 §5; Detail is ASCII context.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// AsError converts a possibly-nil *Error into a nil-safe error interface.
func (e *Error) AsError() error {
	if e == nil {
		return nil
	}
	return e
}

func errCode(code, detail string) *Error {
	return &Error{Code: code, Detail: detail}
}

// ReasonCodeOf maps a stable error string code to its numeric reason code.
// Unknown codes map to CUSTODIAN_DENIED (fail closed).
func ReasonCodeOf(err *Error) ReasonCode {
	if err == nil {
		return ReasonOK
	}
	for i, n := range reasonNames {
		if n != "" && n == err.Code {
			return ReasonCode(i)
		}
	}
	return ReasonCustodianDenied
}

// Stable off-path error codes (SPEC-002 §5).
const (
	ErrInvalidArgument      = "INVALID_ARGUMENT"
	ErrTickRegression       = "TICK_REGRESSION"
	ErrLeaseRenewTooSoon    = "LEASE_RENEW_TOO_SOON"
	ErrFencingExhausted     = "FENCING_EXHAUSTED"
	ErrIdempotencyTableFull = "IDEMPOTENCY_TABLE_FULL"
	ErrEscrowTableFull      = "ESCROW_TABLE_FULL"
	ErrEscrowNotFound       = "ESCROW_NOT_FOUND"
	ErrApprovalInvalid      = "APPROVAL_INVALID"
	ErrApprovalExpired      = "APPROVAL_EXPIRED"
	ErrReceiptUnavailable   = "RECEIPT_UNAVAILABLE"
	ErrReceiptTooLarge      = "RECEIPT_TOO_LARGE"
	ErrQueueFull            = "QUEUE_FULL"
	ErrCheckpointNoQuorum   = "CHECKPOINT_NO_QUORUM"
	ErrCheckpointInvalid    = "CHECKPOINT_INVALID"
	ErrLogFork              = "LOG_FORK"
	ErrUnsupportedSubstrate = "UNSUPPORTED_SUBSTRATE"
	ErrAlgorithmUnsupported = "ALGORITHM_UNSUPPORTED"
	ErrMalformed            = "MALFORMED"
	ErrResourceExhausted    = "RESOURCE_EXHAUSTED"
	ErrDuplicateReplay      = "DUPLICATE_REPLAY"
	ErrReceiptMalformed     = "RECEIPT_MALFORMED"
	ErrReceiptSignature     = "RECEIPT_SIGNATURE_INVALID"
	ErrReceiptRoot          = "RECEIPT_ROOT_MISMATCH"
	ErrReceiptProof         = "RECEIPT_PROOF_INVALID"
	ErrFencingRegression    = "FENCING_REGRESSION"
	ErrIdempotencyConflict  = "IDEMPOTENCY_CONFLICT"
	ErrEscrowExpired        = "ESCROW_EXPIRED"
	ErrEscrowInvalid        = "ESCROW_INVALID"
	ErrLeaseExpired         = "LEASE_EXPIRED"
	ErrStaleEpoch           = "STALE_EPOCH"
	ErrAuthorityEpoch       = "AUTHORITY_EPOCH_MISMATCH"
	ErrPolicyUnavailable    = "POLICY_UNAVAILABLE"
	ErrPolicyHashMismatch   = "POLICY_HASH_MISMATCH"
	// SPEC-003 stable error codes.
	ErrCustodianDenied       = "CUSTODIAN_DENIED"
	ErrSecretNotFound        = "SECRET_NOT_FOUND"
	ErrSecretLeaseExpired    = "SECRET_LEASE_EXPIRED"
	ErrSecretLeaseInvalid    = "SECRET_LEASE_INVALID"
	ErrSecretLeaseReplayed   = "SECRET_LEASE_REPLAYED"
	ErrAttestationInvalid    = "ATTESTATION_INVALID"
	ErrAttestationExpired    = "ATTESTATION_EXPIRED"
	ErrAttestationReplayed   = "ATTESTATION_REPLAYED"
	ErrSecretRotationOverdue = "SECRET_ROTATION_OVERDUE"
	ErrEgressRedirectBlocked = "EGRESS_REDIRECT_BLOCKED"
	ErrEgressHostDenied      = "EGRESS_HOST_DENIED"
	ErrEgressRequestInvalid  = "EGRESS_REQUEST_INVALID"
	ErrEgressFailed          = "EGRESS_FAILED"
	ErrWALCorrupt            = "WAL_CORRUPT"
	ErrWALTornTail           = "WAL_TORN_TAIL"
	ErrWALIOError            = "WAL_IO_ERROR"
	ErrWitnessTimeout        = "WITNESS_TIMEOUT"
	ErrSelfTestFailed        = "SELFTEST_FAILED"
	ErrSecretLeakDetected    = "SECRET_LEAK_DETECTED"
	// SPEC-007 production hardening error codes.
	ErrIndeterminateHalt   = "INDETERMINATE_HALT"
	ErrAttestationRequired = "ATTESTATION_REQUIRED"
	ErrCapabilityDenied    = "CAPABILITY_DENIED"
	ErrHybridRequired      = "HYBRID_REQUIRED"
	// SPEC-009 clearing network error codes.
	ErrEscrowRequired        = "ESCROW_REQUIRED"
	ErrClearingDenied        = "CLEARING_DENIED"
	ErrReplayDetected        = "REPLAY_DETECTED"
	ErrReceiptExpired        = "RECEIPT_EXPIRED"
	ErrAuthorityStateCorrupt = "AUTHORITY_STATE_CORRUPT"
	ErrAuthorityStateIO      = "AUTHORITY_STATE_IO_ERROR"
	ErrAmountInvalid         = "AMOUNT_INVALID"
	ErrContentDigestInvalid  = "CONTENT_DIGEST_INVALID"
	ErrReceiptRefInvalid     = "RECEIPT_REF_INVALID"
	ErrReceiptOriginDenied   = "RECEIPT_ORIGIN_DENIED"
	ErrReceiptDigestMismatch = "RECEIPT_DIGEST_MISMATCH"
	ErrKeyRevoked            = "KEY_REVOKED"
	ErrKeyGraceExpired       = "KEY_GRACE_EXPIRED"
	ErrWitnessEquivocation   = "WITNESS_EQUIVOCATION"
	ErrSpendLimitExceeded    = "SPEND_LIMIT_EXCEEDED"
	ErrRateLimitExceeded     = "RATE_LIMIT_EXCEEDED"
	// SPEC-025 velocity, autonomous escrow, and SPEC-026 delegation codes.
	ErrVelocityTripped    = "VELOCITY_TRIPPED"
	ErrEscrowPending      = "ESCROW_PENDING"
	ErrEscrowVetoed       = "ESCROW_VETOED"
	ErrDelegationInvalid  = "DELEGATION_INVALID"
	ErrWebhookInvalid     = "WEBHOOK_INVALID"
	ErrEgressGuardBlocked = "EGRESS_GUARD_BLOCKED"
)
