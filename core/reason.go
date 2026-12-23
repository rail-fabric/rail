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
)
