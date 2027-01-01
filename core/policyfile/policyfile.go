// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

// Package policyfile compiles human-readable rail.toml and rail.json policy
// sources deterministically into SPEC-002 canonical binary policy bytes
// (SPEC-006 §3.1). Parsing is bounded, pure, and panic-free on untrusted input.
package policyfile

import (
	"sort"
	"strings"
	"unicode/utf8"

	"rail/core"
)

// Limits (SPEC-006 §3.1).
const (
	// MaxSourceBytes and MaxSourceLines bound high-scale RAILPOL2 compilation
	// (up to 100,000 rules). Small policies remain well within these bounds.
	MaxSourceBytes  = 16 << 20
	MaxSourceLines  = 1 << 20
	MaxSourceLine   = 1024
	MaxKeyLen       = 64
	MaxLabelBytes   = 128
	MaxNestingDepth = 4
	// maxPolicy2Rules mirrors core.MaxPolicy2Rules for parser-side bounds.
	maxPolicy2Rules = 100000
)

// Diagnostic codes.
const (
	CodeTooLarge     = "POLICY_TOO_LARGE"
	CodeSyntax       = "POLICY_SYNTAX"
	CodeDuplicateKey = "POLICY_DUPLICATE_KEY"
	CodeUnknownKey   = "POLICY_UNKNOWN_KEY"
	CodeField        = "POLICY_FIELD"
	CodeRange        = "POLICY_RANGE"
	CodeTooManyRules = "POLICY_TOO_MANY_RULES"
)

// Diagnostic is a single compiler error with 1-based line and column.
type Diagnostic struct {
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Field   string `json:"field,omitempty"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// RuleInfo carries display-only metadata aligned with compiled rules.
type RuleInfo struct {
	ResourceID uint64 `json:"resource_id"`
	Label      string `json:"label,omitempty"`
}

// Result is the deterministic output of a compile.
type Result struct {
	Policy      []byte           `json:"-"`
	PolicyHash  [32]byte         `json:"-"`
	RuleCount   int              `json:"rule_count"`
	Rules       []RuleInfo       `json:"-"`
	Diagnostics []Diagnostic     `json:"diagnostics,omitempty"`
	Approvals   ApprovalsConfig  `json:"approvals,omitempty"`
	Autonomous  AutonomousConfig `json:"autonomous,omitempty"`
	Receipts    ReceiptsConfig   `json:"receipts,omitempty"`
}

// AutonomousConfig is optional [autonomous] metadata (SPEC-045).
type AutonomousConfig struct {
	Preset            string `json:"preset,omitempty"`
	LoopThreshold     int    `json:"loop_threshold,omitempty"`
	LoopWindowSeconds int    `json:"loop_window_seconds,omitempty"`
	Baseline          bool   `json:"baseline,omitempty"`
}

// ReceiptsConfig is optional [receipts] retention metadata (SPEC-045).
type ReceiptsConfig struct {
	MaxLocalMB int `json:"max_local_mb,omitempty"`
	RetainDays int `json:"retain_days,omitempty"`
}

// ApprovalsConfig is non-policy metadata parsed from the optional
// [approvals] / [approvals.webhook] tables in rail.toml (SPEC-044). It is
// intentionally excluded from compiled policy bytes so policy hashes remain
// stable for identical rules.
type ApprovalsConfig struct {
	QR                    bool   `json:"qr,omitempty"`
	DesktopNotify         bool   `json:"desktop_notify,omitempty"`
	WebhookURL            string `json:"webhook_url,omitempty"`
	WebhookFormat         string `json:"webhook_format,omitempty"`
	WebhookSigningKeyFile string `json:"webhook_signing_key_file,omitempty"`
	WebhookCACert         string `json:"webhook_ca_cert,omitempty"`
}

// Op names mapped to SPEC-002 opcode bits.
var opBits = map[string]uint16{
	"read":               0x0002,
	"authorize_mutation": 0x0001,
	"escrow_release":     0x0004,
}

// OpNames lists the accepted op names in stable order.
func OpNames() []string { return []string{"read", "authorize_mutation", "escrow_release"} }

// OpMask converts op names to a bitmask; ok is false on any unknown name.
func OpMask(names []string) (uint16, bool) {
	var mask uint16
	for _, n := range names {
		bit, ok := opBits[n]
		if !ok {
			return 0, false
		}
		mask |= bit
	}
	return mask, true
}

// OpNameOf returns the canonical op name for a single-bit mask.
func OpNameOf(mask uint16) string {
	switch mask {
	case 0x0001:
		return "authorize_mutation"
	case 0x0002:
		return "read"
	case 0x0004:
		return "escrow_release"
	default:
		return ""
	}
}

// field presence bits.
const (
	pfPolicyEpoch = 1 << iota
	pfAuthorityEpoch
	pfMinPolicyEpoch
	pfLeaseTTL
	pfMaxEscrowTicks
	pfDefaultOps
)

const (
	rfResourceID = 1 << iota
	rfOps
	rfMaxAmount
	rfSpendLimit
	rfRateLimit
	rfEscrowThreshold
	rfRequireEscrow
	rfLabel
	rfAutoRelease
	rfMaxCalls
	rfMaxSpend
	rfWindowMs
	rfMaxRequest
	rfContentTypes
	rfDenyPatterns
)

type rawRule struct {
	resourceID      uint64
	ops             uint16
	maxAmount       int64
	spendLimit      int64
	rateLimit       uint64
	escrowThreshold int64
	requireEscrow   bool
	autoReleaseMs   uint64
	maxCalls        uint64
	maxSpendMicros  uint64
	windowMs        uint64
	maxRequestBytes uint64
	contentTypes    []string
	denyPatterns    []string
	label           string
	seen            uint32
	line, col       int
	idLine, idCol   int
	esLine, esCol   int
}

type rawPolicy struct {
	policyEpoch     uint64
	authorityEpoch  uint64
	minPolicyEpoch  uint64
	leaseTTL        uint64
	maxEscrowTicks  uint64
	defaultOps      uint16
	seen            uint32
	rules           []rawRule
	line, col       int
	minLine, minCol int
	approvals       ApprovalsConfig
	autonomous      AutonomousConfig
	receipts        ReceiptsConfig
}

// CompileTOML compiles a strict-subset TOML policy source.
func CompileTOML(src []byte) Result {
	if r, bad := precheck(src); bad {
		return r
	}
	p := &tomlParser{src: src}
	p.parse()
	if len(p.diags) > 0 {
		return diagResult(p.diags)
	}
	return compileRaw(p.raw)
}

// CompileJSON compiles a strict-subset JSON policy source.
func CompileJSON(src []byte) Result {
	if r, bad := precheck(src); bad {
		return r
	}
	p := &jsonParser{src: src, line: 1, col: 1}
	p.parse()
	if len(p.diags) > 0 {
		return diagResult(p.diags)
	}
	return compileRaw(p.raw)
}

// CompileAuto selects JSON for .json names or leading '{', TOML otherwise.
func CompileAuto(name string, src []byte) Result {
	trimmed := strings.TrimLeft(string(src), " \t\r\n")
	if strings.HasSuffix(strings.ToLower(name), ".json") || strings.HasPrefix(trimmed, "{") {
		return CompileJSON(src)
	}
	return CompileTOML(src)
}

func precheck(src []byte) (Result, bool) {
	if len(src) > MaxSourceBytes {
		return diagResult([]Diagnostic{{Line: 0, Column: 0, Code: CodeTooLarge, Message: "policy source exceeds 16777216 bytes"}}), true
	}
	if !utf8.Valid(src) {
		line, col := 1, 1
		for i := 0; i < len(src); {
			r, size := utf8.DecodeRune(src[i:])
			if r == utf8.RuneError && size == 1 {
				line, col = offsetLineCol(src, i)
				break
			}
			i += size
		}
		return diagResult([]Diagnostic{{Line: line, Column: col, Code: CodeSyntax, Message: "invalid UTF-8"}}), true
	}
	return Result{}, false
}

func offsetLineCol(src []byte, off int) (int, int) {
	line, col := 1, 1
	for i := 0; i < off && i < len(src); i++ {
		if src[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

func diagResult(diags []Diagnostic) Result {
	sort.SliceStable(diags, func(i, j int) bool {
		if diags[i].Line != diags[j].Line {
			return diags[i].Line < diags[j].Line
		}
		return diags[i].Column < diags[j].Column
	})
	return Result{Diagnostics: diags}
}

func compileRaw(raw rawPolicy) Result {
	var diags []Diagnostic
	add := func(line, col int, field, code, msg string) {
		diags = append(diags, Diagnostic{Line: line, Column: col, Field: field, Code: code, Message: msg})
	}
	// Required top-level fields.
	if raw.seen&pfPolicyEpoch == 0 {
		add(1, 1, "policy_epoch", CodeField, "missing required key")
	}
	if raw.seen&pfAuthorityEpoch == 0 {
		add(1, 1, "authority_epoch", CodeField, "missing required key")
	}
	if raw.seen&pfDefaultOps == 0 {
		add(1, 1, "default_allowed_ops", CodeField, "missing required key")
	}
	if raw.seen&pfMinPolicyEpoch == 0 {
		raw.minPolicyEpoch = raw.policyEpoch
	} else if raw.minPolicyEpoch > raw.policyEpoch {
		line, col := raw.minLine, raw.minCol
		if line == 0 {
			line, col = 1, 1
		}
		add(line, col, "min_policy_epoch", CodeRange, "min_policy_epoch exceeds policy_epoch")
	}
	// Per-rule required fields and cross-field bounds.
	for i := range raw.rules {
		r := &raw.rules[i]
		field := func(name string) string {
			return "rules[" + itoa(i) + "]." + name
		}
		if r.seen&rfResourceID == 0 {
			add(r.line, r.col, field("resource_id"), CodeField, "missing required key")
		}
		if r.seen&rfOps == 0 {
			add(r.line, r.col, field("ops"), CodeField, "missing required key")
		}
		if r.seen&rfMaxAmount == 0 {
			add(r.line, r.col, field("max_amount_minor"), CodeField, "missing required key")
		}
		if r.seen&rfSpendLimit == 0 {
			add(r.line, r.col, field("spend_limit_minor"), CodeField, "missing required key")
		}
		if r.seen&rfEscrowThreshold != 0 && r.escrowThreshold > r.maxAmount {
			add(r.esLine, r.esCol, field("escrow_threshold_minor"), CodeRange, "escrow_threshold_minor exceeds max_amount_minor")
		}
		if r.autoReleaseMs != 0 {
			if r.autoReleaseMs < 100 || r.autoReleaseMs > 86400000 {
				add(r.line, r.col, field("auto_release_after_ms"), CodeRange, "auto_release_after_ms must be 100..86400000")
			}
			if !r.requireEscrow && r.escrowThreshold == 0 {
				add(r.line, r.col, field("auto_release_after_ms"), CodeField, "auto_release_after_ms requires an escrow rule")
			}
		}
		if r.maxCalls == 0 && r.maxSpendMicros == 0 {
			if r.windowMs != 0 {
				add(r.line, r.col, field("window_ms"), CodeField, "window_ms requires a velocity threshold")
			}
		} else if r.windowMs < 1 || r.windowMs > 86400000 {
			add(r.line, r.col, field("window_ms"), CodeRange, "window_ms must be 1..86400000")
		}
		if r.seen&rfMaxRequest != 0 && (r.maxRequestBytes < 1 || r.maxRequestBytes > uint64(core.MaxStreamBodyBytes)) {
			add(r.line, r.col, field("max_request_bytes"), CodeRange, "max_request_bytes must be 1..16777216")
		}
		if r.seen&rfContentTypes != 0 {
			if len(r.contentTypes) < 1 || len(r.contentTypes) > core.MaxGuardContentTypes {
				add(r.line, r.col, field("allowed_content_types"), CodeRange, "allowed_content_types must have 1..4 entries")
			}
			total := 0
			for _, ct := range r.contentTypes {
				if len(ct) < 1 || len(ct) > 64 {
					add(r.line, r.col, field("allowed_content_types"), CodeRange, "content type must be 1..64 bytes")
					continue
				}
				for i := 0; i < len(ct); i++ {
					c := ct[i]
					if c < 0x21 || c > 0x7e || c == ',' || c == ';' {
						add(r.line, r.col, field("allowed_content_types"), CodeRange, "content type has invalid byte")
						break
					}
				}
				total += len(ct)
			}
			if len(r.contentTypes) > 0 {
				total += len(r.contentTypes) - 1
			}
			if total > core.MaxGuardContentTypeBytes {
				add(r.line, r.col, field("allowed_content_types"), CodeRange, "allowed_content_types exceeds 64 bytes")
			}
		}
		if r.seen&rfDenyPatterns != 0 {
			if len(r.denyPatterns) < 1 || len(r.denyPatterns) > core.MaxGuardPatterns {
				add(r.line, r.col, field("deny_body_patterns"), CodeRange, "deny_body_patterns must have 1..4 entries")
			}
			total := 0
			for _, pat := range r.denyPatterns {
				if len(pat) < 1 || len(pat) > core.MaxGuardPatternBytes {
					add(r.line, r.col, field("deny_body_patterns"), CodeRange, "deny pattern must be 1..32 bytes")
					continue
				}
				for i := 0; i < len(pat); i++ {
					c := pat[i]
					if c < 0x20 || c > 0x7e {
						add(r.line, r.col, field("deny_body_patterns"), CodeRange, "deny pattern has invalid byte")
						break
					}
				}
				total += len(pat)
			}
			if len(r.denyPatterns) > 0 {
				total += len(r.denyPatterns) - 1
			}
			if total > core.MaxGuardPatternsBytes {
				add(r.line, r.col, field("deny_body_patterns"), CodeRange, "deny_body_patterns exceeds 128 bytes")
			}
		}
	}
	if len(diags) > 0 {
		return diagResult(diags)
	}
	// Sort rules ascending by resource_id and reject duplicates.
	order := make([]int, len(raw.rules))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		return raw.rules[order[i]].resourceID < raw.rules[order[j]].resourceID
	})
	for i := 1; i < len(order); i++ {
		if raw.rules[order[i]].resourceID == raw.rules[order[i-1]].resourceID {
			r := &raw.rules[order[i]]
			line, col := r.idLine, r.idCol
			if line == 0 {
				line, col = r.line, r.col
			}
			add(line, col, "rules["+itoa(order[i])+"].resource_id", CodeDuplicateKey, "duplicate resource_id")
		}
	}
	if len(diags) > 0 {
		return diagResult(diags)
	}
	if len(order) > core.MaxPolicy2Rules {
		return diagResult([]Diagnostic{{Line: 1, Column: 1, Code: CodeTooManyRules, Message: "policy exceeds 100000 rules"}})
	}
	infos := make([]RuleInfo, len(order))
	var out []byte
	var berr *core.Error
	// Always compile to the canonical RAILPOL2 arena so `rail policy compile`
	// and `rail serve` emit identical policy hashes for one or many rules.
	rules2 := make([]core.PolicyRule2, len(order))
	for i, idx := range order {
		r := &raw.rules[idx]
		flags := uint16(0)
		if r.requireEscrow {
			flags |= core.PolicyRuleFlagRequireEscrow
		}
		rules2[i] = core.PolicyRule2{
			PolicyRule: core.PolicyRule{
				ResourceID:              r.resourceID,
				AllowedOps:              r.ops,
				Flags:                   flags,
				MaxAmountMinor:          r.maxAmount,
				SpendLimitMinor:         r.spendLimit,
				RateLimit:               r.rateLimit,
				EscrowThresholdMinor:    r.escrowThreshold,
				AutoReleaseAfterMs:      r.autoReleaseMs,
				MaxCallsPerWindow:       r.maxCalls,
				MaxSpendMicrosPerWindow: r.maxSpendMicros,
				WindowMs:                r.windowMs,
				MaxRequestBytes:         uint32(r.maxRequestBytes),
				AllowedContentTypes:     strings.Join(r.contentTypes, ","),
				DenyBodyPatterns:        strings.Join(r.denyPatterns, "\n"),
			},
		}
		infos[i] = RuleInfo{ResourceID: r.resourceID, Label: r.label}
	}
	out, berr = core.BuildPolicy2(raw.policyEpoch, raw.authorityEpoch, raw.minPolicyEpoch,
		raw.leaseTTL, raw.maxEscrowTicks, raw.defaultOps, rules2)
	if berr != nil {
		return diagResult([]Diagnostic{{Line: 1, Column: 1, Code: CodeRange, Message: "policy build rejected"}})
	}
	parsed, perr := core.ParsePolicy(out)
	if perr != nil {
		return diagResult([]Diagnostic{{Line: 1, Column: 1, Code: CodeRange, Message: "compiled policy failed validation"}})
	}
	return Result{
		Policy:     out,
		PolicyHash: core.PolicyHash(out),
		RuleCount:  parsed.RuleCount,
		Rules:      infos,
		Approvals:  raw.approvals,
		Autonomous: raw.autonomous,
		Receipts:   raw.receipts,
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		return "-" + itoa(-n)
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
