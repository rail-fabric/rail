// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	PolicyHeaderSize      = 64
	PolicyRuleSize        = 48
	MaxPolicyRules        = 64
	MaxPolicyBytes        = PolicyHeaderSize + PolicyRuleSize*MaxPolicyRules // 3136
	PolicyHardCapBytes    = 65536
	MaxWorkloads          = 16
	DefaultLeaseTTL       = 5000
	MaxLeaseTTL           = 3600000
	DefaultMaxEscrow      = 900000
	MaxMaxEscrow          = 86400000
	RenewMinInterval      = 2000
	DefaultRetention      = 86400000
	MaxRetryWindow        = 43200000
	DefaultIdemCapacity   = 4096
	DefaultEscrowCapacity = 4096
	MaxProofHashes        = 64
)

const policyPrefixStr = "RAIL-POLICY-V1"

var policyPrefix = []byte(policyPrefixStr)

type PolicyRule struct {
	ResourceID           uint64
	AllowedOps           uint16
	Flags                uint16
	MaxAmountMinor       int64
	SpendLimitMinor      int64
	RateLimit            uint64
	EscrowThresholdMinor int64
	// SPEC-025 extensions (RAILPOL2 v2 only; zero on RAILPOL1 arenas).
	AutoReleaseAfterMs      uint64
	MaxCallsPerWindow       uint64
	MaxSpendMicrosPerWindow uint64
	WindowMs                uint64
	// SPEC-027 egress guard extensions (RAILPOL2 v3 only).
	MaxRequestBytes     uint32
	AllowedContentTypes string // comma-separated media types
	DenyBodyPatterns    string // newline-separated printable substrings
}

const PolicyRuleFlagRequireEscrow = 0x0001

type CompiledPolicy struct {
	PolicyEpoch       uint64
	AuthorityEpoch    uint64
	MinPolicyEpoch    uint64
	LeaseTTL          uint64
	MaxEscrowTicks    uint64
	DefaultAllowedOps uint16
	RuleCount         int
	Rules             [MaxPolicyRules]PolicyRule
	// V2 is non-nil when the policy was parsed from a RAILPOL2 arena
	// (SPEC-007 §3.5). Rules2 holds up to MaxPolicy2Rules entries.
	V2   *CompiledPolicy2
	Hash [32]byte
}

// PolicyHash returns SHA-256("RAIL-POLICY-V1" || policy bytes), or the
// RAILPOL2 domain-separated hash for RAILPOL2 arenas.
func PolicyHash(b []byte) [32]byte {
	if len(b) >= 8 && string(b[0:8]) == "RAILPOL2" {
		return Policy2Hash(b)
	}
	var buf [len(policyPrefixStr) + MaxPolicyBytes]byte
	if len(b) <= MaxPolicyBytes {
		n := copy(buf[:], policyPrefix)
		n += copy(buf[n:], b)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	h.Write(policyPrefix)
	h.Write(b)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ParsePolicy strictly validates canonical compiled policy bytes.
func ParsePolicy(b []byte) (*CompiledPolicy, *Error) {
	if len(b) >= 8 && string(b[0:8]) == "RAILPOL2" {
		p2, err := ParsePolicy2(b)
		if err != nil {
			return nil, err
		}
		cp := &CompiledPolicy{
			PolicyEpoch:       p2.PolicyEpoch,
			AuthorityEpoch:    p2.AuthorityEpoch,
			MinPolicyEpoch:    p2.MinPolicyEpoch,
			LeaseTTL:          p2.LeaseTTL,
			MaxEscrowTicks:    p2.MaxEscrowTicks,
			DefaultAllowedOps: p2.DefaultAllowedOps,
			RuleCount:         p2.RuleCount,
			V2:                p2,
			Hash:              p2.Hash,
		}
		// Populate the fixed RAILPOL1 view for the first 64 rules so callers
		// that inspect Rules still see the same rule fields.
		limit := p2.RuleCount
		if limit > MaxPolicyRules {
			limit = MaxPolicyRules
		}
		for i := 0; i < limit; i++ {
			cp.Rules[i] = p2.Rules[i].PolicyRule
		}
		return cp, nil
	}
	if len(b) > PolicyHardCapBytes {
		return nil, errCode(ErrResourceExhausted, "policy exceeds 64 KiB cap")
	}
	if len(b) > MaxPolicyBytes {
		return nil, errCode(ErrResourceExhausted, "policy exceeds 3136-byte maximum")
	}
	if len(b) < PolicyHeaderSize {
		return nil, errCode(ErrMalformed, "policy shorter than header")
	}
	if [8]byte(b[0:8]) != [8]byte{'R', 'A', 'I', 'L', 'P', 'O', 'L', '1'} {
		return nil, errCode(ErrMalformed, "policy magic")
	}
	if b[8] != 1 {
		return nil, errCode(ErrMalformed, "policy version")
	}
	if b[9] != 1 {
		return nil, errCode(ErrMalformed, "policy kind")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 {
		return nil, errCode(ErrMalformed, "policy flags")
	}
	ruleCount := int(binary.LittleEndian.Uint16(b[12:14]))
	if ruleCount > MaxPolicyRules {
		return nil, errCode(ErrMalformed, "policy rule count")
	}
	if binary.LittleEndian.Uint16(b[14:16]) != PolicyHeaderSize {
		return nil, errCode(ErrMalformed, "policy header bytes")
	}
	if len(b) != PolicyHeaderSize+PolicyRuleSize*ruleCount {
		return nil, errCode(ErrMalformed, "policy length mismatch")
	}
	p := &CompiledPolicy{
		PolicyEpoch:       binary.LittleEndian.Uint64(b[16:24]),
		AuthorityEpoch:    binary.LittleEndian.Uint64(b[24:32]),
		MinPolicyEpoch:    binary.LittleEndian.Uint64(b[32:40]),
		LeaseTTL:          binary.LittleEndian.Uint64(b[40:48]),
		MaxEscrowTicks:    binary.LittleEndian.Uint64(b[48:56]),
		DefaultAllowedOps: binary.LittleEndian.Uint16(b[56:58]),
		RuleCount:         ruleCount,
	}
	if p.PolicyEpoch == 0 || p.AuthorityEpoch == 0 {
		return nil, errCode(ErrMalformed, "policy epoch zero")
	}
	if p.MinPolicyEpoch > p.PolicyEpoch {
		return nil, errCode(ErrMalformed, "min policy epoch greater than policy epoch")
	}
	if p.LeaseTTL < 1 || p.LeaseTTL > MaxLeaseTTL {
		return nil, errCode(ErrMalformed, "lease ttl out of range")
	}
	if p.MaxEscrowTicks < 1 || p.MaxEscrowTicks > MaxMaxEscrow {
		return nil, errCode(ErrMalformed, "max escrow ticks out of range")
	}
	if p.DefaultAllowedOps&^0x0007 != 0 {
		return nil, errCode(ErrMalformed, "default allowed ops bits")
	}
	for _, c := range b[58:64] {
		if c != 0 {
			return nil, errCode(ErrMalformed, "policy reserved nonzero")
		}
	}
	var prev uint64
	for i := 0; i < ruleCount; i++ {
		off := PolicyHeaderSize + i*PolicyRuleSize
		rb := b[off : off+PolicyRuleSize]
		r := PolicyRule{
			ResourceID:           binary.LittleEndian.Uint64(rb[0:8]),
			AllowedOps:           binary.LittleEndian.Uint16(rb[8:10]),
			Flags:                binary.LittleEndian.Uint16(rb[10:12]),
			MaxAmountMinor:       int64(binary.LittleEndian.Uint64(rb[12:20])),
			SpendLimitMinor:      int64(binary.LittleEndian.Uint64(rb[20:28])),
			RateLimit:            binary.LittleEndian.Uint64(rb[28:36]),
			EscrowThresholdMinor: int64(binary.LittleEndian.Uint64(rb[36:44])),
		}
		if r.ResourceID == 0 {
			return nil, errCode(ErrMalformed, "rule resource id zero")
		}
		if r.AllowedOps&^0x0007 != 0 {
			return nil, errCode(ErrMalformed, "rule allowed ops bits")
		}
		if r.Flags&^PolicyRuleFlagRequireEscrow != 0 {
			return nil, errCode(ErrMalformed, "rule flags")
		}
		if r.MaxAmountMinor < 0 || r.SpendLimitMinor < 0 || r.EscrowThresholdMinor < 0 || r.EscrowThresholdMinor > r.MaxAmountMinor {
			return nil, errCode(ErrMalformed, "rule amount bounds")
		}
		if binary.LittleEndian.Uint32(rb[44:48]) != 0 {
			return nil, errCode(ErrMalformed, "rule reserved nonzero")
		}
		if r.AutoReleaseAfterMs != 0 || r.MaxCallsPerWindow != 0 || r.MaxSpendMicrosPerWindow != 0 || r.WindowMs != 0 ||
			r.MaxRequestBytes != 0 || r.AllowedContentTypes != "" || r.DenyBodyPatterns != "" {
			return nil, errCode(ErrMalformed, "rule extended fields on RAILPOL1")
		}
		if i > 0 && r.ResourceID <= prev {
			return nil, errCode(ErrMalformed, "rules not strictly ascending")
		}
		prev = r.ResourceID
		p.Rules[i] = r
	}
	p.Hash = PolicyHash(b)
	return p, nil
}

// BuildPolicy constructs canonical compiled policy bytes. Off-path helper.
func BuildPolicy(policyEpoch, authorityEpoch, minPolicyEpoch, leaseTTL, maxEscrowTicks uint64, defaultAllowedOps uint16, rules []PolicyRule) ([]byte, *Error) {
	if len(rules) > MaxPolicyRules {
		return nil, errCode(ErrMalformed, "too many rules")
	}
	if leaseTTL == 0 {
		leaseTTL = DefaultLeaseTTL
	}
	if maxEscrowTicks == 0 {
		maxEscrowTicks = DefaultMaxEscrow
	}
	out := make([]byte, PolicyHeaderSize+PolicyRuleSize*len(rules))
	copy(out[0:8], []byte("RAILPOL1"))
	out[8] = 1
	out[9] = 1
	binary.LittleEndian.PutUint16(out[12:14], uint16(len(rules)))
	binary.LittleEndian.PutUint16(out[14:16], PolicyHeaderSize)
	binary.LittleEndian.PutUint64(out[16:24], policyEpoch)
	binary.LittleEndian.PutUint64(out[24:32], authorityEpoch)
	binary.LittleEndian.PutUint64(out[32:40], minPolicyEpoch)
	binary.LittleEndian.PutUint64(out[40:48], leaseTTL)
	binary.LittleEndian.PutUint64(out[48:56], maxEscrowTicks)
	binary.LittleEndian.PutUint16(out[56:58], defaultAllowedOps)
	for i, r := range rules {
		if r.AutoReleaseAfterMs != 0 || r.MaxCallsPerWindow != 0 || r.MaxSpendMicrosPerWindow != 0 || r.WindowMs != 0 ||
			r.MaxRequestBytes != 0 || r.AllowedContentTypes != "" || r.DenyBodyPatterns != "" {
			return nil, errCode(ErrMalformed, "RAILPOL1 cannot encode extended rule fields")
		}
		off := PolicyHeaderSize + i*PolicyRuleSize
		rb := out[off : off+PolicyRuleSize]
		binary.LittleEndian.PutUint64(rb[0:8], r.ResourceID)
		binary.LittleEndian.PutUint16(rb[8:10], r.AllowedOps)
		binary.LittleEndian.PutUint16(rb[10:12], r.Flags)
		binary.LittleEndian.PutUint64(rb[12:20], uint64(r.MaxAmountMinor))
		binary.LittleEndian.PutUint64(rb[20:28], uint64(r.SpendLimitMinor))
		binary.LittleEndian.PutUint64(rb[28:36], r.RateLimit)
		binary.LittleEndian.PutUint64(rb[36:44], uint64(r.EscrowThresholdMinor))
	}
	return out, nil
}

type SnapshotRule struct {
	PolicyRule
	SpentMinor int64
	RateUsed   uint64
}

type WorkloadState struct {
	WorkloadID   [16]byte
	LastSequence uint64
}

// Snapshot is immutable once published. Readers never lock and never mutate it.
type Snapshot struct {
	PolicyEpoch       uint64
	AuthorityEpoch    uint64
	MinPolicyEpoch    uint64
	CurrentTick       uint64
	LeaseExpiresTick  uint64
	LeaseTTL          uint64
	MaxEscrowTicks    uint64
	DefaultAllowedOps uint16
	RuleCount         int
	Rules             [MaxPolicyRules]SnapshotRule
	// Rules2 is the immutable RAILPOL2 table when the snapshot was built from
	// a RAILPOL2 policy; Rules is then unused (SPEC-007 §3.5).
	Rules2        *Policy2Table
	WorkloadCount int
	Workloads     [MaxWorkloads]WorkloadState
	PolicyHash    [32]byte
}

// NewSnapshot builds the initial immutable snapshot for a compiled policy.
func NewSnapshot(p *CompiledPolicy, currentTick uint64) *Snapshot {
	s := &Snapshot{
		PolicyEpoch:       p.PolicyEpoch,
		AuthorityEpoch:    p.AuthorityEpoch,
		MinPolicyEpoch:    p.MinPolicyEpoch,
		CurrentTick:       currentTick,
		LeaseExpiresTick:  currentTick + p.LeaseTTL,
		LeaseTTL:          p.LeaseTTL,
		MaxEscrowTicks:    p.MaxEscrowTicks,
		DefaultAllowedOps: p.DefaultAllowedOps,
		RuleCount:         p.RuleCount,
		PolicyHash:        p.Hash,
	}
	if p.V2 != nil {
		s.Rules2 = &Policy2Table{Rules: p.V2.Rules, Usage: map[uint64]Policy2Usage{}, Hash: p.V2.Hash}
		return s
	}
	for i := 0; i < p.RuleCount; i++ {
		s.Rules[i].PolicyRule = p.Rules[i]
	}
	return s
}

func (s *Snapshot) findRule(resourceID uint64) int {
	// Rules are sorted strictly ascending by resource_id.
	lo, hi := 0, s.RuleCount-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		id := s.Rules[mid].ResourceID
		if id == resourceID {
			return mid
		}
		if id < resourceID {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

// lookupRule returns the effective rule and accounting state for resourceID
// without allocating.
func (s *Snapshot) lookupRule(resourceID uint64) (rule PolicyRule, spent int64, rateUsed uint64, ok bool) {
	if s.Rules2 != nil {
		idx := lookupRule2(s.Rules2.Rules, resourceID)
		if idx < 0 {
			return PolicyRule{}, 0, 0, false
		}
		u := s.Rules2.Usage[resourceID]
		return s.Rules2.Rules[idx].PolicyRule, u.SpentMinor, u.RateUsed, true
	}
	idx := s.findRule(resourceID)
	if idx < 0 {
		return PolicyRule{}, 0, 0, false
	}
	return s.Rules[idx].PolicyRule, s.Rules[idx].SpentMinor, s.Rules[idx].RateUsed, true
}

func (s *Snapshot) findWorkload(workloadID [16]byte) int {
	for i := 0; i < s.WorkloadCount; i++ {
		if s.Workloads[i].WorkloadID == workloadID {
			return i
		}
	}
	return -1
}
