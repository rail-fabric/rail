// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

// SPEC-007 §3.5 RAILPOL2 indexed policy arena.
const (
	Policy2HeaderSize = 96
	Policy2IndexSize  = 16
	Policy2RuleSize   = 80
	// Policy2ExtRuleSize is the RAILPOL2 v2 rule size carrying SPEC-025
	// autonomous-escrow and sliding-window velocity fields.
	Policy2ExtRuleSize = 128
	// Policy2GuardRuleSize is the RAILPOL2 v3 rule size carrying SPEC-027
	// egress guard fields.
	Policy2GuardRuleSize     = 320
	MaxPolicy2Rules          = 100000
	Policy2MaxPathBytes      = 28
	MaxGuardContentTypes     = 4
	MaxGuardContentTypeBytes = 64
	MaxGuardPatterns         = 4
	MaxGuardPatternBytes     = 32
	MaxGuardPatternsBytes    = 128
	Policy2HardCapBytes      = Policy2HeaderSize + MaxPolicy2Rules*(Policy2IndexSize+Policy2RuleSize)
	Policy2ExtHardCapBytes   = Policy2HeaderSize + MaxPolicy2Rules*(Policy2IndexSize+Policy2ExtRuleSize)
	Policy2GuardHardCapBytes = Policy2HeaderSize + MaxPolicy2Rules*(Policy2IndexSize+Policy2GuardRuleSize)
	policy2PrefixStr         = "RAIL-POLICY-V2"
)

var policy2Prefix = []byte(policy2PrefixStr)

// Policy2IndexEntry is one sorted (resource_id, rule_offset) index record.
type Policy2IndexEntry struct {
	ResourceID uint64
	Offset     uint32
	Length     uint32
}

// PolicyRule2 extends PolicyRule with destination constraints (SPEC-007 §3.5,
// §3.11). Zero constraint values mean unconstrained.
type PolicyRule2 struct {
	PolicyRule
	AllowedMethods uint32
	MaxBodyBytes   uint32
	PathPrefix     string
}

// CompiledPolicy2 is the parsed RAILPOL2 arena. Rules is sorted strictly
// ascending by ResourceID and is immutable after publication.
type CompiledPolicy2 struct {
	PolicyEpoch       uint64
	AuthorityEpoch    uint64
	MinPolicyEpoch    uint64
	LeaseTTL          uint64
	MaxEscrowTicks    uint64
	DefaultAllowedOps uint16
	RuleCount         int
	Rules             []PolicyRule2
	Index             []Policy2IndexEntry
	Hash              [32]byte
}

// Policy2Usage is the mutable per-resource accounting state. Snapshots hold
// immutable copy-on-write maps so Decide stays lock-free and allocation-free.
type Policy2Usage struct {
	SpentMinor int64
	RateUsed   uint64
}

// Policy2Table is the immutable rule set plus usage overlay published in a
// Snapshot.
type Policy2Table struct {
	Rules []PolicyRule2
	Usage map[uint64]Policy2Usage
	Hash  [32]byte
}

// Policy2Hash returns SHA-256("RAIL-POLICY-V2" || policy bytes).
func Policy2Hash(b []byte) [32]byte {
	h := sha256.New()
	h.Write(policy2Prefix)
	h.Write(b)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func parseFixedASCII(b []byte, detail string) (string, *Error) {
	end := 0
	for end < len(b) && b[end] != 0 {
		end++
	}
	for _, c := range b[end:] {
		if c != 0 {
			return "", errCode(ErrMalformed, detail+" padding")
		}
	}
	for i := 0; i < end; i++ {
		if (b[i] < 0x20 && b[i] != '\n') || b[i] > 0x7e {
			return "", errCode(ErrMalformed, detail+" byte")
		}
	}
	return string(b[:end]), nil
}

func validateGuardRule(r *PolicyRule) *Error {
	if r.MaxRequestBytes > uint32(MaxStreamBodyBytes) {
		return errCode(ErrMalformed, "max_request_bytes out of range")
	}
	if r.AllowedContentTypes != "" {
		if len(r.AllowedContentTypes) > MaxGuardContentTypeBytes {
			return errCode(ErrMalformed, "allowed_content_types too long")
		}
		parts := strings.Split(r.AllowedContentTypes, ",")
		if len(parts) == 0 || len(parts) > MaxGuardContentTypes {
			return errCode(ErrMalformed, "allowed_content_types count")
		}
		for _, p := range parts {
			if len(p) == 0 || len(p) > MaxGuardContentTypeBytes {
				return errCode(ErrMalformed, "allowed_content_types entry")
			}
			for i := 0; i < len(p); i++ {
				c := p[i]
				if c < 0x21 || c > 0x7e || c == ',' || c == ';' {
					return errCode(ErrMalformed, "allowed_content_types byte")
				}
			}
		}
	}
	if r.DenyBodyPatterns != "" {
		if len(r.DenyBodyPatterns) > MaxGuardPatternsBytes {
			return errCode(ErrMalformed, "deny_body_patterns too long")
		}
		parts := strings.Split(r.DenyBodyPatterns, "\n")
		if len(parts) == 0 || len(parts) > MaxGuardPatterns {
			return errCode(ErrMalformed, "deny_body_patterns count")
		}
		for _, p := range parts {
			if len(p) == 0 || len(p) > MaxGuardPatternBytes {
				return errCode(ErrMalformed, "deny_body_patterns entry")
			}
			for i := 0; i < len(p); i++ {
				c := p[i]
				if c < 0x20 || c > 0x7e {
					return errCode(ErrMalformed, "deny_body_patterns byte")
				}
			}
		}
	}
	return nil
}

func validatePolicyExtendedRule(r *PolicyRule) *Error {
	if r.AutoReleaseAfterMs != 0 {
		if r.AutoReleaseAfterMs < 100 || r.AutoReleaseAfterMs > 86400000 {
			return errCode(ErrMalformed, "auto_release_after_ms out of range")
		}
		if r.Flags&PolicyRuleFlagRequireEscrow == 0 && r.EscrowThresholdMinor == 0 {
			return errCode(ErrMalformed, "auto_release_after_ms requires an escrow rule")
		}
	}
	if r.MaxCallsPerWindow == 0 && r.MaxSpendMicrosPerWindow == 0 {
		if r.WindowMs != 0 {
			return errCode(ErrMalformed, "window_ms without velocity threshold")
		}
	} else if r.WindowMs < 1 || r.WindowMs > 86400000 {
		return errCode(ErrMalformed, "window_ms out of range")
	}
	return nil
}

// ParsePolicy2 strictly validates a RAILPOL2 arena (version 1 or the
// backward-compatible version 2 extension carrying SPEC-025 rule fields).
func ParsePolicy2(b []byte) (*CompiledPolicy2, *Error) {
	if len(b) > Policy2ExtHardCapBytes {
		return nil, errCode(ErrResourceExhausted, "policy exceeds RAILPOL2 cap")
	}
	if len(b) < Policy2HeaderSize {
		return nil, errCode(ErrMalformed, "RAILPOL2 shorter than header")
	}
	if string(b[0:8]) != "RAILPOL2" {
		return nil, errCode(ErrMalformed, "RAILPOL2 magic")
	}
	version := b[8]
	if (version != 1 && version != 2 && version != 3) || b[9] != 1 {
		return nil, errCode(ErrMalformed, "RAILPOL2 version or kind")
	}
	ruleSize := Policy2RuleSize
	hardCap := Policy2HardCapBytes
	if version == 2 {
		ruleSize = Policy2ExtRuleSize
		hardCap = Policy2ExtHardCapBytes
	} else if version == 3 {
		ruleSize = Policy2GuardRuleSize
		hardCap = Policy2GuardHardCapBytes
	}
	if len(b) > hardCap {
		return nil, errCode(ErrResourceExhausted, "policy exceeds RAILPOL2 cap")
	}
	if binary.LittleEndian.Uint16(b[10:12]) != 0 || binary.LittleEndian.Uint16(b[66:68]) != 0 {
		return nil, errCode(ErrMalformed, "RAILPOL2 flags")
	}
	ruleCount := binary.LittleEndian.Uint32(b[12:16])
	if ruleCount == 0 || ruleCount > MaxPolicy2Rules {
		return nil, errCode(ErrMalformed, "RAILPOL2 rule count")
	}
	indexOff := binary.LittleEndian.Uint32(b[16:20])
	rulesOff := binary.LittleEndian.Uint32(b[20:24])
	total := binary.LittleEndian.Uint32(b[68:72])
	if int(total) != len(b) {
		return nil, errCode(ErrMalformed, "RAILPOL2 total length")
	}
	wantIndex := Policy2HeaderSize
	wantRules := wantIndex + int(ruleCount)*Policy2IndexSize
	if int(indexOff) != wantIndex || int(rulesOff) != wantRules ||
		len(b) != wantRules+int(ruleCount)*ruleSize {
		return nil, errCode(ErrMalformed, "RAILPOL2 section offsets")
	}
	for _, c := range b[72:96] {
		if c != 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 reserved nonzero")
		}
	}
	p := &CompiledPolicy2{
		PolicyEpoch:       binary.LittleEndian.Uint64(b[24:32]),
		AuthorityEpoch:    binary.LittleEndian.Uint64(b[32:40]),
		MinPolicyEpoch:    binary.LittleEndian.Uint64(b[40:48]),
		LeaseTTL:          binary.LittleEndian.Uint64(b[48:56]),
		MaxEscrowTicks:    binary.LittleEndian.Uint64(b[56:64]),
		DefaultAllowedOps: binary.LittleEndian.Uint16(b[64:66]),
		RuleCount:         int(ruleCount),
	}
	if p.PolicyEpoch == 0 || p.AuthorityEpoch == 0 {
		return nil, errCode(ErrMalformed, "RAILPOL2 epoch zero")
	}
	if p.MinPolicyEpoch > p.PolicyEpoch {
		return nil, errCode(ErrMalformed, "RAILPOL2 min policy epoch")
	}
	if p.LeaseTTL < 1 || p.LeaseTTL > MaxLeaseTTL {
		return nil, errCode(ErrMalformed, "RAILPOL2 lease ttl")
	}
	if p.MaxEscrowTicks < 1 || p.MaxEscrowTicks > MaxMaxEscrow {
		return nil, errCode(ErrMalformed, "RAILPOL2 max escrow")
	}
	if p.DefaultAllowedOps&^0x0007 != 0 {
		return nil, errCode(ErrMalformed, "RAILPOL2 default ops bits")
	}
	p.Rules = make([]PolicyRule2, p.RuleCount)
	p.Index = make([]Policy2IndexEntry, p.RuleCount)
	var prev uint64
	for i := 0; i < p.RuleCount; i++ {
		ioff := wantIndex + i*Policy2IndexSize
		ib := b[ioff : ioff+Policy2IndexSize]
		idx := Policy2IndexEntry{
			ResourceID: binary.LittleEndian.Uint64(ib[0:8]),
			Offset:     binary.LittleEndian.Uint32(ib[8:12]),
			Length:     binary.LittleEndian.Uint32(ib[12:16]),
		}
		ro := wantRules + i*ruleSize
		if int(idx.Offset) != ro || idx.Length != uint32(ruleSize) {
			return nil, errCode(ErrMalformed, "RAILPOL2 index entry")
		}
		if i > 0 && idx.ResourceID <= prev {
			return nil, errCode(ErrMalformed, "RAILPOL2 index not ascending")
		}
		rb := b[ro : ro+ruleSize]
		r := PolicyRule2{
			PolicyRule: PolicyRule{
				ResourceID:           binary.LittleEndian.Uint64(rb[0:8]),
				AllowedOps:           binary.LittleEndian.Uint16(rb[8:10]),
				Flags:                binary.LittleEndian.Uint16(rb[10:12]),
				MaxAmountMinor:       int64(binary.LittleEndian.Uint64(rb[12:20])),
				SpendLimitMinor:      int64(binary.LittleEndian.Uint64(rb[20:28])),
				RateLimit:            binary.LittleEndian.Uint64(rb[28:36]),
				EscrowThresholdMinor: int64(binary.LittleEndian.Uint64(rb[36:44])),
			},
			AllowedMethods: binary.LittleEndian.Uint32(rb[44:48]),
			MaxBodyBytes:   binary.LittleEndian.Uint32(rb[48:52]),
		}
		if r.ResourceID != idx.ResourceID || r.ResourceID == 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule resource id")
		}
		if r.AllowedOps&^0x0007 != 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule ops bits")
		}
		if r.Flags&^PolicyRuleFlagRequireEscrow != 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule flags")
		}
		if r.MaxAmountMinor < 0 || r.SpendLimitMinor < 0 || r.EscrowThresholdMinor < 0 || r.EscrowThresholdMinor > r.MaxAmountMinor {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule amounts")
		}
		if r.AllowedMethods&^uint32(0x3e) != 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule methods")
		}
		if r.MaxBodyBytes > MaxStreamBodyBytes {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule body bound")
		}
		pathBytes := rb[52:80]
		end := 0
		for end < len(pathBytes) && pathBytes[end] != 0 {
			end++
		}
		for _, c := range pathBytes[end:] {
			if c != 0 {
				return nil, errCode(ErrMalformed, "RAILPOL2 path padding")
			}
		}
		path := string(pathBytes[:end])
		if len(path) > 0 {
			if path[0] != '/' {
				return nil, errCode(ErrMalformed, "RAILPOL2 path prefix")
			}
			for j := 0; j < len(path); j++ {
				c := path[j]
				if c < 0x21 || c > 0x7e || c == '#' || c == '\\' || c == '%' {
					return nil, errCode(ErrMalformed, "RAILPOL2 path byte")
				}
			}
			if strings.Contains(path, "..") {
				return nil, errCode(ErrMalformed, "RAILPOL2 path segment")
			}
		}
		r.PathPrefix = path
		if version >= 2 {
			r.AutoReleaseAfterMs = binary.LittleEndian.Uint64(rb[80:88])
			r.MaxCallsPerWindow = binary.LittleEndian.Uint64(rb[88:96])
			r.MaxSpendMicrosPerWindow = binary.LittleEndian.Uint64(rb[96:104])
			r.WindowMs = binary.LittleEndian.Uint64(rb[104:112])
			if version == 2 {
				for _, c := range rb[112:128] {
					if c != 0 {
						return nil, errCode(ErrMalformed, "RAILPOL2 extended reserved nonzero")
					}
				}
			}
		}
		if version == 3 {
			r.MaxRequestBytes = binary.LittleEndian.Uint32(rb[112:116])
			ct, cerr := parseFixedASCII(rb[116:180], "RAILPOL2 allowed_content_types")
			if cerr != nil {
				return nil, cerr
			}
			r.AllowedContentTypes = ct
			dp, derr := parseFixedASCII(rb[180:308], "RAILPOL2 deny_body_patterns")
			if derr != nil {
				return nil, derr
			}
			r.DenyBodyPatterns = dp
			for _, c := range rb[308:320] {
				if c != 0 {
					return nil, errCode(ErrMalformed, "RAILPOL2 guard reserved nonzero")
				}
			}
			if gerr := validateGuardRule(&r.PolicyRule); gerr != nil {
				return nil, gerr
			}
		}
		if verr := validatePolicyExtendedRule(&r.PolicyRule); verr != nil {
			return nil, verr
		}
		p.Index[i] = idx
		p.Rules[i] = r
		prev = r.ResourceID
	}
	velCount := 0
	for i := range p.Rules {
		if p.Rules[i].MaxCallsPerWindow > 0 || p.Rules[i].MaxSpendMicrosPerWindow > 0 {
			velCount++
		}
	}
	if velCount > VelocityMaxSlots {
		return nil, errCode(ErrMalformed, "RAILPOL2 velocity rule count")
	}
	p.Hash = Policy2Hash(b)
	return p, nil
}

// BuildPolicy2 constructs canonical RAILPOL2 bytes from sorted rules.
func BuildPolicy2(policyEpoch, authorityEpoch, minPolicyEpoch, leaseTTL, maxEscrowTicks uint64, defaultAllowedOps uint16, rules []PolicyRule2) ([]byte, *Error) {
	if len(rules) == 0 || len(rules) > MaxPolicy2Rules {
		return nil, errCode(ErrMalformed, "RAILPOL2 rule count")
	}
	if leaseTTL == 0 {
		leaseTTL = DefaultLeaseTTL
	}
	if maxEscrowTicks == 0 {
		maxEscrowTicks = DefaultMaxEscrow
	}
	if len(rules) == 1 {
		if rules[0].ResourceID == 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule resource id")
		}
	}
	for i, r := range rules {
		if r.ResourceID == 0 || (i > 0 && r.ResourceID <= rules[i-1].ResourceID) {
			return nil, errCode(ErrMalformed, "RAILPOL2 rules not strictly ascending")
		}
		if r.AllowedOps&^0x0007 != 0 || r.Flags&^PolicyRuleFlagRequireEscrow != 0 {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule flags")
		}
		if r.MaxAmountMinor < 0 || r.SpendLimitMinor < 0 || r.EscrowThresholdMinor < 0 || r.EscrowThresholdMinor > r.MaxAmountMinor {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule amounts")
		}
		if r.AllowedMethods&^uint32(0x3e) != 0 || r.MaxBodyBytes > MaxStreamBodyBytes {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule constraints")
		}
		if len(r.PathPrefix) > Policy2MaxPathBytes || (len(r.PathPrefix) > 0 && r.PathPrefix[0] != '/') {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule path")
		}
		for j := 0; j < len(r.PathPrefix); j++ {
			c := r.PathPrefix[j]
			if c < 0x21 || c > 0x7e || c == '#' || c == '\\' || c == '%' {
				return nil, errCode(ErrMalformed, "RAILPOL2 rule path byte")
			}
		}
		if strings.Contains(r.PathPrefix, "..") {
			return nil, errCode(ErrMalformed, "RAILPOL2 rule path segment")
		}
		if verr := validatePolicyExtendedRule(&r.PolicyRule); verr != nil {
			return nil, verr
		}
	}
	velCount := 0
	for i := range rules {
		if rules[i].MaxCallsPerWindow > 0 || rules[i].MaxSpendMicrosPerWindow > 0 {
			velCount++
		}
	}
	if velCount > VelocityMaxSlots {
		return nil, errCode(ErrMalformed, "RAILPOL2 velocity rule count")
	}
	ext := false
	guard := false
	for i := range rules {
		if verr := validateGuardRule(&rules[i].PolicyRule); verr != nil {
			return nil, verr
		}
		if rules[i].MaxRequestBytes != 0 || rules[i].AllowedContentTypes != "" || rules[i].DenyBodyPatterns != "" {
			guard = true
		}
		if rules[i].AutoReleaseAfterMs != 0 || rules[i].MaxCallsPerWindow != 0 ||
			rules[i].MaxSpendMicrosPerWindow != 0 || rules[i].WindowMs != 0 {
			ext = true
		}
	}
	ruleSize := Policy2RuleSize
	version := byte(1)
	if guard {
		ruleSize = Policy2GuardRuleSize
		version = 3
	} else if ext {
		ruleSize = Policy2ExtRuleSize
		version = 2
	}
	total := Policy2HeaderSize + len(rules)*(Policy2IndexSize+ruleSize)
	out := make([]byte, total)
	copy(out[0:8], "RAILPOL2")
	out[8] = version
	out[9] = 1
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(rules)))
	binary.LittleEndian.PutUint32(out[16:20], Policy2HeaderSize)
	binary.LittleEndian.PutUint32(out[20:24], uint32(Policy2HeaderSize+len(rules)*Policy2IndexSize))
	binary.LittleEndian.PutUint64(out[24:32], policyEpoch)
	binary.LittleEndian.PutUint64(out[32:40], authorityEpoch)
	binary.LittleEndian.PutUint64(out[40:48], minPolicyEpoch)
	binary.LittleEndian.PutUint64(out[48:56], leaseTTL)
	binary.LittleEndian.PutUint64(out[56:64], maxEscrowTicks)
	binary.LittleEndian.PutUint16(out[64:66], defaultAllowedOps)
	binary.LittleEndian.PutUint32(out[68:72], uint32(total))
	rulesOff := Policy2HeaderSize + len(rules)*Policy2IndexSize
	for i, r := range rules {
		ioff := Policy2HeaderSize + i*Policy2IndexSize
		ib := out[ioff : ioff+Policy2IndexSize]
		binary.LittleEndian.PutUint64(ib[0:8], r.ResourceID)
		binary.LittleEndian.PutUint32(ib[8:12], uint32(rulesOff+i*ruleSize))
		binary.LittleEndian.PutUint32(ib[12:16], uint32(ruleSize))
		rb := out[rulesOff+i*ruleSize : rulesOff+(i+1)*ruleSize]
		binary.LittleEndian.PutUint64(rb[0:8], r.ResourceID)
		binary.LittleEndian.PutUint16(rb[8:10], r.AllowedOps)
		binary.LittleEndian.PutUint16(rb[10:12], r.Flags)
		binary.LittleEndian.PutUint64(rb[12:20], uint64(r.MaxAmountMinor))
		binary.LittleEndian.PutUint64(rb[20:28], uint64(r.SpendLimitMinor))
		binary.LittleEndian.PutUint64(rb[28:36], r.RateLimit)
		binary.LittleEndian.PutUint64(rb[36:44], uint64(r.EscrowThresholdMinor))
		binary.LittleEndian.PutUint32(rb[44:48], r.AllowedMethods)
		binary.LittleEndian.PutUint32(rb[48:52], r.MaxBodyBytes)
		copy(rb[52:80], r.PathPrefix)
		if version >= 2 {
			binary.LittleEndian.PutUint64(rb[80:88], r.AutoReleaseAfterMs)
			binary.LittleEndian.PutUint64(rb[88:96], r.MaxCallsPerWindow)
			binary.LittleEndian.PutUint64(rb[96:104], r.MaxSpendMicrosPerWindow)
			binary.LittleEndian.PutUint64(rb[104:112], r.WindowMs)
		}
		if version == 3 {
			binary.LittleEndian.PutUint32(rb[112:116], r.MaxRequestBytes)
			copy(rb[116:180], r.AllowedContentTypes)
			copy(rb[180:308], r.DenyBodyPatterns)
		}
	}
	return out, nil
}

func lookupRule2(rules []PolicyRule2, resourceID uint64) int {
	lo, hi := 0, len(rules)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		id := rules[mid].ResourceID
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

// CheckRuleConstraints evaluates destination constraints for a RAILPOL2 rule
// without allocating. It returns ReasonOK or ReasonCapabilityDenied.
func CheckRuleConstraints(snap *Snapshot, resourceID uint64, method uint8, path string, bodyLen int) ReasonCode {
	if snap == nil || snap.Rules2 == nil {
		return ReasonOK
	}
	idx := lookupRule2(snap.Rules2.Rules, resourceID)
	if idx < 0 {
		return ReasonResourceNotAllowed
	}
	r := &snap.Rules2.Rules[idx]
	if r.AllowedMethods != 0 {
		if method < 1 || method > 5 || r.AllowedMethods&(1<<method) == 0 {
			return ReasonCapabilityDenied
		}
	}
	if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
		return ReasonCapabilityDenied
	}
	if r.MaxBodyBytes > 0 && bodyLen > int(r.MaxBodyBytes) {
		return ReasonCapabilityDenied
	}
	return ReasonOK
}

// withRuleUsage returns a snapshot whose RAILPOL2 usage map reflects one
// committed mutation (copy-on-write; v1 snapshots are copied as before).
func withRuleUsage(snap *Snapshot, resourceID uint64, amount int64) *Snapshot {
	if snap.Rules2 == nil {
		return nil
	}
	usage := make(map[uint64]Policy2Usage, len(snap.Rules2.Usage)+1)
	for k, v := range snap.Rules2.Usage {
		usage[k] = v
	}
	u := usage[resourceID]
	u.SpentMinor += amount
	u.RateUsed++
	usage[resourceID] = u
	next := *snap
	next.Rules2 = &Policy2Table{Rules: snap.Rules2.Rules, Usage: usage, Hash: snap.Rules2.Hash}
	return &next
}
