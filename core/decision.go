// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

// Decide is the pure deterministic Decision Kernel (SPEC-002 §3.3, §4.1).
// It never allocates, never reads a clock, never mutates env or snap, and
// writes exactly 80 bytes to out.
func Decide(env []byte, snap *Snapshot, out *DecisionResponse) ReasonCode {
	*out = DecisionResponse{}
	out.SetVersion(1)
	out.SetDecision(DecisionDeny)

	var req EnvelopeView
	if code := ParseEnvelopeInto(env, &req); code != ReasonOK {
		out.SetReason(code)
		return code
	}
	out.SetPolicyEpoch(req.PolicyEpoch)
	out.SetRequestDigest(req.RequestDigest)
	if snap == nil {
		out.SetReason(ReasonPolicyUnavailable)
		return ReasonPolicyUnavailable
	}
	out.SetAuthorityEpoch(snap.AuthorityEpoch)
	if snap.AuthorityEpoch == 0 || snap.PolicyEpoch == 0 {
		out.SetReason(ReasonAuthorityEpoch)
		return ReasonAuthorityEpoch
	}
	if snap.PolicyEpoch < snap.MinPolicyEpoch || req.PolicyEpoch != snap.PolicyEpoch {
		out.SetReason(ReasonStaleEpoch)
		return ReasonStaleEpoch
	}
	if snap.CurrentTick >= snap.LeaseExpiresTick {
		out.SetReason(ReasonLeaseExpired)
		return ReasonLeaseExpired
	}
	wi := snap.findWorkload(req.WorkloadID)
	if wi >= 0 {
		if req.Sequence <= snap.Workloads[wi].LastSequence {
			out.SetReason(ReasonSequenceReplay)
			return ReasonSequenceReplay
		}
	} else if req.Sequence == 0 {
		out.SetReason(ReasonSequenceReplay)
		return ReasonSequenceReplay
	}
	ruleVal, spentMinor, rateUsed, found := snap.lookupRule(req.ResourceID)
	if !found {
		out.SetReason(ReasonResourceNotAllowed)
		return ReasonResourceNotAllowed
	}
	rule := &ruleVal
	bit := uint16(1) << (req.Opcode - 1)
	if rule.AllowedOps&bit == 0 || snap.DefaultAllowedOps&bit == 0 {
		out.SetReason(ReasonResourceNotAllowed)
		return ReasonResourceNotAllowed
	}
	if req.Opcode == OpcodeAuthorizeRead {
		out.SetPolicyEpoch(snap.PolicyEpoch)
		out.SetDecision(DecisionAllow)
		out.SetReason(ReasonOK)
		return ReasonOK
	}
	if req.AmountMinor < 0 || req.AmountMinor > rule.MaxAmountMinor {
		out.SetReason(ReasonAmountInvalid)
		return ReasonAmountInvalid
	}
	if spentMinor > rule.SpendLimitMinor || req.AmountMinor > rule.SpendLimitMinor-spentMinor {
		out.SetReason(ReasonSpendLimit)
		return ReasonSpendLimit
	}
	if rule.RateLimit != 0 && rateUsed >= rule.RateLimit {
		out.SetReason(ReasonRateLimit)
		return ReasonRateLimit
	}
	out.SetPolicyEpoch(snap.PolicyEpoch)
	if req.Opcode == OpcodeEscrowRelease {
		out.SetDecision(DecisionAllow)
		out.SetReason(ReasonOK)
		return ReasonOK
	}
	if req.Flags&RequestFlagEscrowRequired != 0 ||
		rule.Flags&PolicyRuleFlagRequireEscrow != 0 ||
		(rule.EscrowThresholdMinor > 0 && req.AmountMinor >= rule.EscrowThresholdMinor) {
		out.SetDecision(DecisionEscrow)
		out.SetReason(ReasonEscrowRequired)
		return ReasonEscrowRequired
	}
	out.SetDecision(DecisionAllow)
	out.SetReason(ReasonOK)
	return ReasonOK
}
