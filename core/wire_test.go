// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"testing"
)

func TestEnvelopeRoundTripAndDigest(t *testing.T) {
	env := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, []byte("hello"))
	v, code := ParseEnvelope(env)
	if code != ReasonOK {
		t.Fatalf("parse code %d", code)
	}
	if v.Opcode != 1 || v.PolicyEpoch != 3 || v.Sequence != 6 || v.AmountMinor != 100 || v.ResourceID != 7 {
		t.Fatalf("fields mismatch: %+v", v)
	}
	if !bytes.Equal(v.Payload, []byte("hello")) {
		t.Fatal("payload mismatch")
	}
	// Max size boundary: 144 + 3952 = 4096 accepted.
	maxPayload := bytes.Repeat([]byte{0x5A}, MaxPayloadSize)
	envMax, err := BuildEnvelope(1, 0, 3, 0, 1, 1, [16]byte{1}, 7, [16]byte{2}, maxPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(envMax) != MaxEnvelopeSize {
		t.Fatalf("max envelope len %d", len(envMax))
	}
	if _, code := ParseEnvelope(envMax); code != ReasonOK {
		t.Fatalf("max envelope rejected: %d", code)
	}
	// 4097 bytes rejected before parsing.
	if _, code := ParseEnvelope(append(envMax, 0)); code != ReasonEnvelopeTooLarge {
		t.Fatalf("oversize code %d", code)
	}
}

func TestEnvelopeRejections(t *testing.T) {
	base := testEnvelope(t, OpcodeAuthorizeMutation, 0, 3, 0, 6, 100, 7, 1, []byte("payload"))
	clone := func() []byte {
		c := make([]byte, len(base))
		copy(c, base)
		return c
	}
	cases := []struct {
		name string
		mod  func(b []byte) []byte
		want ReasonCode
	}{
		{"short", func(b []byte) []byte { return b[:10] }, ReasonMalformed},
		{"magic", func(b []byte) []byte { b[0] = 'X'; return b }, ReasonMalformed},
		{"version", func(b []byte) []byte { b[8] = 2; return b }, ReasonUnknownVersion},
		{"kind", func(b []byte) []byte { b[9] = 2; return b }, ReasonUnknownKind},
		{"flags", func(b []byte) []byte { b[10] = 1; return b }, ReasonUnknownFlag},
		{"total len mismatch", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[12:16], 200); return b }, ReasonMalformed},
		{"total len huge", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[12:16], 5000); return b }, ReasonEnvelopeTooLarge},
		{"short header", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[12:16], 100); return b[:100] }, ReasonMalformed},
		{"request version", func(b []byte) []byte { b[16] = 2; return b }, ReasonUnknownVersion},
		{"opcode", func(b []byte) []byte { b[17] = 9; return b }, ReasonUnknownOpcode},
		{"request flags", func(b []byte) []byte { binary.LittleEndian.PutUint16(b[18:20], 2); return b }, ReasonUnknownFlag},
		{"payload len too large", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[20:24], 3953); return b }, ReasonPayloadTooLarge},
		{"payload len mismatch", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[20:24], 3); return b }, ReasonMalformed},
		{"reserved nonzero", func(b []byte) []byte { b[130] = 1; return b }, ReasonReservedNonzero},
		{"fencing nonzero mutation", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[32:40], 5); return b }, ReasonMalformed},
		{"negative amount", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[48:56], ^uint64(0)); return b }, ReasonAmountInvalid},
		{"digest mismatch", func(b []byte) []byte { b[150] ^= 0xff; return b }, ReasonRequestDigestMismatch},
	}
	for _, tc := range cases {
		got := ParseEnvelopeInto(tc.mod(clone()), nil)
		if got != tc.want {
			t.Errorf("%s: got %d (%s) want %d (%s)", tc.name, got, ReasonName(got), tc.want, ReasonName(tc.want))
		}
	}
}

func TestDecisionResponseLayout(t *testing.T) {
	var r DecisionResponse
	r.SetVersion(1)
	r.SetDecision(DecisionAllow)
	r.SetReason(ReasonOK)
	r.SetPolicyEpoch(3)
	r.SetFencingToken(9)
	r.SetReceiptSeq(4)
	r.SetAuthorityEpoch(2)
	r.SetRequestDigest([32]byte{7})
	if r.Version() != 1 || r.Decision() != DecisionAllow || r.Reason() != ReasonOK ||
		r.PolicyEpoch() != 3 || r.FencingToken() != 9 || r.ReceiptSeq() != 4 || r.AuthorityEpoch() != 2 {
		t.Fatal("response field accessors mismatch")
	}
	if err := ValidateResponse(&r); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
	// Reserved bytes must be zero.
	r[75] = 1
	if ValidateResponse(&r) == nil {
		t.Fatal("nonzero reserved2 accepted")
	}
	r[75] = 0
	r.SetDecision(DecisionDeny)
	r.SetReason(ReasonOK)
	if ValidateResponse(&r) == nil {
		t.Fatal("deny with OK reason accepted")
	}
	r.SetReason(ReasonEscrowRequired)
	if ValidateResponse(&r) == nil {
		t.Fatal("deny with ESCROW_REQUIRED reason accepted")
	}
	r.SetDecision(DecisionEscrow)
	if ValidateResponse(&r) != nil {
		t.Fatal("escrow with ESCROW_REQUIRED rejected")
	}
	if len(r) != DecisionResponseSize {
		t.Fatal("response size")
	}
}

func TestLeaseRoundTripAndTamper(t *testing.T) {
	priv, pub := testKeys(1, 1)
	lease := &MutationLease{
		Flags:          0,
		AuthorityEpoch: 2,
		PolicyEpoch:    3,
		ResourceID:     7,
		FencingToken:   5,
		IssuedTick:     100,
		ExpiresTick:    5100,
		WorkloadID:     [16]byte{0xAA},
		IdempotencyKey: [16]byte{1},
		RequestDigest:  [32]byte{2},
		ActionDigest:   [32]byte{3},
	}
	if err := SignLease(lease, priv[0]); err != nil {
		t.Fatal(err)
	}
	raw := EncodeLease(lease)
	if len(raw) != MutationLeaseSize {
		t.Fatal("lease size")
	}
	parsed, err := VerifyLease(raw[:], pub[0])
	if err != nil {
		t.Fatalf("verify lease: %v", err)
	}
	if parsed.FencingToken != 5 || parsed.ResourceID != 7 || parsed.ExpiresTick != 5100 {
		t.Fatalf("parsed lease mismatch: %+v", parsed)
	}
	if err := CheckLeaseAuthorization(&parsed, 100, 3, 2, 5000); err != nil {
		t.Fatalf("authorization: %v", err)
	}
	if CheckLeaseAuthorization(&parsed, 5100, 3, 2, 5000) == nil {
		t.Fatal("expired lease authorized")
	}
	if CheckLeaseAuthorization(&parsed, 100, 4, 2, 5000) == nil {
		t.Fatal("policy epoch mismatch authorized")
	}
	if CheckLeaseAuthorization(&parsed, 100, 3, 3, 5000) == nil {
		t.Fatal("authority epoch mismatch authorized")
	}
	if CheckLeaseAuthorization(&parsed, 100, 3, 2, 4000) == nil {
		t.Fatal("lease exceeding ttl authorized")
	}
	// Tamper every byte region: signature must fail.
	for _, off := range []int{0, 8, 9, 10, 12, 14, 16, 24, 32, 40, 48, 56, 64, 80, 96, 128, 160, 192, 255} {
		mod := append([]byte(nil), raw[:]...)
		mod[off] ^= 0x01
		if _, err := VerifyLease(mod, pub[0]); err == nil {
			t.Errorf("tamper at offset %d accepted", off)
		}
	}
	// Approval digest must be zero unless flag set.
	bad := *lease
	bad.ApprovalDigest[0] = 1
	badRaw := EncodeLease(&bad)
	if _, err := ParseLease(badRaw[:]); err == nil {
		t.Fatal("approval digest without flag accepted")
	}
}

func TestApprovalRoundTripAndTamper(t *testing.T) {
	priv, pub := testKeys(40, 1)
	a := &Approval{
		RequestDigest:  [32]byte{1},
		IdempotencyKey: [16]byte{2},
		FencingToken:   4,
		PolicyEpoch:    3,
		AuthorityEpoch: 2,
		ExpiresTick:    900100,
		ApproverID:     [16]byte{9},
	}
	if err := SignApproval(a, priv[0]); err != nil {
		t.Fatal(err)
	}
	raw := EncodeApproval(a)
	if len(raw) != ApprovalSize {
		t.Fatal("approval size")
	}
	parsed, err := VerifyApproval(raw[:], pub[0])
	if err != nil {
		t.Fatalf("verify approval: %v", err)
	}
	if parsed.FencingToken != 4 || parsed.ExpiresTick != 900100 {
		t.Fatal("approval parse mismatch")
	}
	raw2 := EncodeApproval(a)
	if ApprovalDigest(raw[:]) != ApprovalDigest(raw2[:]) {
		t.Fatal("approval digest nondeterministic")
	}
	for _, off := range []int{0, 8, 9, 10, 12, 14, 16, 48, 64, 72, 80, 88, 96, 112, 128, 191} {
		mod := append([]byte(nil), raw[:]...)
		mod[off] ^= 0x01
		if _, err := VerifyApproval(mod, pub[0]); err == nil {
			t.Errorf("approval tamper at %d accepted", off)
		}
	}
}

func TestPolicyRoundTripAndValidation(t *testing.T) {
	_, raw := mustPolicy(t, 3, 2)
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.RuleCount != 3 || p.PolicyEpoch != 3 || p.AuthorityEpoch != 2 || p.LeaseTTL != 5000 || p.MaxEscrowTicks != 900000 {
		t.Fatalf("policy fields mismatch: %+v", p)
	}
	if p.Rules[0].ResourceID != 7 || p.Rules[1].ResourceID != 8 || p.Rules[2].ResourceID != 11 {
		t.Fatal("rule order")
	}
	if PolicyHash(raw) != p.Hash {
		t.Fatal("policy hash mismatch")
	}
	// Maximum policy size 64 rules = 3136 bytes accepted.
	var rules []PolicyRule
	for i := 0; i < MaxPolicyRules; i++ {
		rules = append(rules, PolicyRule{ResourceID: uint64(i + 1), AllowedOps: 7, MaxAmountMinor: 10, SpendLimitMinor: 10})
	}
	maxRaw, berr := BuildPolicy(1, 1, 1, 5000, 900000, 7, rules)
	if berr != nil || len(maxRaw) != MaxPolicyBytes {
		t.Fatalf("max policy build: %v len=%d", berr, len(maxRaw))
	}
	if _, err := ParsePolicy(maxRaw); err != nil {
		t.Fatalf("max policy rejected: %v", err)
	}
	if _, err := ParsePolicy(make([]byte, MaxPolicyBytes+1)); err == nil || err.Code != ErrResourceExhausted {
		t.Fatal("oversized policy not rejected with RESOURCE_EXHAUSTED")
	}
	if _, err := ParsePolicy(make([]byte, PolicyHardCapBytes+1)); err == nil || err.Code != ErrResourceExhausted {
		t.Fatal("hard-cap policy not rejected")
	}
	// Targeted mutations.
	mods := []struct {
		name string
		fn   func(b []byte)
	}{
		{"magic", func(b []byte) { b[0] = 'X' }},
		{"version", func(b []byte) { b[8] = 2 }},
		{"kind", func(b []byte) { b[9] = 2 }},
		{"flags", func(b []byte) { b[10] = 1 }},
		{"rule count", func(b []byte) { binary.LittleEndian.PutUint16(b[12:14], 4) }},
		{"header bytes", func(b []byte) { binary.LittleEndian.PutUint16(b[14:16], 63) }},
		{"epoch zero", func(b []byte) { binary.LittleEndian.PutUint64(b[16:24], 0) }},
		{"authority zero", func(b []byte) { binary.LittleEndian.PutUint64(b[24:32], 0) }},
		{"min > epoch", func(b []byte) { binary.LittleEndian.PutUint64(b[32:40], 4) }},
		{"ttl zero", func(b []byte) { binary.LittleEndian.PutUint64(b[40:48], 0) }},
		{"ttl too big", func(b []byte) { binary.LittleEndian.PutUint64(b[40:48], 3600001) }},
		{"escrow zero", func(b []byte) { binary.LittleEndian.PutUint64(b[48:56], 0) }},
		{"escrow too big", func(b []byte) { binary.LittleEndian.PutUint64(b[48:56], 86400001) }},
		{"default ops bits", func(b []byte) { binary.LittleEndian.PutUint16(b[56:58], 8) }},
		{"reserved nonzero", func(b []byte) { b[60] = 1 }},
		{"rule id zero", func(b []byte) { binary.LittleEndian.PutUint64(b[64:72], 0) }},
		{"rule ops bits", func(b []byte) { binary.LittleEndian.PutUint16(b[72:74], 8) }},
		{"rule flags", func(b []byte) { binary.LittleEndian.PutUint16(b[74:76], 2) }},
		{"rule max negative", func(b []byte) { binary.LittleEndian.PutUint64(b[76:84], ^uint64(0)) }},
		{"rule threshold > max", func(b []byte) { binary.LittleEndian.PutUint64(b[100:108], 1001) }},
		{"rule reserved", func(b []byte) { b[108] = 1 }},
		{"rules unsorted", func(b []byte) {
			// Swap rule 0 and rule 1 resource ids to break ascending order.
			binary.LittleEndian.PutUint64(b[64:72], 9)
		}},
	}
	for _, m := range mods {
		mod := append([]byte(nil), raw...)
		m.fn(mod)
		if _, err := ParsePolicy(mod); err == nil {
			t.Errorf("policy mutation %s accepted", m.name)
		}
	}
	// Trailing byte rejected.
	if _, err := ParsePolicy(append(append([]byte(nil), raw...), 0)); err == nil {
		t.Fatal("trailing policy byte accepted")
	}
	// Duplicate resource id rejected.
	dupRaw, _ := BuildPolicy(1, 1, 1, 5000, 900000, 7, []PolicyRule{
		{ResourceID: 1, AllowedOps: 7}, {ResourceID: 1, AllowedOps: 7},
	})
	if _, err := ParsePolicy(dupRaw); err == nil {
		t.Fatal("duplicate resource rule accepted")
	}
}

func TestActionDigestDomainSeparation(t *testing.T) {
	env := testEnvelope(t, 1, 0, 3, 0, 1, 1, 7, 1, nil)
	d := ActionDigest(env)
	// Different payload -> different action digest.
	env2 := testEnvelope(t, 1, 0, 3, 0, 1, 1, 7, 1, []byte("x"))
	if ActionDigest(env2) == d {
		t.Fatal("action digest collision")
	}
	if len(d) != 32 {
		t.Fatal("digest size")
	}
	_ = ed25519.PublicKeySize
}
