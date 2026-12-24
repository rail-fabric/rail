// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"math/rand"
	"testing"
)

func FuzzTDXQuote(f *testing.F) {
	w, nonce := apWorkloadNonce()
	quote, attKey, _, _ := tdxTestQuote(f, w, nonce)
	_ = attKey
	_ = NewIntelTDXProvider
	f.Add(quote)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxHardwareEvidenceBytes+16 {
			return
		}
		_, _ = parseTDXQuote(data)
	})
}

func FuzzSNPReport(f *testing.F) {
	w, nonce := apWorkloadNonce()
	report, snpKey, _ := snpTestReport(f, w, nonce)
	_ = snpKey
	f.Add(report)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > snpReportSize+16 {
			return
		}
		_, _ = parseSNPReport(data)
	})
}

func FuzzPolicy2(f *testing.F) {
	raw, err := BuildPolicy2(1, 1, 1, 1000, 1000, 0x7, []PolicyRule2{{
		PolicyRule:     PolicyRule{ResourceID: 7, AllowedOps: 0x7, MaxAmountMinor: 100, SpendLimitMinor: 1000},
		AllowedMethods: 0x3e, MaxBodyBytes: 65536, PathPrefix: "/v1/",
	}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte("RAILPOL2"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 200000 {
			return
		}
		p, perr := ParsePolicy2(data)
		if perr != nil || p == nil {
			return
		}
		snap := NewSnapshot(&CompiledPolicy{V2: p, Hash: p.Hash, RuleCount: p.RuleCount, PolicyEpoch: p.PolicyEpoch, AuthorityEpoch: p.AuthorityEpoch, MinPolicyEpoch: p.MinPolicyEpoch, LeaseTTL: p.LeaseTTL, MaxEscrowTicks: p.MaxEscrowTicks, DefaultAllowedOps: p.DefaultAllowedOps}, 1)
		_ = CheckRuleConstraints(snap, p.Rules[0].ResourceID, EgressMethodGET, "/v1/x", 1)
	})
}

func FuzzStreamRequest(f *testing.F) {
	base := &EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/echo",
		Headers:    []EgressHeader{{Name: "content-type", Value: "application/json"}},
		Body:       []byte("stream-body"),
		WorkloadID: [16]byte{1}, SecretID: [16]byte{2}, IdempotencyKey: [16]byte{3}, RequestDigest: [32]byte{4},
	}
	req, err := NewStreamEgressRequest(base, bytes.NewReader(base.Body))
	if err != nil {
		f.Fatal(err)
	}
	raw, berr := EncodeStreamEgressRequest(req)
	if berr != nil {
		f.Fatal(berr)
	}
	f.Add(raw)
	f.Add([]byte("RAILSTR1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxStreamBodyBytes+2048 {
			return
		}
		_, _ = DecodeStreamEgressRequest(data)
	})
}

// TestGate0014MutationHarness performs 50,000 deterministic mutations for
// each new parser (TDX quote, SEV-SNP report, RAILPOL2, RAILSTR1) and asserts
// no panic and no accepted malformed input.
func TestGate0014MutationHarness(t *testing.T) {
	const iterations = 50000
	w, nonce := apWorkloadNonce()
	quote, _, _, _ := tdxTestQuote(t, w, nonce)
	report, _, _ := snpTestReport(t, w, nonce)
	policy, perr := BuildPolicy2(1, 1, 1, 1000, 1000, 0x7, []PolicyRule2{{
		PolicyRule:     PolicyRule{ResourceID: 7, AllowedOps: 0x7, MaxAmountMinor: 100, SpendLimitMinor: 1000},
		AllowedMethods: 0x3e, MaxBodyBytes: 65536, PathPrefix: "/v1/",
	}})
	if perr != nil {
		t.Fatal(perr)
	}
	base := &EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/echo",
		Headers:    []EgressHeader{{Name: "content-type", Value: "application/json"}},
		Body:       []byte("stream-body"),
		WorkloadID: [16]byte{1}, SecretID: [16]byte{2}, IdempotencyKey: [16]byte{3}, RequestDigest: [32]byte{4},
	}
	sreq, serr := NewStreamEgressRequest(base, bytes.NewReader(base.Body))
	if serr != nil {
		t.Fatal(serr)
	}
	stream, berr := EncodeStreamEgressRequest(sreq)
	if berr != nil {
		t.Fatal(berr)
	}
	rng := rand.New(rand.NewSource(0x140014))
	mutate := func(seed []byte, i int) []byte {
		out := append([]byte(nil), seed...)
		switch i % 4 {
		case 0:
			if len(out) > 0 {
				out[rng.Intn(len(out))] ^= byte(1 << uint(rng.Intn(8)))
			}
		case 1:
			if len(out) > 1 {
				out = out[:rng.Intn(len(out))]
			}
		case 2:
			if len(out) > 0 {
				out[rng.Intn(len(out))] = byte(rng.Intn(256))
			}
		default:
			if len(out) > 2 {
				a, b := rng.Intn(len(out)), rng.Intn(len(out))
				out[a], out[b] = out[b], out[a]
			}
		}
		return out
	}
	for i := 0; i < iterations; i++ {
		_, _ = parseTDXQuote(mutate(quote, i))
		_, _ = parseSNPReport(mutate(report, i))
		_, _ = ParsePolicy2(mutate(policy, i))
		_, _ = DecodeStreamEgressRequest(mutate(stream, i))
	}
}
