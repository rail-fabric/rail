// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
)

type attestEnv struct {
	verifier    *AttestationVerifier
	attPriv     ed25519.PrivateKey
	attPub      ed25519.PublicKey
	workload    [16]byte
	measurement [32]byte
}

func newAttestEnv(t *testing.T) *attestEnv {
	t.Helper()
	priv := testPriv(0x31)
	pub := priv.Public().(ed25519.PublicKey)
	var workload [16]byte
	var measurement [32]byte
	for i := 0; i < 16; i++ {
		workload[i] = byte(0x10 + i)
	}
	for i := 0; i < 32; i++ {
		measurement[i] = byte(0x40 + i)
	}
	v, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys:           []ed25519.PublicKey{pub},
		ReferenceMeasurements: [][32]byte{measurement},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &attestEnv{verifier: v, attPriv: priv, attPub: pub, workload: workload, measurement: measurement}
}

func (e *attestEnv) evidence(t *testing.T, now, issued, expires uint64) ([]byte, [16]byte) {
	t.Helper()
	nonce, _, err := e.verifier.Challenge(e.workload, now)
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	ev, err := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: e.workload, Measurement: e.measurement, Nonce: nonce,
		IssuedTick: issued, ExpiresTick: expires,
	}, e.attPriv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return ev, nonce
}

func TestAttestationEvidenceCanonicalAndVerify(t *testing.T) {
	env := newAttestEnv(t)
	ev, nonce := env.evidence(t, 1000, 1000, 31000)
	if len(ev) != AttestationEvidenceSize {
		t.Fatalf("evidence length %d", len(ev))
	}
	if string(ev[0:8]) != AttestationMagic || ev[8] != 1 || ev[9] != 1 || le16(ev[10:12]) != 0 || le32(ev[12:16]) != 160 {
		t.Fatal("evidence header layout")
	}
	decoded, err := DecodeAttestationEvidence(ev)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.WorkloadID != env.workload || decoded.Measurement != env.measurement || decoded.Nonce != nonce ||
		decoded.IssuedTick != 1000 || decoded.ExpiresTick != 31000 {
		t.Fatalf("decoded fields mismatch: %+v", decoded)
	}
	res, verr := env.verifier.Verify(ev, 1010)
	if verr != nil {
		t.Fatal(verr)
	}
	if res.WorkloadID != env.workload || res.Measurement != env.measurement || res.Nonce != nonce ||
		res.VerifiedTick != 1010 || res.ExpiresTick != 31000 {
		t.Fatalf("result fields: %+v", res)
	}
	if res.EvidenceDigest != sha256.Sum256(ev) {
		t.Fatal("evidence digest mismatch")
	}
	if err := ValidateAttestationResult(res, 1010); err != nil {
		t.Fatalf("result invalid: %v", err)
	}
	if err := ValidateAttestationResult(res, 30999); err != nil {
		t.Fatalf("result boundary: %v", err)
	}
	if err := ValidateAttestationResult(res, 31000); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("result at expiry: %v", err)
	}
	if err := ValidateAttestationResult(res, 1009); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("result before verify tick: %v", err)
	}
	tampered := *res
	tampered.ResultDigest[0] ^= 1
	if err := ValidateAttestationResult(&tampered, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("tampered result digest: %v", err)
	}
	if err := ValidateAttestationResult(nil, 1010); err == nil {
		t.Fatal("nil result accepted")
	}
}

func le16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }

func TestAttestationDecodeRejections(t *testing.T) {
	env := newAttestEnv(t)
	valid, _ := env.evidence(t, 1000, 1000, 31000)
	cases := []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"empty", func(b []byte) []byte { return nil }},
		{"short", func(b []byte) []byte { return b[:159] }},
		{"long", func(b []byte) []byte { return append(append([]byte{}, b...), 0) }},
		{"magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"version", func(b []byte) []byte { b[8] = 2; return b }},
		{"kind", func(b []byte) []byte { b[9] = 2; return b }},
		{"flags", func(b []byte) []byte { b[10] = 1; return b }},
		{"total_len", func(b []byte) []byte { b[12] = 0; return b }},
		{"zero_workload", func(b []byte) []byte { zeroRange(b, 16, 32); return b }},
		{"zero_measurement", func(b []byte) []byte { zeroRange(b, 32, 64); return b }},
		{"zero_nonce", func(b []byte) []byte { zeroRange(b, 64, 80); return b }},
		{"ttl_zero", func(b []byte) []byte { put64(b, 88, 1000); return b }},
		{"ttl_too_long", func(b []byte) []byte { put64(b, 88, 1000+300001); return b }},
	}
	for _, c := range cases {
		mut := c.mut(append([]byte(nil), valid...))
		if _, err := DecodeAttestationEvidence(mut); err == nil || err.Code != ErrAttestationInvalid {
			t.Fatalf("decode %s: %v", c.name, err)
		}
	}
	// Sign rejects invalid freshness bounds.
	if _, err := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: [16]byte{1},
		IssuedTick: 10, ExpiresTick: 10 + MaxAttestationFreshness + 1,
	}, env.attPriv); err == nil {
		t.Fatal("oversize freshness signed")
	}
	if _, err := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: [16]byte{1},
		IssuedTick: 10, ExpiresTick: 10,
	}, env.attPriv); err == nil {
		t.Fatal("zero freshness signed")
	}
	if _, err := SignAttestationEvidence(&AttestationEvidence{Nonce: [16]byte{1}}, env.attPriv[:10]); err == nil {
		t.Fatal("bad signer accepted")
	}
}

func zeroRange(b []byte, from, to int) {
	for i := from; i < to; i++ {
		b[i] = 0
	}
}

func put64(b []byte, off int, v uint64) {
	for i := 0; i < 8; i++ {
		b[off+i] = byte(v >> (8 * i))
	}
}

func TestAttestationVerifyRejections(t *testing.T) {
	env := newAttestEnv(t)
	// Bad signature.
	ev, _ := env.evidence(t, 1000, 1000, 31000)
	badSig := append([]byte(nil), ev...)
	badSig[100] ^= 0xff
	if _, err := env.verifier.Verify(badSig, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("bad signature: %v", err)
	}
	// Wrong key.
	other := testPriv(0x77)
	nonce, _, _ := env.verifier.Challenge(env.workload, 1000)
	wrongKey, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: nonce, IssuedTick: 1000, ExpiresTick: 31000,
	}, other)
	if _, err := env.verifier.Verify(wrongKey, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong key: %v", err)
	}
	// Unknown measurement.
	nonce2, _, _ := env.verifier.Challenge(env.workload, 1000)
	var wrongMeasurement [32]byte
	wrongMeasurement[0] = 0xee
	wrongEv, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: wrongMeasurement, Nonce: nonce2, IssuedTick: 1000, ExpiresTick: 31000,
	}, env.attPriv)
	if _, err := env.verifier.Verify(wrongEv, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong measurement: %v", err)
	}
	// Unknown challenge nonce.
	var unknownNonce [16]byte
	unknownNonce[0] = 0x99
	unknownEv, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: unknownNonce, IssuedTick: 1000, ExpiresTick: 31000,
	}, env.attPriv)
	if _, err := env.verifier.Verify(unknownEv, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("unknown nonce: %v", err)
	}
	// Workload mismatch: challenge bound to another workload.
	var otherWorkload [16]byte
	otherWorkload[0] = 0xee
	nonce3, _, _ := env.verifier.Challenge(otherWorkload, 1000)
	wrongWorkload, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: nonce3, IssuedTick: 1000, ExpiresTick: 31000,
	}, env.attPriv)
	if _, err := env.verifier.Verify(wrongWorkload, 1010); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("workload mismatch: %v", err)
	}
	// Expired evidence.
	expEv, _ := env.evidence(t, 1000, 1000, 2000)
	if _, err := env.verifier.Verify(expEv, 2000); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("expired evidence: %v", err)
	}
	// Issued in the future.
	futureEv, _ := env.evidence(t, 1000, 5000, 31000)
	if _, err := env.verifier.Verify(futureEv, 1010); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("future evidence: %v", err)
	}
	// Expired challenge.
	nonce4, _, _ := env.verifier.Challenge(env.workload, 1000)
	chEv, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.workload, Measurement: env.measurement, Nonce: nonce4, IssuedTick: 200000, ExpiresTick: 400000,
	}, env.attPriv)
	if _, err := env.verifier.Verify(chEv, 1000+MaxChallengeTTL); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("expired challenge: %v", err)
	}
	// Replay.
	replayEv, _ := env.evidence(t, 1000, 1000, 31000)
	if _, err := env.verifier.Verify(replayEv, 1010); err != nil {
		t.Fatal(err)
	}
	if _, err := env.verifier.Verify(replayEv, 1010); err == nil || err.Code != ErrAttestationReplayed {
		t.Fatalf("replay: %v", err)
	}
	// Max freshness boundary accepted at issued+300000-1.
	maxEv, _ := env.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
	if _, err := env.verifier.Verify(maxEv, 1000+MaxAttestationFreshness-1); err != nil {
		t.Fatalf("max freshness boundary rejected: %v", err)
	}
}

func TestAttestationVerifierConfigChallengesAndFreshness(t *testing.T) {
	priv := testPriv(0x21)
	pub := priv.Public().(ed25519.PublicKey)
	var measurement [32]byte
	measurement[0] = 1
	var workload [16]byte
	workload[0] = 2
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{}); err == nil {
		t.Fatal("empty config accepted")
	}
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{TrustedKeys: []ed25519.PublicKey{pub}}); err == nil {
		t.Fatal("missing measurements accepted")
	}
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub[:10]}, ReferenceMeasurements: [][32]byte{measurement},
	}); err == nil {
		t.Fatal("bad key size accepted")
	}
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub}, ReferenceMeasurements: [][32]byte{measurement}, ChallengeTTL: MaxChallengeTTL + 1,
	}); err == nil {
		t.Fatal("challenge TTL > 300 s accepted")
	}
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub}, ReferenceMeasurements: [][32]byte{measurement}, MaxFreshness: MaxAttestationFreshness + 1,
	}); err == nil {
		t.Fatal("max freshness > 300 s accepted")
	}
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub}, ReferenceMeasurements: [][32]byte{{}},
	}); err == nil {
		t.Fatal("zero reference measurement accepted")
	}
	// Challenge table cap and pruning.
	v, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub}, ReferenceMeasurements: [][32]byte{measurement},
		ChallengeTTL: 100, MaxChallenges: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Challenge([16]byte{}, 0); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("zero workload challenge: %v", err)
	}
	n1, exp1, err := v.Challenge(workload, 0)
	if err != nil || n1 == ([16]byte{}) || exp1 != 100 {
		t.Fatalf("challenge 1: %v %d", err, exp1)
	}
	if _, _, err := v.Challenge(workload, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Challenge(workload, 2); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("challenge cap not enforced: %v", err)
	}
	// At tick 100 all prior challenges are expired and pruned.
	if _, _, err := v.Challenge(workload, 100); err != nil {
		t.Fatalf("prune failed: %v", err)
	}
	// Result freshness capped by MaxFreshness.
	v2, err := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{pub}, ReferenceMeasurements: [][32]byte{measurement}, MaxFreshness: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, _, _ := v2.Challenge(workload, 5000)
	ev, _ := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: workload, Measurement: measurement, Nonce: nonce, IssuedTick: 5000, ExpiresTick: 5000 + 300000,
	}, priv)
	res, verr := v2.Verify(ev, 5000)
	if verr != nil {
		t.Fatal(verr)
	}
	if res.ExpiresTick != 6000 {
		t.Fatalf("result expiry not capped: %d", res.ExpiresTick)
	}
	if err := ValidateAttestationResult(res, 6000); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("capped result accepted at expiry: %v", err)
	}
}
