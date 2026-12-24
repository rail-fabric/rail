// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func fuzzSnapshot() *Snapshot {
	rules := []PolicyRule{
		{ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500},
		{ResourceID: 8, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 0},
	}
	raw, err := BuildPolicy(3, 2, 3, 5000, 900000, 7, rules)
	if err != nil {
		panic(err)
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		panic(err)
	}
	s := NewSnapshot(p, 100)
	s.Rules[0].SpentMinor = 200
	s.Rules[0].RateUsed = 2
	s.WorkloadCount = 1
	s.Workloads[0] = WorkloadState{WorkloadID: [16]byte{0xAA}, LastSequence: 5}
	return s
}

func FuzzDecodeReceiptEntry(f *testing.F) {
	base, _ := EncodeReceiptEntryAlloc(testEntry(1, [32]byte{}, 1, 1))
	f.Add(base)
	f.Add([]byte{})
	f.Add([]byte{0x8a})
	f.Add(bytes.Repeat([]byte{0xff}, 300))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := DecodeReceiptEntry(data)
		if err != nil {
			return
		}
		enc, eerr := EncodeReceiptEntryAlloc(&e)
		if eerr != nil {
			t.Fatalf("accepted entry failed to re-encode: %v", eerr)
		}
		if !bytes.Equal(enc, data) {
			t.Fatalf("accepted non-canonical entry: in=%x out=%x", data, enc)
		}
		e2, err2 := DecodeReceiptEntry(enc)
		if err2 != nil || e2 != e {
			t.Fatalf("re-decode mismatch: %v", err2)
		}
	})
}

func fuzzEnvelope(opcode uint8, flags uint16, epoch, fencing, seq uint64, amount int64, resource uint64, idem byte, payload []byte) []byte {
	var w [16]byte
	w[0] = 0xAA
	var k [16]byte
	k[0] = idem
	k[15] = 0x55
	env, err := BuildEnvelope(opcode, flags, epoch, fencing, seq, amount, w, resource, k, payload)
	if err != nil {
		panic(err)
	}
	return env
}

func FuzzParseEnvelope(f *testing.F) {
	snap := fuzzSnapshot()
	env := fuzzEnvelope(1, 0, 3, 0, 6, 100, 7, 1, []byte("seed"))
	f.Add(env)
	f.Add([]byte{})
	f.Add(make([]byte, 144))
	f.Add(make([]byte, 4097))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, code := ParseEnvelope(data)
		if code == ReasonOK {
			if v.TotalLen != uint32(len(data)) {
				t.Fatalf("accepted envelope length mismatch")
			}
			if ActionDigest(data) == ([32]byte{}) {
				t.Fatal("zero action digest")
			}
		}
		var r1, r2 DecisionResponse
		c1 := Decide(data, snap, &r1)
		c2 := Decide(data, snap, &r2)
		if c1 != c2 || r1 != r2 {
			t.Fatal("Decide nondeterministic")
		}
		if verr := ValidateResponse(&r1); verr != nil {
			t.Fatalf("Decide produced invalid response: %v", verr)
		}
		if c1 != r1.Reason() {
			t.Fatalf("returned reason %d != response reason %d", c1, r1.Reason())
		}
	})
}

func FuzzCBORSubset(f *testing.F) {
	f.Add([]byte{0x00})
	f.Add([]byte{0x84, 0x00, 0x17, 0x18, 0x18, 0x27})
	f.Add([]byte{0xa2, 0x01, 0x27, 0x19, 0x01, 0x8b, 0x01})
	f.Add([]byte{0xd2, 0x84, 0x41, 0x00, 0xa0, 0xf6, 0x40})
	f.Add([]byte{0x9f, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		d := &cborDecoder{b: data}
		_ = d.skipItem(0)
		d2 := &cborDecoder{b: data}
		_, _ = d2.Uint()
		d3 := &cborDecoder{b: data}
		_, _ = d3.Int()
		d4 := &cborDecoder{b: data}
		_, _ = d4.Bstr(1024)
		d5 := &cborDecoder{b: data}
		_, _ = d5.Text(1024)
		d6 := &cborDecoder{b: data}
		_, _ = d6.ArrayLen(16)
		d7 := &cborDecoder{b: data}
		_, _ = d7.MapLen(16)
		_ = d7.Null()
		_ = d7.Tag(18)
		_ = d7.Finish()
		// If the strict decoder accepts an item, re-encoding the same schema
		// via the writer must be deterministic (checked for simple uint/bstr).
		d8 := &cborDecoder{b: data}
		if major, val, err := d8.readHead(); err == nil && major == 0 {
			buf := make([]byte, 16)
			w := newCBORWriter(buf)
			if w.Uint(val) {
				if !bytes.Equal(buf[:w.off], data[:d8.off]) {
					t.Fatalf("uint re-encode differs: %x vs %x", buf[:w.off], data[:d8.off])
				}
			}
		}
	})
}

func FuzzVerifyReceipt(f *testing.F) {
	priv := testPriv(9)
	pub := priv.Public().(ed25519.PublicKey)
	entry := []byte("entry")
	path := [][32]byte{{1}, {2}}
	valid, err := BuildInclusionReceipt(entry, 4, 0, path, EmitAlg, priv)
	if err != nil {
		panic(err)
	}
	f.Add(valid)
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0xf6, 0x40})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = VerifyInclusionReceipt(data, entry, pub, DefaultSuitePolicy())
		_ = VerifyConsistencyReceipt(data, [32]byte{1}, [32]byte{2}, pub, DefaultSuitePolicy())
		_, _ = DecodeCheckpointBody(data)
		if _, err := DecodeReceiptEntry(data); err == nil {
			// Any accepted receipt entry must be canonical.
			e, _ := DecodeReceiptEntry(data)
			enc, eerr := EncodeReceiptEntryAlloc(&e)
			if eerr != nil || !bytes.Equal(enc, data) {
				t.Fatal("non-canonical receipt entry accepted")
			}
		}
	})
}

func FuzzParseStructures(f *testing.F) {
	priv := testPriv(5)
	lease := &MutationLease{AuthorityEpoch: 1, PolicyEpoch: 1, ResourceID: 7, FencingToken: 1, IssuedTick: 10, ExpiresTick: 20}
	if err := SignLease(lease, priv); err != nil {
		panic(err)
	}
	lraw := EncodeLease(lease)
	appr := &Approval{RequestDigest: [32]byte{1}, IdempotencyKey: [16]byte{2}, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: 10, ApproverID: [16]byte{3}}
	if err := SignApproval(appr, priv); err != nil {
		panic(err)
	}
	araw := EncodeApproval(appr)
	rules := []PolicyRule{{ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500}}
	policyRaw, _ := BuildPolicy(1, 1, 1, 5000, 900000, 7, rules)
	f.Add(lraw[:])
	f.Add(araw[:])
	f.Add(policyRaw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pub := priv.Public().(ed25519.PublicKey)
		_, _ = ParseLease(data)
		_, _ = VerifyLease(data, pub)
		_, _ = ParseApproval(data)
		_, _ = VerifyApproval(data, pub)
		_, _ = ParsePolicy(data)
		_, _ = DecodeCheckpointBody(data)
		_, _ = decodeCheckpointBundle(data)
	})
}

func FuzzDecide(f *testing.F) {
	snap := fuzzSnapshot()
	f.Add(fuzzEnvelope(1, 0, 3, 0, 6, 100, 7, 1, nil))
	f.Add(fuzzEnvelope(2, 0, 3, 0, 6, 0, 7, 2, []byte("x")))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		var r1, r2 DecisionResponse
		c1 := Decide(data, snap, &r1)
		c2 := Decide(data, snap, &r2)
		if c1 != c2 || r1 != r2 {
			t.Fatal("nondeterministic")
		}
		if r1.Version() != 1 || r1.Decision() > DecisionEscrow {
			t.Fatal("invalid response header")
		}
		if err := ValidateResponse(&r1); err != nil {
			t.Fatalf("invalid response: %v", err)
		}
	})
}
