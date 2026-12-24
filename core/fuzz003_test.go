// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func fuzzWALImage(payloadSize, frames int) []byte {
	var img []byte
	var prev [32]byte
	for seq := 1; seq <= frames; seq++ {
		payload := bytes.Repeat([]byte{byte(seq)}, payloadSize)
		frame, sum, err := encodeWALFrame(uint64(seq), prev, payload, WALMaxPayload)
		if err != nil {
			panic(err)
		}
		img = append(img, frame...)
		prev = sum
	}
	return img
}

func FuzzDecodeWALFrame(f *testing.F) {
	f.Add(fuzzWALImage(300, 1))
	f.Add(fuzzWALImage(1, 2))
	f.Add([]byte{})
	f.Add(make([]byte, WALFrameHeaderSize))
	f.Add(make([]byte, WALMaxFrame))
	f.Fuzz(func(t *testing.T, data []byte) {
		var zero [32]byte
		n, seq, payload, sum, err := DecodeWALFrame(data, 1, zero, WALMaxPayload)
		if err != nil {
			if err.Code != ErrWALCorrupt && err.Code != ErrWALTornTail {
				t.Fatalf("unexpected decode error code: %v", err)
			}
			return
		}
		if n < WALFrameHeaderSize+WALFrameTrailerSize+1 || n > len(data) || seq != 1 {
			t.Fatalf("accepted frame bounds: n=%d seq=%d len=%d", n, seq, len(data))
		}
		re, rsum, rerr := encodeWALFrame(seq, zero, payload, WALMaxPayload)
		if rerr != nil {
			t.Fatalf("accepted frame failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data[:n]) || rsum != sum {
			t.Fatal("accepted frame is not canonical")
		}
	})
}

func FuzzWALRecovery(f *testing.F) {
	f.Add(fuzzWALImage(300, 2))
	f.Add(fuzzWALImage(64, 3))
	f.Add(fuzzWALImage(1, 1))
	f.Add([]byte{})
	f.Add([]byte("short"))
	f.Fuzz(func(t *testing.T, data []byte) {
		records, rep, err := parseWALBytes(data, WALMaxPayload)
		if err != nil {
			if err.Code != ErrWALCorrupt && err.Code != ErrWALTornTail {
				t.Fatalf("unexpected parse error code: %v", err)
			}
			return
		}
		// A clean parse must reconstruct the exact input bytes and a strictly
		// chained sequence starting at 1.
		var rebuilt []byte
		var prev [32]byte
		for i, rec := range records {
			if rec.Sequence != uint64(i+1) {
				t.Fatalf("record %d sequence %d", i, rec.Sequence)
			}
			frame, sum, eerr := encodeWALFrame(rec.Sequence, prev, rec.Payload, WALMaxPayload)
			if eerr != nil {
				t.Fatalf("record %d re-encode: %v", i, eerr)
			}
			if sum != rec.FrameHash {
				t.Fatalf("record %d hash mismatch", i)
			}
			if rec.Offset != int64(len(rebuilt)) {
				t.Fatalf("record %d offset %d want %d", i, rec.Offset, len(rebuilt))
			}
			rebuilt = append(rebuilt, frame...)
			prev = sum
		}
		if !bytes.HasPrefix(data, rebuilt) {
			t.Fatalf("clean parse does not match input prefix: rebuilt=%d input=%d", len(rebuilt), len(data))
		}
		if rep.TornTailBytes != int64(len(data)-len(rebuilt)) || rep.Truncated || rep.Entries != uint64(len(records)) || rep.ValidBytes != int64(len(rebuilt)) {
			t.Fatalf("clean report mismatch: rebuilt=%d input=%d report=%+v", len(rebuilt), len(data), rep)
		}
		if rep.TornTailBytes == 0 && !bytes.Equal(rebuilt, data) {
			t.Fatal("clean parse without torn tail does not reconstruct input")
		}
		// Every proper prefix of a fully clean image must parse as either a
		// clean shorter prefix or a torn tail, never as corruption.
		if rep.TornTailBytes == 0 && len(data) <= 6000 {
			for k := 0; k < len(data); k++ {
				_, _, perr := parseWALBytes(data[:k], WALMaxPayload)
				if perr != nil && perr.Code == ErrWALCorrupt {
					t.Fatalf("prefix %d of clean image reported corruption", k)
				}
			}
		}
	})
}

func FuzzDecodeEgressRequest(f *testing.F) {
	seed, err := EncodeEgressRequest(baseEgressReq())
	if err != nil {
		f.Fatal(err)
	}
	minimal := baseEgressReq()
	minimal.Method = EgressMethodGET
	minimal.Headers = nil
	minimal.Body = nil
	minimal.Path = "/"
	minBytes, merr := EncodeEgressRequest(minimal)
	if merr != nil {
		f.Fatal(merr)
	}
	f.Add(seed)
	f.Add(minBytes)
	f.Add([]byte{})
	f.Add(make([]byte, EgressRequestHeaderSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, derr := DecodeEgressRequest(data)
		if derr != nil {
			return
		}
		if verr := validateEgressRequest(req); verr != nil {
			t.Fatalf("decoded request failed validation: %v", verr)
		}
		re, rerr := EncodeEgressRequest(req)
		if rerr != nil {
			t.Fatalf("decoded request failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical request: in=%d out=%d", len(data), len(re))
		}
	})
}

func FuzzDecodeEgressResponse(f *testing.F) {
	seed, err := EncodeEgressResponse(&EgressResponse{
		Status:  200,
		Headers: []EgressHeader{{Name: "content-type", Value: "application/json"}},
		Body:    []byte(`{"ok":true}`),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Add(make([]byte, EgressResponseHeaderSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp, derr := DecodeEgressResponse(data)
		if derr != nil {
			return
		}
		if resp.Status >= 300 && resp.Status <= 399 {
			t.Fatalf("redirect status decoded: %d", resp.Status)
		}
		re, rerr := EncodeEgressResponse(resp)
		if rerr != nil {
			t.Fatalf("decoded response failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical response")
		}
	})
}

func FuzzDecodeCustodianFrame(f *testing.F) {
	var workload [16]byte
	workload[0] = 0x11
	challenge, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 1, WorkloadID: workload,
	})
	if err != nil {
		f.Fatal(err)
	}
	denied, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindResponse, Op: CustodianOpJITCall, RequestID: 2, WorkloadID: workload,
		Status: CustodianStatusDenied, Reason: uint16(ReasonSecretLeaseReplayed),
	})
	if err != nil {
		f.Fatal(err)
	}
	issueReq, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpIssueLease, RequestID: 3, WorkloadID: workload, Payload: make([]byte, 252),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(challenge)
	f.Add(denied)
	f.Add(issueReq)
	f.Add(BuildHealthRequestFrame(4))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, derr := DecodeCustodianFrame(data)
		if derr != nil {
			return
		}
		re, rerr := EncodeCustodianFrame(fr)
		if rerr != nil {
			t.Fatalf("decoded frame failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical custodian frame")
		}
	})
}

func FuzzDecodeAttestationEvidence(f *testing.F) {
	priv := testPriv(0x31)
	var workload [16]byte
	var measurement [32]byte
	var nonce [16]byte
	workload[0], measurement[0], nonce[0] = 0x21, 0x41, 0x61
	ev, err := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: workload, Measurement: measurement, Nonce: nonce,
		IssuedTick: 1000, ExpiresTick: 301000,
	}, priv)
	if err != nil {
		f.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	f.Add(ev)
	f.Add([]byte{})
	f.Add(make([]byte, AttestationEvidenceSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, derr := DecodeAttestationEvidence(data)
		if derr != nil {
			return
		}
		re, rerr := encodeAttestationBody(e)
		if rerr != nil {
			t.Fatalf("decoded evidence failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical evidence")
		}
		if !bytes.Equal(data, ev) && verifyAttestationSignature(data, pub) {
			t.Fatal("mutated evidence verified")
		}
	})
}

func FuzzParseLease(f *testing.F) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0x90 + i)
	}
	var id, workload, secret, idem [16]byte
	var digest [32]byte
	id[0], workload[0], secret[0], idem[0], digest[0] = 1, 2, 3, 4, 5
	lease := &SecretLease{
		LeaseID: id, WorkloadID: workload, SecretID: secret, SecretVersion: 1,
		RequestDigest: digest, IdempotencyKey: idem, FencingToken: 1,
		PolicyEpoch: 1, AuthorityEpoch: 1, IssuedTick: 1000, ExpiresTick: 1000 + DefaultSecretLeaseTTL,
	}
	token, err := encodeSecretLease(key, lease)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add([]byte{})
	f.Add(make([]byte, SecretLeaseSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, derr := parseSecretLease(data, key)
		if derr != nil {
			if derr.Code != ErrSecretLeaseInvalid {
				t.Fatalf("unexpected lease error code: %v", derr)
			}
			return
		}
		re, rerr := encodeSecretLease(key, l)
		if rerr != nil {
			t.Fatalf("decoded lease failed to re-encode: %v", rerr)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical lease")
		}
	})
}

func FuzzVerifyCheckpointBundle(f *testing.F) {
	logPrivs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	var root [32]byte
	root[0] = 0x77
	body, err := EncodeCheckpointBody(&CheckpointBody{TreeSize: 4, RootHash: root, LogTimestamp: 1000})
	if err != nil {
		f.Fatal(err)
	}
	logSig, err := EncodeCheckpointCOSESign1(body, EmitAlg, logPrivs[0])
	if err != nil {
		f.Fatal(err)
	}
	sigs := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		sig, serr := EncodeCheckpointCOSESign1(body, EmitAlg, wPrivs[i])
		if serr != nil {
			f.Fatal(serr)
		}
		sigs = append(sigs, sig)
	}
	bundle, err := EncodeCheckpointBundle(logSig, sigs)
	if err != nil {
		f.Fatal(err)
	}
	logPub := logPrivs[0].Public().(ed25519.PublicKey)
	suite := DefaultSuitePolicy()
	f.Add(bundle)
	f.Add(body)
	f.Add([]byte{})
	f.Add([]byte{0x84, 0x40, 0x80})
	f.Fuzz(func(t *testing.T, data []byte) {
		verr := VerifyCheckpointBundle(data, body, logPub, wPubs, suite)
		if bytes.Equal(data, bundle) {
			if verr != nil {
				t.Fatalf("valid bundle rejected: %v", verr)
			}
		} else if verr == nil {
			t.Fatalf("mutated or malformed bundle accepted")
		}
		// Mutated body must not verify with the original bundle.
		b2, berr := DecodeCheckpointBody(data)
		if berr == nil {
			re, rerr := EncodeCheckpointBody(b2)
			if rerr != nil || !bytes.Equal(re, data) {
				t.Fatalf("accepted non-canonical checkpoint body")
			}
			if !bytes.Equal(data, body) && VerifyCheckpointBundle(bundle, data, logPub, wPubs, suite) == nil {
				t.Fatal("bundle verified for a different body")
			}
		}
	})
}
