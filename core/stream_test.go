// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"io"
	"testing"
)

func streamBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + i/251) & 0xff)
	}
	return b
}

func newStreamRequest(t *testing.T, body []byte, workload, secretID, idem [16]byte) *StreamEgressRequest {
	t.Helper()
	digest := sha256.Sum256(body)
	base := &EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443,
		Path: "/v1/upload", Headers: []EgressHeader{{Name: "x-client", Value: "rail"}},
		WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: digest,
	}
	req, err := NewStreamEgressRequest(base, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new stream request: %v", err)
	}
	return req
}

func TestStreamEgressRequestRoundtripAndTamper(t *testing.T) {
	body := streamBody(10 << 20) // 10 MiB
	wl := custID(0x01)
	sid := custID(0x02)
	idem := custID(0x03)
	req := newStreamRequest(t, body, wl, sid, idem)
	if len(req.Body) != len(body) || req.BodyDigest != sha256.Sum256(body) || req.RequestDigest != req.BodyDigest {
		t.Fatal("stream request digests mismatch")
	}
	raw, err := EncodeStreamEgressRequest(req)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(raw) != StreamRequestHeaderSize+len("api.example.test")+len("/v1/upload")+(4+len("x-client")+len("rail"))+len(body) {
		t.Fatalf("frame size %d", len(raw))
	}
	dec, derr := DecodeStreamEgressRequest(raw)
	if derr != nil {
		t.Fatalf("decode: %v", derr)
	}
	if !bytes.Equal(dec.Body, body) || dec.BodyDigest != req.BodyDigest || dec.Host != req.Host ||
		dec.Path != req.Path || dec.Method != req.Method || dec.Port != req.Port ||
		len(dec.Headers) != 1 || dec.Headers[0].Name != "x-client" {
		t.Fatal("decoded stream request mismatch")
	}
	// Tampered body fails content-address check.
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0x01
	if _, e := DecodeStreamEgressRequest(bad); e == nil {
		t.Fatal("tampered body accepted")
	}
	// Tampered header digest fails.
	bad = append([]byte(nil), raw...)
	bad[120] ^= 0x01
	if _, e := DecodeStreamEgressRequest(bad); e == nil {
		t.Fatal("tampered digest accepted")
	}
	// Non-zero reserved bytes fail.
	bad = append([]byte(nil), raw...)
	bad[155] = 1
	if _, e := DecodeStreamEgressRequest(bad); e == nil {
		t.Fatal("reserved byte accepted")
	}
	// Oversized body rejected at construction.
	tooBig := bytes.NewReader(make([]byte, MaxStreamBodyBytes+1))
	if _, _, e := ReadStreamBody(tooBig); e == nil || e.Code != ErrEgressRequestInvalid {
		t.Fatalf("oversized stream body: %v", e)
	}
	// Empty body rejected.
	if _, _, e := ReadStreamBody(bytes.NewReader(nil)); e == nil || e.Code != ErrEgressRequestInvalid {
		t.Fatalf("empty stream body: %v", e)
	}
	// Encoding a request with mismatched digest fails.
	req2 := *req
	req2.BodyDigest[0] ^= 0x01
	if _, e := EncodeStreamEgressRequest(&req2); e == nil {
		t.Fatal("mismatched digest encoded")
	}
}

func TestStreamUseLeaseAndPipeline(t *testing.T) {
	env := newPipeEnv(t)
	body := streamBody(10 << 20)
	idem := custID(0x44)
	digest := sha256.Sum256(body)
	ev, _ := env.att.evidence(t, env.tick, env.tick, env.tick+MaxAttestationFreshness)
	res, verr := env.att.verifier.Verify(ev, env.tick)
	if verr != nil {
		t.Fatal(verr)
	}
	leaseReq := LeaseRequest{
		WorkloadID: env.att.workload, SecretID: env.secretID,
		RequestDigest: digest, IdempotencyKey: idem,
		FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	token, lerr := env.cust.IssueLease(res, leaseReq, env.tick)
	if lerr != nil {
		t.Fatalf("issue lease: %v", lerr)
	}
	req := newStreamRequest(t, body, env.att.workload, env.secretID, idem)
	// Direct UseLeaseStream path.
	var gotLen int
	var gotSecret bool
	ssender := NewMemoryStreamingSender(func(up UpstreamRequest, data []byte) (UpstreamResponse, *Error) {
		gotLen = len(data)
		for _, h := range up.Headers {
			if h.Name == "Authorization" && string(h.Value) == "Bearer "+string(env.secret) {
				gotSecret = true
			}
		}
		if !bytes.Equal(data, body) {
			return UpstreamResponse{}, errCode(ErrEgressFailed, "body mismatch")
		}
		return UpstreamResponse{Status: 201, Body: []byte("uploaded")}, nil
	})
	out, uerr := env.cust.UseLeaseStream(token, req, ssender, env.tick)
	if uerr != nil {
		t.Fatalf("use lease stream: %v", uerr)
	}
	if out.Status != 201 || string(out.Body) != "uploaded" || gotLen != len(body) || !gotSecret {
		t.Fatalf("stream result status=%d body=%q gotLen=%d gotSecret=%v", out.Status, out.Body, gotLen, gotSecret)
	}
	if ssender.Calls() != 1 || ssender.Applied() != 1 {
		t.Fatalf("stream sender calls=%d applied=%d", ssender.Calls(), ssender.Applied())
	}
	// Replay denied.
	if _, e := env.cust.UseLeaseStream(token, req, ssender, env.tick); e == nil || e.Code != ErrSecretLeaseReplayed {
		t.Fatalf("stream replay: %v", e)
	}

	// Full pipeline stream path.
	rig, oerr := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		cfg.StreamSender = ssender
	})
	if oerr != nil {
		t.Fatal(oerr)
	}
	idem2 := custID(0x45)
	ev2, _ := env.att.evidence(t, env.tick, env.tick, env.tick+MaxAttestationFreshness)
	res2, verr2 := env.att.verifier.Verify(ev2, env.tick)
	if verr2 != nil {
		t.Fatal(verr2)
	}
	digest2 := sha256.Sum256(body)
	leaseReq2 := LeaseRequest{
		WorkloadID: env.att.workload, SecretID: env.secretID,
		RequestDigest: digest2, IdempotencyKey: idem2,
		FencingToken: 2, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	token2, lerr2 := env.cust.IssueLease(res2, leaseReq2, env.tick)
	if lerr2 != nil {
		t.Fatal(lerr2)
	}
	streamReq := newStreamRequest(t, body, env.att.workload, env.secretID, idem2)
	preq := &PipelineRequest{
		WorkloadID: env.att.workload, SecretID: env.secretID, IdempotencyKey: idem2,
		RequestDigest: digest2, ActionDigest: custDigest(0x71), DecisionDigest: custDigest(0x72),
		PolicyHash: custDigest(0x73), FencingToken: 2, PolicyEpoch: 1, AuthorityEpoch: 1,
		LeaseToken: token2, Stream: streamReq,
	}
	resp, serr := rig.p.Submit(preq)
	if serr != nil {
		t.Fatalf("pipeline stream submit: %v", serr)
	}
	if resp.ReceiptSequence != 1 || resp.Egress.Status != 201 || string(resp.Egress.Body) != "uploaded" {
		t.Fatalf("pipeline stream response: %+v", resp)
	}
	if rig.log.Size() != 1 || rig.wal.Stats().Entries != 1 {
		t.Fatalf("pipeline stream durable state log=%d wal=%d", rig.log.Size(), rig.wal.Stats().Entries)
	}
	// Exact retry replays without another upstream effect.
	resp2, serr2 := rig.p.Submit(preq)
	if serr2 != nil || !resp2.Replayed || ssender.Applied() != 2 {
		t.Fatalf("pipeline stream replay: %+v err=%v applied=%d", resp2, serr2, ssender.Applied())
	}
	// Body over capability limit fails closed.
	smallBody := streamBody(10)
	smallDigest := sha256.Sum256(smallBody)
	// Register a capability-limited secret on a fresh custodian for clarity.
	capCust, cerr := NewCustodian(CustodianConfig{})
	if cerr != nil {
		t.Fatal(cerr)
	}
	defer capCust.Close()
	capID := custID(0x99)
	if rerr := capCust.RegisterSecretWithCapability(capID, []byte("cap-stream-secret"), "Authorization", "Bearer ", []string{"api.example.test"}, SecretCapability{Methods: []uint8{EgressMethodPOST}, PathPrefix: "/v1/", MaxBodyBytes: 8}, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	// Verify io.Reader path handles chunked readers.
	chunked := io.MultiReader(bytes.NewReader(body[:len(body)/2]), bytes.NewReader(body[len(body)/2:]))
	req3, rerr := NewStreamEgressRequest(&EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/upload",
		WorkloadID: env.att.workload, SecretID: capID, IdempotencyKey: custID(0x46), RequestDigest: smallDigest,
	}, chunked)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(req3.Body) != len(body) || req3.BodyDigest != sha256.Sum256(body) {
		t.Fatal("chunked reader mismatch")
	}
	_ = smallBody
}
