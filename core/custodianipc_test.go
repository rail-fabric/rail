// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func ipcEchoSender() *MemorySender {
	return NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		var cred []byte
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				cred = h.Value
			}
		}
		return UpstreamResponse{
			Status: 200,
			Headers: []EgressHeader{
				{Name: "content-type", Value: "application/json"},
				{Name: "x-echo", Value: string(cred)},
				{Name: "set-cookie", Value: "session=abc"},
			},
			Body: append([]byte("echo:"), cred...),
		}, nil
	})
}

func ipcIssueFrame(t *testing.T, env *custodianEnv, server *CustodianServer, nowTick uint64, idemByte byte, fencing uint64) ([]byte, LeaseRequest) {
	t.Helper()
	challengeFrame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 1, WorkloadID: env.att.workload,
	})
	if err != nil {
		t.Fatal(err)
	}
	respBytes := server.Handle(challengeFrame, nowTick)
	resp, derr := DecodeCustodianFrame(respBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if resp.Kind != CustodianFrameKindResponse || resp.Op != CustodianOpChallenge || resp.Status != CustodianStatusOK || len(resp.Payload) != 24 {
		t.Fatalf("challenge response: %+v", resp)
	}
	var nonce [16]byte
	copy(nonce[:], resp.Payload[0:16])
	expires := binary.LittleEndian.Uint64(resp.Payload[16:24])
	if expires != nowTick+MaxChallengeTTL {
		t.Fatalf("challenge expiry %d", expires)
	}
	ev, serr := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: env.att.workload, Measurement: env.att.measurement, Nonce: nonce,
		IssuedTick: nowTick, ExpiresTick: nowTick + MaxAttestationFreshness,
	}, env.att.attPriv)
	if serr != nil {
		t.Fatal(serr)
	}
	req := env.leaseReq(idemByte, fencing)
	payload, perr := BuildIssueLeasePayload(req.SecretID, req.RequestDigest, req.IdempotencyKey, req.FencingToken, req.PolicyEpoch, req.AuthorityEpoch, ev)
	if perr != nil {
		t.Fatal(perr)
	}
	frame, ferr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpIssueLease, RequestID: 2, WorkloadID: env.att.workload, Payload: payload,
	})
	if ferr != nil {
		t.Fatal(ferr)
	}
	out := server.Handle(frame, nowTick)
	leaseResp, lerr := DecodeCustodianFrame(out)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if leaseResp.Status != CustodianStatusOK || leaseResp.Op != CustodianOpIssueLease || len(leaseResp.Payload) != SecretLeaseSize {
		t.Fatalf("issue lease response: %+v", leaseResp)
	}
	return leaseResp.Payload, req
}

func TestCustodianFrameLayoutAndRoundTrip(t *testing.T) {
	var workload [16]byte
	for i := range workload {
		workload[i] = byte(0x20 + i)
	}
	frame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 0x0102030405060708, WorkloadID: workload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != CustodianFrameHeaderSize {
		t.Fatalf("frame length %d", len(frame))
	}
	if string(frame[0:8]) != CustodianFrameMagic || frame[8] != CustodianFrameVersion || frame[9] != CustodianFrameKindRequest ||
		frame[10] != CustodianOpChallenge || frame[11] != 0 || le32(frame[12:16]) != CustodianFrameHeaderSize ||
		binary.LittleEndian.Uint64(frame[16:24]) != 0x0102030405060708 || le16(frame[24:26]) != 0 || le16(frame[26:28]) != 0 ||
		le32(frame[28:32]) != 0 {
		t.Fatal("frame header layout")
	}
	if !bytes.Equal(frame[32:48], workload[:]) {
		t.Fatal("workload field")
	}
	for i := 48; i < 64; i++ {
		if frame[i] != 0 {
			t.Fatal("reserved bytes not zero")
		}
	}
	dec, derr := DecodeCustodianFrame(frame)
	if derr != nil {
		t.Fatal(derr)
	}
	if dec.Kind != CustodianFrameKindRequest || dec.Op != CustodianOpChallenge || dec.RequestID != 0x0102030405060708 || dec.WorkloadID != workload {
		t.Fatalf("decoded frame mismatch: %+v", dec)
	}
	re, rerr := EncodeCustodianFrame(dec)
	if rerr != nil || !bytes.Equal(re, frame) {
		t.Fatalf("re-encode mismatch: %v", rerr)
	}
	// Response with payload.
	respFrame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, RequestID: 9,
		Status: CustodianStatusOK, Payload: []byte{1, 1, 0, 0, 0, 0, 0, 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, derr := DecodeCustodianFrame(respFrame)
	if derr != nil {
		t.Fatal(derr)
	}
	if resp.Kind != CustodianFrameKindResponse || resp.Status != CustodianStatusOK || len(resp.Payload) != 8 || resp.RequestID != 9 {
		t.Fatalf("response decode: %+v", resp)
	}
	denied, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindResponse, Op: CustodianOpIssueLease, RequestID: 3, WorkloadID: workload,
		Status: CustodianStatusDenied, Reason: uint16(ReasonSecretLeaseInvalid),
	})
	if err != nil {
		t.Fatal(err)
	}
	dd, derr := DecodeCustodianFrame(denied)
	if derr != nil {
		t.Fatal(derr)
	}
	if dd.Status != CustodianStatusDenied || dd.Reason != uint16(ReasonSecretLeaseInvalid) || len(dd.Payload) != 0 {
		t.Fatalf("denied response decode: %+v", dd)
	}
}

func TestCustodianFrameRejections(t *testing.T) {
	var workload [16]byte
	workload[0] = 0x42
	validReq, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 5, WorkloadID: workload,
	})
	if err != nil {
		t.Fatal(err)
	}
	validHealth := BuildHealthRequestFrame(6)
	mutate := func(base []byte, fn func([]byte)) []byte {
		out := append([]byte(nil), base...)
		fn(out)
		return out
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"short", validReq[:CustodianFrameHeaderSize-1]},
		{"too long", make([]byte, CustodianFrameMaxBytes+1)},
		{"magic", mutate(validReq, func(b []byte) { b[0] = 'X' })},
		{"version", mutate(validReq, func(b []byte) { b[8] = 2 })},
		{"kind", mutate(validReq, func(b []byte) { b[9] = 3 })},
		{"op low", mutate(validReq, func(b []byte) { b[10] = 0 })},
		{"op high", mutate(validReq, func(b []byte) { b[10] = 6 })},
		{"flags", mutate(validReq, func(b []byte) { b[11] = 1 })},
		{"total len", mutate(validReq, func(b []byte) { b[12]++ })},
		{"reserved", mutate(validReq, func(b []byte) { b[50] = 1 })},
		{"payload len", mutate(validReq, func(b []byte) { b[28] = 1 })},
		{"request reason", mutate(validReq, func(b []byte) { b[24] = 1 })},
		{"request status", mutate(validReq, func(b []byte) { b[26] = 1 })},
		{"zero workload challenge", mutate(validReq, func(b []byte) { clear(b[32:48]) })},
		{"challenge with payload", mutate(validReq, func(b []byte) { b[28] = 1; b[12] = byte(CustodianFrameHeaderSize + 1) })[:0]},
	}
	// Challenge with payload needs matching total/payload length.
	extra := append(append([]byte(nil), validReq...), 0xaa)
	binary.LittleEndian.PutUint32(extra[12:16], uint32(len(extra)))
	binary.LittleEndian.PutUint32(extra[28:32], 1)
	cases[len(cases)-1].data = extra
	for _, tc := range cases {
		if _, derr := DecodeCustodianFrame(tc.data); derr == nil || derr.Code != ErrMalformed {
			t.Fatalf("%s: got %v", tc.name, derr)
		}
	}
	if dec, derr := DecodeCustodianFrame(validHealth); derr != nil || dec.Op != CustodianOpHealth {
		t.Fatalf("health frame: %v", derr)
	}

	// Frame-level validation rejections on encode.
	bad := []*CustodianFrame{
		nil,
		{Kind: 0, Op: CustodianOpHealth},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpHealth, Status: 1},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpHealth, Reason: 1},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, Status: 2},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, Status: CustodianStatusOK, Reason: 1},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, Status: CustodianStatusDenied},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, Status: CustodianStatusDenied, Reason: 1, Payload: []byte{1}},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpIssueLease, WorkloadID: workload, Payload: make([]byte, 251)},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, WorkloadID: workload, Payload: make([]byte, SecretLeaseSize+EgressRequestHeaderSize-1)},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpRotateSecret, WorkloadID: workload, Payload: make([]byte, 22)},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpChallenge, Status: CustodianStatusOK, WorkloadID: workload, Payload: make([]byte, 23)},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpIssueLease, Status: CustodianStatusOK, WorkloadID: workload, Payload: make([]byte, 191)},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpJITCall, Status: CustodianStatusOK, WorkloadID: workload, Payload: make([]byte, 31)},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpRotateSecret, Status: CustodianStatusOK, WorkloadID: workload, Payload: []byte{1}},
		{Kind: CustodianFrameKindResponse, Op: CustodianOpHealth, Status: CustodianStatusOK, Payload: make([]byte, 7)},
		{Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, WorkloadID: workload, Payload: make([]byte, CustodianFrameMaxPayload+1)},
	}
	for i, f := range bad {
		if _, err := EncodeCustodianFrame(f); err == nil || err.Code != ErrMalformed {
			t.Fatalf("bad frame %d accepted: %v", i, err)
		}
	}
}

func TestCustodianIPCServerFlow(t *testing.T) {
	env := newCustodianEnv(t)
	sender := ipcEchoSender()
	server, err := NewCustodianServer(CustodianServerConfig{
		Custodian: env.cust, Verifier: env.att.verifier, Sender: sender,
	})
	if err != nil {
		t.Fatal(err)
	}
	const now = uint64(1000)
	leaseToken, req := ipcIssueFrame(t, env, server, now, 0x91, 21)
	if bytes.Contains(leaseToken, env.secret) {
		t.Fatal("lease response contains secret bytes")
	}
	eg := egressFor(env.att.workload, env.secretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	egBytes, eerr := EncodeEgressRequest(eg)
	if eerr != nil {
		t.Fatal(eerr)
	}
	jitPayload, perr := BuildJITCallPayload(leaseToken, egBytes)
	if perr != nil {
		t.Fatal(perr)
	}
	jitFrame, ferr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 3, WorkloadID: env.att.workload, Payload: jitPayload,
	})
	if ferr != nil {
		t.Fatal(ferr)
	}
	jitRespBytes := server.Handle(jitFrame, now+1)
	if bytes.Contains(jitRespBytes, env.secret) {
		t.Fatal("JIT response contains secret bytes")
	}
	jitResp, derr := DecodeCustodianFrame(jitRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if jitResp.Status != CustodianStatusOK || jitResp.Op != CustodianOpJITCall || jitResp.RequestID != 3 {
		t.Fatalf("jit response frame: %+v", jitResp)
	}
	egResp, rerr := DecodeEgressResponse(jitResp.Payload)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if egResp.Status != 200 || string(egResp.Body) != "echo:[REDACTED]" {
		t.Fatalf("jit response: %+v", egResp)
	}
	for _, h := range egResp.Headers {
		if h.Name == "set-cookie" {
			t.Fatal("set-cookie not stripped")
		}
		if bytes.Contains([]byte(h.Value), env.secret) {
			t.Fatal("response header leaked secret")
		}
	}
	// Replaying the same JIT call fails with SECRET_LEASE_REPLAYED.
	replayRespBytes := server.Handle(jitFrame, now+2)
	replayResp, derr := DecodeCustodianFrame(replayRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if replayResp.Status != CustodianStatusDenied || replayResp.Reason != uint16(ReasonSecretLeaseReplayed) || len(replayResp.Payload) != 0 {
		t.Fatalf("replay response: %+v", replayResp)
	}
	if bytes.Contains(replayRespBytes, env.secret) {
		t.Fatal("replay denial contains secret bytes")
	}

	// JIT call with a workload id that does not match the frame is denied.
	otherWorkload := custID(0x77)
	badFrame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 4, WorkloadID: otherWorkload, Payload: jitPayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	badRespBytes := server.Handle(badFrame, now+3)
	badResp, derr := DecodeCustodianFrame(badRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if badResp.Status != CustodianStatusDenied || badResp.Reason != uint16(ReasonEgressRequestInvalid) {
		t.Fatalf("workload mismatch response: %+v", badResp)
	}

	// Rotation over IPC is disabled by default.
	rotatePayload, rperr := BuildRotateSecretPayload(env.secretID, []byte("new-secret-material-0000"), "Authorization", "Bearer ", []string{"api.example.test"})
	if rperr != nil {
		t.Fatal(rperr)
	}
	rotateFrame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpRotateSecret, RequestID: 5, WorkloadID: env.att.workload, Payload: rotatePayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	rotRespBytes := server.Handle(rotateFrame, now+4)
	if bytes.Contains(rotRespBytes, []byte("new-secret-material-0000")) {
		t.Fatal("rotate denial echoed secret material")
	}
	rotResp, derr := DecodeCustodianFrame(rotRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if rotResp.Status != CustodianStatusDenied || rotResp.Reason != uint16(ReasonCustodianDenied) {
		t.Fatalf("rotate disabled response: %+v", rotResp)
	}

	// Health reports locked memory and counts.
	healthBytes := server.Handle(BuildHealthRequestFrame(6), now+5)
	health, derr := DecodeCustodianFrame(healthBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if health.Status != CustodianStatusOK || len(health.Payload) != 8 || health.Payload[0] != 1 || health.Payload[1] != 1 ||
		le16(health.Payload[2:4]) != 1 || le16(health.Payload[4:6]) != 1 || le16(health.Payload[6:8]) != 0 {
		t.Fatalf("health response: %+v payload=%x", health, health.Payload)
	}

	// Malformed frame yields a canonical denied health response preserving the
	// request id when the magic is intact.
	garbage := append([]byte(nil), jitFrame[:CustodianFrameHeaderSize]...)
	garbage[11] = 1 // nonzero flags
	rawRespBytes := server.Handle(garbage, now+6)
	rawResp, derr := DecodeCustodianFrame(rawRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if rawResp.Status != CustodianStatusDenied || rawResp.Op != CustodianOpHealth || rawResp.RequestID != 3 || rawResp.Reason != uint16(ReasonMalformed) {
		t.Fatalf("raw denial: %+v", rawResp)
	}
	// Completely invalid input still produces a canonical denial.
	tinyRespBytes := server.Handle([]byte("x"), now+7)
	tinyResp, derr := DecodeCustodianFrame(tinyRespBytes)
	if derr != nil || tinyResp.Status != CustodianStatusDenied || tinyResp.RequestID != 0 {
		t.Fatalf("tiny denial: %+v %v", tinyResp, derr)
	}
	// A response frame sent as a request is rejected.
	respAsReqBytes := server.Handle(healthBytes, now+8)
	respAsReq, derr := DecodeCustodianFrame(respAsReqBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if respAsReq.Status != CustodianStatusDenied || respAsReq.Reason != uint16(ReasonMalformed) {
		t.Fatalf("response-as-request: %+v", respAsReq)
	}

	handled, denied := server.Stats()
	if handled != 10 || denied != 6 {
		t.Fatalf("server stats handled=%d denied=%d", handled, denied)
	}
}

func TestCustodianIPCServerRotationAndMissingDeps(t *testing.T) {
	env := newCustodianEnv(t)
	sender := ipcEchoSender()
	server, err := NewCustodianServer(CustodianServerConfig{
		Custodian: env.cust, Verifier: env.att.verifier, Sender: sender, AllowRotateOverIPC: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	const now = uint64(1000)
	oldLease, req := ipcIssueFrame(t, env, server, now, 0x92, 22)
	newMaterial := []byte("rotated-over-ipc-material-5555")
	payload, perr := BuildRotateSecretPayload(env.secretID, newMaterial, "Authorization", "Bearer ", []string{"api.example.test"})
	if perr != nil {
		t.Fatal(perr)
	}
	frame, ferr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpRotateSecret, RequestID: 10, WorkloadID: env.att.workload, Payload: payload,
	})
	if ferr != nil {
		t.Fatal(ferr)
	}
	respBytes := server.Handle(frame, now+10)
	if bytes.Contains(respBytes, newMaterial) {
		t.Fatal("rotate response leaked material")
	}
	resp, derr := DecodeCustodianFrame(respBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if resp.Status != CustodianStatusOK || resp.Op != CustodianOpRotateSecret || len(resp.Payload) != 0 {
		t.Fatalf("rotate response: %+v", resp)
	}
	// Old lease is invalid after rotation.
	eg := egressFor(env.att.workload, env.secretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	egBytes, eerr := EncodeEgressRequest(eg)
	if eerr != nil {
		t.Fatal(eerr)
	}
	jitPayload, jperr := BuildJITCallPayload(oldLease, egBytes)
	if jperr != nil {
		t.Fatal(jperr)
	}
	jitFrame, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 11, WorkloadID: env.att.workload, Payload: jitPayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldRespBytes := server.Handle(jitFrame, now+11)
	oldResp, derr := DecodeCustodianFrame(oldRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if oldResp.Status != CustodianStatusDenied || oldResp.Reason != uint16(ReasonSecretLeaseInvalid) {
		t.Fatalf("old lease after rotation: %+v", oldResp)
	}
	// New lease injects the rotated material.
	newLease, req2 := ipcIssueFrame(t, env, server, now+20, 0x93, 23)
	eg2 := egressFor(env.att.workload, env.secretID, req2.IdempotencyKey, req2.RequestDigest, "api.example.test")
	eg2Bytes, eerr2 := EncodeEgressRequest(eg2)
	if eerr2 != nil {
		t.Fatal(eerr2)
	}
	jitPayload2, jperr2 := BuildJITCallPayload(newLease, eg2Bytes)
	if jperr2 != nil {
		t.Fatal(jperr2)
	}
	jitFrame2, err := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 12, WorkloadID: env.att.workload, Payload: jitPayload2,
	})
	if err != nil {
		t.Fatal(err)
	}
	newRespBytes := server.Handle(jitFrame2, now+21)
	newResp, derr := DecodeCustodianFrame(newRespBytes)
	if derr != nil {
		t.Fatal(derr)
	}
	if newResp.Status != CustodianStatusOK {
		t.Fatalf("new lease jit: %+v", newResp)
	}
	egResp, rerr := DecodeEgressResponse(newResp.Payload)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(egResp.Body) != "echo:[REDACTED]" || bytes.Contains(newResp.Payload, newMaterial) {
		t.Fatalf("new material response: %q", egResp.Body)
	}
	if sender.Applied() != 1 || sender.Calls() != 1 {
		t.Fatalf("sender calls=%d applied=%d", sender.Calls(), sender.Applied())
	}

	// Server without verifier or sender denies cleanly.
	bare, berr := NewCustodianServer(CustodianServerConfig{Custodian: env.cust})
	if berr != nil {
		t.Fatal(berr)
	}
	chFrame, _ := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 20, WorkloadID: env.att.workload,
	})
	chResp, derr := DecodeCustodianFrame(bare.Handle(chFrame, now))
	if derr != nil || chResp.Status != CustodianStatusDenied || chResp.Reason != uint16(ReasonCustodianDenied) {
		t.Fatalf("missing verifier: %+v %v", chResp, derr)
	}
	if _, err := NewCustodianServer(CustodianServerConfig{}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("server without custodian accepted")
	}
}

func TestCustodianIPCPayloadBuilders(t *testing.T) {
	if _, err := BuildIssueLeasePayload(custID(1), custDigest(1), custID(2), 1, 1, 1, make([]byte, 159)); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("issue payload bad evidence: %v", err)
	}
	payload, err := BuildIssueLeasePayload(custID(1), custDigest(1), custID(2), 7, 8, 9, make([]byte, AttestationEvidenceSize))
	if err != nil || len(payload) != 252 {
		t.Fatalf("issue payload: %v len=%d", err, len(payload))
	}
	if le32(payload[88:92]) != AttestationEvidenceSize || binary.LittleEndian.Uint64(payload[64:72]) != 7 ||
		binary.LittleEndian.Uint64(payload[72:80]) != 8 || binary.LittleEndian.Uint64(payload[80:88]) != 9 {
		t.Fatal("issue payload layout")
	}
	if _, err := BuildRotateSecretPayload([16]byte{}, []byte("m"), "Authorization", "", []string{"api.example.test"}); err == nil || err.Code != ErrCustodianDenied {
		t.Fatal("rotate payload zero id accepted")
	}
	if _, err := BuildRotateSecretPayload(custID(1), nil, "Authorization", "", []string{"api.example.test"}); err == nil || err.Code != ErrCustodianDenied {
		t.Fatal("rotate payload empty material accepted")
	}
	if _, err := BuildRotateSecretPayload(custID(1), []byte("m"), "Authorization", "", nil); err == nil || err.Code != ErrCustodianDenied {
		t.Fatal("rotate payload empty hosts accepted")
	}
	if _, err := BuildRotateSecretPayload(custID(1), []byte("m"), "Authorization", "", []string{""}); err == nil || err.Code != ErrCustodianDenied {
		t.Fatal("rotate payload empty host accepted")
	}
	rp, err := BuildRotateSecretPayload(custID(1), []byte("material"), "X-API-Key", "K ", []string{"api.example.test", "b.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if le32(rp[16:20]) != 8 || string(rp[20:28]) != "material" || rp[28] != byte(len("X-API-Key")) || rp[29+len("X-API-Key")] != 2 {
		t.Fatal("rotate payload layout")
	}
	if _, err := BuildJITCallPayload(make([]byte, SecretLeaseSize-1), make([]byte, EgressRequestHeaderSize)); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatal("jit payload short lease accepted")
	}
	if _, err := BuildJITCallPayload(make([]byte, SecretLeaseSize), make([]byte, EgressRequestHeaderSize-1)); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatal("jit payload short request accepted")
	}
	if _, err := BuildJITCallPayload(make([]byte, SecretLeaseSize), make([]byte, EgressRequestMaxBytes+1)); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatal("jit payload oversize request accepted")
	}
	// Combined payload must stay within the IPC frame payload bound.
	if _, err := BuildJITCallPayload(make([]byte, SecretLeaseSize), make([]byte, CustodianFrameMaxPayload-SecretLeaseSize+1)); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatal("jit payload oversize combined accepted")
	}
	jp, err := BuildJITCallPayload(make([]byte, SecretLeaseSize), make([]byte, EgressRequestHeaderSize))
	if err != nil || len(jp) != SecretLeaseSize+EgressRequestHeaderSize {
		t.Fatalf("jit payload: %v len=%d", err, len(jp))
	}
	hf := BuildHealthRequestFrame(42)
	dec, derr := DecodeCustodianFrame(hf)
	if derr != nil || dec.Op != CustodianOpHealth || dec.RequestID != 42 || dec.Kind != CustodianFrameKindRequest {
		t.Fatalf("health frame builder: %+v %v", dec, derr)
	}
}
