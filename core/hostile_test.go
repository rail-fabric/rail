// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The hostile-root test runs the custodian in a separate OS process and has
// the workload-side process exchange only canonical IPC frames with it. Every
// byte received from the custodian process is scanned for the secret.

const (
	hostileHelperEnv    = "RAIL_HOSTILE_HELPER"
	hostileSecretEnv    = "RAIL_HOSTILE_SECRET"
	hostileTestSecret   = "rail-hostile-root-secret-material-42"
	hostileTestWorkload = byte(0x10)
	hostileTestSecretID = byte(0x51)
	hostileTestNowTick  = uint64(1000)
)

func hostileWriteFrame(w io.Writer, b []byte) error {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func hostileReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || n > 1<<20 {
		return nil, fmt.Errorf("invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func hostileKeys() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for j := range seed {
		seed[j] = 0x31 + byte(j)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func hostileIDs() (workload, secretID [16]byte, measurement [32]byte) {
	for i := 0; i < 16; i++ {
		workload[i] = hostileTestWorkload + byte(i)
		secretID[i] = hostileTestSecretID + byte(i)
	}
	for i := 0; i < 32; i++ {
		measurement[i] = byte(0x40 + i)
	}
	return
}

// TestHostileRootHelperProcess is the custodian-side child process. It is a
// no-op unless started by TestHostileRootSeparateProcessIPC.
func TestHostileRootHelperProcess(t *testing.T) {
	if os.Getenv(hostileHelperEnv) != "1" {
		return
	}
	fail := func(format string, args ...interface{}) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
		os.Exit(1)
	}
	secret := []byte(os.Getenv(hostileSecretEnv))
	if len(secret) == 0 {
		fail("missing helper secret")
	}
	workload, secretID, measurement := hostileIDs()
	attPub, _ := hostileKeys()
	var key [32]byte
	for i := range key {
		key[i] = byte(0x3c + i)
	}
	cust, cerr := NewCustodian(CustodianConfig{LeaseKey: key})
	if cerr != nil {
		fail("custodian: %v", cerr)
	}
	if rerr := cust.RegisterSecret(secretID, secret, "Authorization", "Bearer ", []string{"api.example.test"}, hostileTestNowTick); rerr != nil {
		fail("register secret: %v", rerr)
	}
	verifier, verr := NewAttestationVerifier(AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{attPub}, ReferenceMeasurements: [][32]byte{measurement},
	})
	if verr != nil {
		fail("verifier: %v", verr)
	}
	server, serr := NewCustodianServer(CustodianServerConfig{
		Custodian: cust, Verifier: verifier, Sender: ipcEchoSender(),
	})
	if serr != nil {
		fail("server: %v", serr)
	}
	_ = workload
	for {
		frame, err := hostileReadFrame(os.Stdin)
		if err != nil {
			break
		}
		resp := server.Handle(frame, hostileTestNowTick)
		if err := hostileWriteFrame(os.Stdout, resp); err != nil {
			fail("write response: %v", err)
		}
	}
	if cerr := cust.Close(); cerr != nil {
		fail("close custodian: %v", cerr)
	}
	os.Exit(0)
}

func TestHostileRootSeparateProcessIPC(t *testing.T) {
	secret := []byte(hostileTestSecret)
	workload, secretID, measurement := hostileIDs()
	_, attPriv := hostileKeys()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHostileRootHelperProcess$")
	cmd.Env = append(os.Environ(), hostileHelperEnv+"=1", hostileSecretEnv+"="+string(secret))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Bound the child lifetime so a protocol bug cannot hang the suite.
	timer := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	defer func() {
		_ = stdin.Close()
	}()

	var received []byte
	exchange := func(frame []byte) *CustodianFrame {
		t.Helper()
		if bytes.Contains(frame, secret) {
			t.Fatal("outgoing request frame contains secret bytes")
		}
		if werr := hostileWriteFrame(stdin, frame); werr != nil {
			t.Fatalf("write frame: %v", werr)
		}
		respBytes, rerr := hostileReadFrame(stdout)
		if rerr != nil {
			t.Fatalf("read response: %v", rerr)
		}
		received = append(received, respBytes...)
		resp, derr := DecodeCustodianFrame(respBytes)
		if derr != nil {
			t.Fatalf("response decode: %v", derr)
		}
		return resp
	}

	// 1. CHALLENGE.
	challengeFrame, cerr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 1, WorkloadID: workload,
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	chResp := exchange(challengeFrame)
	if chResp.Status != CustodianStatusOK || chResp.Op != CustodianOpChallenge || len(chResp.Payload) != 24 {
		t.Fatalf("challenge response: %+v", chResp)
	}
	var nonce [16]byte
	copy(nonce[:], chResp.Payload[0:16])

	// 2. ISSUE_LEASE with signed attestation evidence.
	ev, serr := SignAttestationEvidence(&AttestationEvidence{
		WorkloadID: workload, Measurement: measurement, Nonce: nonce,
		IssuedTick: hostileTestNowTick, ExpiresTick: hostileTestNowTick + MaxAttestationFreshness,
	}, attPriv)
	if serr != nil {
		t.Fatal(serr)
	}
	idem := custID(0x61)
	rd := custDigest(0x62)
	leasePayload, perr := BuildIssueLeasePayload(secretID, rd, idem, 1, 1, 1, ev)
	if perr != nil {
		t.Fatal(perr)
	}
	issueFrame, cerr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpIssueLease, RequestID: 2, WorkloadID: workload, Payload: leasePayload,
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	issueResp := exchange(issueFrame)
	if issueResp.Status != CustodianStatusOK || len(issueResp.Payload) != SecretLeaseSize {
		t.Fatalf("issue lease response: %+v", issueResp)
	}
	leaseToken := append([]byte(nil), issueResp.Payload...)
	if bytes.Contains(leaseToken, secret) {
		t.Fatal("lease response contains secret bytes")
	}

	// 3. JIT_CALL.
	eg := egressFor(workload, secretID, idem, rd, "api.example.test")
	egBytes, eerr := EncodeEgressRequest(eg)
	if eerr != nil {
		t.Fatal(eerr)
	}
	jitPayload, jperr := BuildJITCallPayload(leaseToken, egBytes)
	if jperr != nil {
		t.Fatal(jperr)
	}
	jitFrame, cerr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 3, WorkloadID: workload, Payload: jitPayload,
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	jitResp := exchange(jitFrame)
	if jitResp.Status != CustodianStatusOK || jitResp.Op != CustodianOpJITCall {
		t.Fatalf("jit response: %+v", jitResp)
	}
	egResp, derr := DecodeEgressResponse(jitResp.Payload)
	if derr != nil {
		t.Fatal(derr)
	}
	if egResp.Status != 200 || string(egResp.Body) != "echo:[REDACTED]" {
		t.Fatalf("jit egress response: %+v", egResp)
	}
	for _, h := range egResp.Headers {
		if h.Name == "set-cookie" {
			t.Fatal("set-cookie header leaked through custodian")
		}
		if bytes.Contains([]byte(h.Value), secret) {
			t.Fatal("response header contains secret bytes")
		}
	}

	// 4. Replay of the same JIT call is denied over the process boundary.
	replayResp := exchange(jitFrame)
	if replayResp.Status != CustodianStatusDenied || replayResp.Reason != uint16(ReasonSecretLeaseReplayed) {
		t.Fatalf("replay response: %+v", replayResp)
	}

	// Close the child and scan every byte the workload process received from
	// the custodian (all response frames) for the raw secret.
	if cerr := stdin.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	rest, _ := io.ReadAll(stdout)
	received = append(received, rest...)
	if werr := cmd.Wait(); werr != nil {
		t.Fatalf("helper process failed: %v", werr)
	}
	if len(received) == 0 {
		t.Fatal("no custodian bytes observed")
	}
	if bytes.Contains(received, secret) {
		t.Fatal("raw secret bytes observed in separate-process IPC stream")
	}
	// The workload-side request frames and lease token must also be clean.
	for _, buf := range [][]byte{leaseToken, egBytes, jitPayload} {
		if bytes.Contains(buf, secret) {
			t.Fatal("secret bytes observed in workload-side buffers")
		}
	}
}
