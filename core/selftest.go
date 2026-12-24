// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"
)

type SelfTestConfig struct {
	ExternalIsolation bool
	// ForceMemoryLockFailure is a test-only switch that reports the memory
	// locking check as failed.
	ForceMemoryLockFailure bool
	NowTick                uint64
}

type SelfTestCheck struct {
	Name   string
	Passed bool
	Detail string
}

type SelfTestReport struct {
	Passed             bool
	Checks             []SelfTestCheck
	DurationTicks      uint64
	I1BoundaryVerified bool
	I4Verified         bool
	MemoryLocked       bool
	ExternalIsolation  bool
}

type failingWitness struct {
	code string
}

func (f failingWitness) Cosign(body []byte, deadlineTick uint64) ([]byte, *Error) {
	return nil, errCode(f.code, "witness unavailable")
}

func selfTestEntry(seq uint64, prev [32]byte, idemSeed byte) ([]byte, *Error) {
	var idem [16]byte
	idem[0] = idemSeed
	idem[15] = 0x5a
	e := &ReceiptEntry{
		PrevEntryHash:  prev,
		Sequence:       seq,
		FencingToken:   seq,
		IdempotencyKey: idem,
		AuthorityEpoch: 1,
		OutcomeCode:    OutcomeCommitted,
	}
	for i := range e.ActionDigest {
		e.ActionDigest[i] = byte(i) + byte(seq)
		e.DecisionDigest[i] = byte(i) + 3
		e.PolicyHash[i] = byte(i) + 5
	}
	return EncodeReceiptEntryAlloc(e)
}

// RunSubstrateSelfTest executes the SPEC-003 startup self-test contract within
// 5000 ticks (5 s). It never returns secret material in checks or reports.
func RunSubstrateSelfTest(cfg SelfTestConfig) SelfTestReport {
	start := time.Now()
	tick := cfg.NowTick
	if tick == 0 {
		tick = 1000
	}
	report := SelfTestReport{ExternalIsolation: cfg.ExternalIsolation}
	allPassed := true
	add := func(name string, passed bool, detail string) bool {
		report.Checks = append(report.Checks, SelfTestCheck{Name: name, Passed: passed, Detail: detail})
		if !passed {
			allPassed = false
		}
		return passed
	}

	// Ephemeral test material.
	var workload [16]byte
	var measurement [32]byte
	var secretID [16]byte
	var otherMeasurement [32]byte
	if _, err := rand.Read(workload[:]); err != nil {
		add("entropy", false, "workload randomness")
	}
	if _, err := rand.Read(measurement[:]); err != nil {
		add("entropy", false, "measurement randomness")
	}
	if _, err := rand.Read(secretID[:]); err != nil {
		add("entropy", false, "secret id randomness")
	}
	if _, err := rand.Read(otherMeasurement[:]); err != nil {
		add("entropy", false, "measurement randomness")
	}
	if measurement == otherMeasurement {
		otherMeasurement[0] ^= 0xff
	}
	if isZero16(workload) {
		workload[0] = 1
	}
	if isZero16(secretID) {
		secretID[0] = 1
	}
	if isZero32(measurement) {
		measurement[0] = 1
	}
	if isZero32(otherMeasurement) {
		otherMeasurement[0] = 2
	}
	rawSecret := make([]byte, 8)
	if _, err := rand.Read(rawSecret); err != nil {
		add("entropy", false, "secret randomness")
	}
	sentinel := []byte("rail-selftest-secret-" + hex.EncodeToString(rawSecret))
	defer zeroizeBytes(sentinel)

	attPub, attPriv, kerr := ed25519.GenerateKey(rand.Reader)
	if kerr != nil {
		add("keys", false, "attester key generation")
	}

	// 1. Memory locking.
	memOK := false
	if cfg.ForceMemoryLockFailure {
		add("memory_lock", false, "forced memory lock failure")
	} else if !memoryLockSupported() {
		add("memory_lock", false, "memory locking unsupported on substrate")
	} else {
		memOK = true
	}

	cust, cerr := NewCustodian(CustodianConfig{})
	if cerr != nil {
		add("memory_lock", false, cerr.Code)
		memOK = false
	} else {
		defer cust.Close()
		if rerr := cust.RegisterSecret(secretID, sentinel, "Authorization", "Bearer ", []string{"api.example.test"}, tick); rerr != nil {
			if memOK {
				add("memory_lock", false, rerr.Code)
			}
			memOK = false
		} else if memOK {
			if cust.MemoryLockedCount() == 1 && cust.SecretCount() == 1 {
				add("memory_lock", true, "secret buffer locked")
			} else {
				add("memory_lock", false, "secret buffer not locked")
				memOK = false
			}
		}
	}
	report.MemoryLocked = memOK

	// Attestation verifier and helpers.
	var verifier *AttestationVerifier
	if kerr == nil {
		verifier, _ = NewAttestationVerifier(AttestationVerifierConfig{
			TrustedKeys:           []ed25519.PublicKey{attPub},
			ReferenceMeasurements: [][32]byte{measurement},
		})
	}
	attest := func(atTick uint64) (*AttestationResult, *Error) {
		if verifier == nil {
			return nil, errCode(ErrAttestationInvalid, "verifier unavailable")
		}
		nonce, _, err := verifier.Challenge(workload, atTick)
		if err != nil {
			return nil, err
		}
		ev, err := SignAttestationEvidence(&AttestationEvidence{
			WorkloadID: workload, Measurement: measurement, Nonce: nonce,
			IssuedTick: atTick, ExpiresTick: atTick + 30000,
		}, attPriv)
		if err != nil {
			return nil, err
		}
		return verifier.Verify(ev, atTick)
	}
	makeEgress := func(host string, seed byte) *EgressRequest {
		var idem [16]byte
		var rd [32]byte
		idem[0] = seed
		idem[15] = 0x77
		rd[0] = seed
		rd[31] = 0x66
		return &EgressRequest{
			Method: EgressMethodPOST, Scheme: 1, Host: host, Port: 443, Path: "/v1/echo",
			Headers: []EgressHeader{{Name: "x-client", Value: "selftest"}}, Body: []byte("ping"),
			WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: rd,
		}
	}
	issue := func(atTick uint64, egress *EgressRequest) ([]byte, *Error) {
		if cust == nil || egress == nil {
			return nil, errCode(ErrCustodianDenied, "custodian unavailable")
		}
		res, err := attest(atTick)
		if err != nil {
			return nil, err
		}
		return cust.IssueLease(res, LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: egress.RequestDigest,
			IdempotencyKey: egress.IdempotencyKey, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}, atTick)
	}
	echoSender := NewMemorySender(func(req UpstreamRequest) (UpstreamResponse, *Error) {
		var val []byte
		for _, h := range req.Headers {
			if h.Name == "Authorization" {
				val = h.Value
			}
		}
		body := append([]byte("echo:"), val...)
		return UpstreamResponse{
			Status: 200,
			Headers: []EgressHeader{
				{Name: "x-echo", Value: string(val)},
				{Name: "www-authenticate", Value: "Bearer " + string(val)},
				{Name: "set-cookie", Value: "s=" + string(val)},
				{Name: "connection", Value: "close"},
			},
			Body: body,
		}, nil
	})

	// 2. Secret boundary: redaction, no secret bytes in responses/errors, scan.
	secretBoundaryOK := false
	egress1 := makeEgress("api.example.test", 1)
	lease1, lerr := issue(tick, egress1)
	if lerr != nil || cust == nil {
		detail := "lease issuance failed"
		if lerr != nil {
			detail = lerr.Code
		}
		add("secret_boundary", false, detail)
	} else {
		res, uerr := cust.UseLease(lease1, egress1, echoSender, tick)
		ok := uerr == nil
		detail := "redacted response verified"
		if !ok {
			detail = uerr.Code
		} else {
			if string(res.Body) != "echo:[REDACTED]" {
				ok = false
				detail = "response body not redacted"
			}
			sawEcho := false
			for _, h := range res.Headers {
				if h.Name == "x-echo" {
					sawEcho = true
					if h.Value != "[REDACTED]" {
						ok = false
						detail = "response header not redacted"
					}
				}
				if h.Name == "www-authenticate" || h.Name == "set-cookie" || h.Name == "connection" {
					ok = false
					detail = "sensitive response header retained"
				}
			}
			if !sawEcho {
				ok = false
				detail = "echo header missing"
			}
			if len(res.Encoded) == 0 || ContainsSecretBytes(res.Encoded, sentinel) || ContainsSecretBytes(res.Body, sentinel) {
				ok = false
				detail = "secret bytes in response"
			}
			if ContainsSecretBytes(lease1, sentinel) {
				ok = false
				detail = "secret bytes in lease token"
			}
			scanBufs := [][]byte{res.Body, res.Encoded}
			for _, h := range res.Headers {
				scanBufs = append(scanBufs, []byte(h.Name), []byte(h.Value))
			}
			if cust.LeakScan(scanBufs) != 0 {
				ok = false
				detail = "leak scan found secret bytes"
			}
			control := append([]byte("pre-"), sentinel...)
			if cust.LeakScan([][]byte{control, []byte("clean")}) != 1 {
				ok = false
				detail = "leak scan positive control failed"
			}
			zeroizeBytes(control)
			forged := append([]byte(nil), lease1...)
			forged[len(forged)-1] ^= 0xff
			_, ferr := cust.UseLease(forged, egress1, echoSender, tick)
			if ferr == nil || ContainsSecretBytes([]byte(ferr.Error()), sentinel) {
				ok = false
				detail = "forged lease error leaked or accepted"
			}
		}
		secretBoundaryOK = add("secret_boundary", ok, detail)
	}

	// 3. Lease negatives: forged, replayed, expired, binding mismatch, unknown secret.
	leaseNegOK := false
	if cust == nil || verifier == nil || lerr != nil {
		add("lease_negative", false, "custodian or lease unavailable")
	} else {
		ok := true
		detail := "forged, replayed, expired, mismatched, and unknown denied"
		forged := append([]byte(nil), lease1...)
		forged[len(forged)-1] ^= 0x01
		if _, err := cust.UseLease(forged, egress1, echoSender, tick); err == nil || err.Code != ErrSecretLeaseInvalid {
			ok = false
			detail = "forged lease not denied"
		}
		if ok {
			if _, err := cust.UseLease(lease1, egress1, echoSender, tick); err == nil || err.Code != ErrSecretLeaseReplayed {
				ok = false
				detail = "replayed lease not denied"
			}
		}
		if ok {
			egress2 := makeEgress("api.example.test", 2)
			lease2, err := issue(tick, egress2)
			if err != nil {
				ok = false
				detail = "expiry lease issue failed"
			} else if _, uerr := cust.UseLease(lease2, egress2, echoSender, tick+DefaultSecretLeaseTTL); uerr == nil || uerr.Code != ErrSecretLeaseExpired {
				ok = false
				detail = "expired lease not denied"
			}
		}
		if ok {
			egress3 := makeEgress("api.example.test", 3)
			lease3, err := issue(tick, egress3)
			if err != nil {
				ok = false
				detail = "binding lease issue failed"
			} else {
				mismatch := *egress3
				mismatch.IdempotencyKey[0] ^= 0xff
				if _, uerr := cust.UseLease(lease3, &mismatch, echoSender, tick); uerr == nil || uerr.Code != ErrSecretLeaseInvalid {
					ok = false
					detail = "binding mismatch not denied"
				}
			}
		}
		if ok {
			var unknown [16]byte
			unknown[0] = 0xee
			res, err := attest(tick)
			if err != nil {
				ok = false
				detail = "unknown secret attestation failed"
			} else {
				egress4 := makeEgress("api.example.test", 4)
				_, uerr := cust.IssueLease(res, LeaseRequest{
					WorkloadID: workload, SecretID: unknown, RequestDigest: egress4.RequestDigest,
					IdempotencyKey: egress4.IdempotencyKey, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
				}, tick)
				if uerr == nil || uerr.Code != ErrSecretNotFound {
					ok = false
					detail = "unknown secret not denied"
				}
			}
		}
		leaseNegOK = add("lease_negative", ok, detail)
	}

	// 4. Attestation negatives: expired, wrong measurement, replay, unknown nonce.
	attNegOK := false
	if verifier == nil {
		add("attestation_negative", false, "verifier unavailable")
	} else {
		ok := true
		detail := "expired, mismatched, replayed, and unknown attestations denied"
		nonce, _, err := verifier.Challenge(workload, tick)
		if err != nil {
			ok = false
			detail = "challenge failed"
		} else {
			ev, serr := SignAttestationEvidence(&AttestationEvidence{
				WorkloadID: workload, Measurement: measurement, Nonce: nonce,
				IssuedTick: tick, ExpiresTick: tick + 1000,
			}, attPriv)
			if serr != nil {
				ok = false
				detail = "evidence sign failed"
			} else if _, verr := verifier.Verify(ev, tick+2000); verr == nil || verr.Code != ErrAttestationExpired {
				ok = false
				detail = "expired attestation not denied"
			}
		}
		if ok {
			nonce2, _, err := verifier.Challenge(workload, tick)
			if err != nil {
				ok = false
				detail = "challenge failed"
			} else {
				ev, _ := SignAttestationEvidence(&AttestationEvidence{
					WorkloadID: workload, Measurement: otherMeasurement, Nonce: nonce2,
					IssuedTick: tick, ExpiresTick: tick + 10000,
				}, attPriv)
				if _, verr := verifier.Verify(ev, tick); verr == nil || verr.Code != ErrAttestationInvalid {
					ok = false
					detail = "mismatched measurement not denied"
				}
			}
		}
		if ok {
			nonce3, _, err := verifier.Challenge(workload, tick)
			if err != nil {
				ok = false
				detail = "challenge failed"
			} else {
				ev, _ := SignAttestationEvidence(&AttestationEvidence{
					WorkloadID: workload, Measurement: measurement, Nonce: nonce3,
					IssuedTick: tick, ExpiresTick: tick + 10000,
				}, attPriv)
				if _, verr := verifier.Verify(ev, tick); verr != nil {
					ok = false
					detail = "valid attestation rejected"
				} else if _, verr2 := verifier.Verify(ev, tick); verr2 == nil || verr2.Code != ErrAttestationReplayed {
					ok = false
					detail = "replayed attestation not denied"
				}
			}
		}
		if ok {
			var unknownNonce [16]byte
			unknownNonce[0] = 0xdd
			ev, _ := SignAttestationEvidence(&AttestationEvidence{
				WorkloadID: workload, Measurement: measurement, Nonce: unknownNonce,
				IssuedTick: tick, ExpiresTick: tick + 10000,
			}, attPriv)
			if _, verr := verifier.Verify(ev, tick); verr == nil || verr.Code != ErrAttestationInvalid {
				ok = false
				detail = "unknown challenge not denied"
			}
		}
		attNegOK = add("attestation_negative", ok, detail)
	}

	// 5. Redirect SSRF refusal.
	redirectOK := false
	if cust == nil || verifier == nil {
		add("egress_redirect", false, "custodian or verifier unavailable")
	} else {
		egressR := makeEgress("api.example.test", 5)
		leaseR, err := issue(tick, egressR)
		if err != nil {
			add("egress_redirect", false, "lease issue failed")
		} else {
			redirectSender := NewMemorySender(func(req UpstreamRequest) (UpstreamResponse, *Error) {
				return UpstreamResponse{
					Status:  302,
					Headers: []EgressHeader{{Name: "location", Value: "http://169.254.169.254/latest/meta-data"}},
					Body:    []byte("redirect"),
				}, nil
			})
			_, uerr := cust.UseLease(leaseR, egressR, redirectSender, tick)
			ok := uerr != nil && uerr.Code == ErrEgressRedirectBlocked && redirectSender.Calls() == 1
			if ok {
				msg := uerr.Error()
				if ContainsSecretBytes([]byte(msg), sentinel) || ContainsSecretBytes([]byte(msg), []byte("169.254")) {
					ok = false
				}
			}
			detail := "redirect refused without follow"
			if !ok {
				detail = "redirect refusal failed"
			}
			redirectOK = add("egress_redirect", ok, detail)
		}
	}

	// 6. IPC boundary: no secret bytes in frames, rotate disabled, health, malformed.
	ipcOK := false
	if cust == nil || verifier == nil {
		add("ipc_boundary", false, "custodian or verifier unavailable")
	} else if srv, serr := NewCustodianServer(CustodianServerConfig{Custodian: cust, Verifier: verifier, Sender: echoSender}); serr != nil {
		add("ipc_boundary", false, serr.Code)
	} else {
		ok := true
		detail := "ipc frames carry no secret bytes"
		frames := make([][]byte, 0, 8)
		chReq, _ := EncodeCustodianFrame(&CustodianFrame{Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 1, WorkloadID: workload})
		frames = append(frames, chReq)
		chResp := srv.Handle(chReq, tick)
		frames = append(frames, chResp)
		chFrame, derr := DecodeCustodianFrame(chResp)
		if derr != nil || chFrame.Status != CustodianStatusOK || len(chFrame.Payload) != 24 {
			ok = false
			detail = "challenge ipc failed"
		}
		if ok {
			var nonce [16]byte
			copy(nonce[:], chFrame.Payload[0:16])
			ev, serr := SignAttestationEvidence(&AttestationEvidence{
				WorkloadID: workload, Measurement: measurement, Nonce: nonce,
				IssuedTick: tick, ExpiresTick: tick + 30000,
			}, attPriv)
			if serr != nil {
				ok = false
				detail = "ipc evidence sign failed"
			} else {
				egressI := makeEgress("api.example.test", 6)
				ilPayload, perr := BuildIssueLeasePayload(secretID, egressI.RequestDigest, egressI.IdempotencyKey, 1, 1, 1, ev)
				if perr != nil {
					ok = false
					detail = "ipc issue payload failed"
				} else {
					ilReq, _ := EncodeCustodianFrame(&CustodianFrame{Kind: CustodianFrameKindRequest, Op: CustodianOpIssueLease, RequestID: 2, WorkloadID: workload, Payload: ilPayload})
					frames = append(frames, ilReq)
					ilResp := srv.Handle(ilReq, tick)
					frames = append(frames, ilResp)
					ilFrame, derr := DecodeCustodianFrame(ilResp)
					if derr != nil || ilFrame.Status != CustodianStatusOK || len(ilFrame.Payload) != SecretLeaseSize {
						ok = false
						detail = "issue lease ipc failed"
					} else {
						egressBytes, eerr := EncodeEgressRequest(egressI)
						if eerr != nil {
							ok = false
							detail = "ipc egress encode failed"
						} else {
							jitPayload, jerr := BuildJITCallPayload(ilFrame.Payload, egressBytes)
							if jerr != nil {
								ok = false
								detail = "ipc jit payload failed"
							} else {
								jitReq, _ := EncodeCustodianFrame(&CustodianFrame{Kind: CustodianFrameKindRequest, Op: CustodianOpJITCall, RequestID: 3, WorkloadID: workload, Payload: jitPayload})
								frames = append(frames, jitReq)
								jitResp := srv.Handle(jitReq, tick)
								frames = append(frames, jitResp)
								jitFrame, derr := DecodeCustodianFrame(jitResp)
								if derr != nil || jitFrame.Status != CustodianStatusOK {
									ok = false
									detail = "jit call ipc failed"
								} else {
									decoded, rerr := DecodeEgressResponse(jitFrame.Payload)
									if rerr != nil || decoded.Status != 200 || string(decoded.Body) != "echo:[REDACTED]" {
										ok = false
										detail = "jit call response not redacted"
									}
								}
							}
						}
					}
				}
			}
		}
		if ok {
			rotPayload, rerr := BuildRotateSecretPayload(secretID, []byte("rotated-secret-value"), "Authorization", "Bearer ", []string{"api.example.test"})
			if rerr != nil {
				ok = false
				detail = "rotate payload failed"
			} else {
				rotReq, _ := EncodeCustodianFrame(&CustodianFrame{Kind: CustodianFrameKindRequest, Op: CustodianOpRotateSecret, RequestID: 4, WorkloadID: workload, Payload: rotPayload})
				frames = append(frames, rotReq)
				rotResp := srv.Handle(rotReq, tick)
				frames = append(frames, rotResp)
				rotFrame, derr := DecodeCustodianFrame(rotResp)
				if derr != nil || rotFrame.Status != CustodianStatusDenied || ReasonCode(rotFrame.Reason) != ReasonCustodianDenied {
					ok = false
					detail = "rotate over ipc not denied"
				}
			}
		}
		if ok {
			healthReq := BuildHealthRequestFrame(5)
			frames = append(frames, healthReq)
			healthResp := srv.Handle(healthReq, tick)
			frames = append(frames, healthResp)
			hf, derr := DecodeCustodianFrame(healthResp)
			if derr != nil || hf.Status != CustodianStatusOK || len(hf.Payload) != 8 || hf.Payload[0] != 1 {
				ok = false
				detail = "health ipc failed"
			} else if binary.LittleEndian.Uint16(hf.Payload[2:4]) != 1 || hf.Payload[1] != 1 {
				ok = false
				detail = "health ipc counts mismatch"
			}
		}
		if ok {
			tampered := append([]byte(nil), chReq...)
			tampered[10] = 9
			badResp := srv.Handle(tampered, tick)
			frames = append(frames, badResp)
			bf, derr := DecodeCustodianFrame(badResp)
			if derr != nil || bf.Status != CustodianStatusDenied {
				ok = false
				detail = "malformed frame not denied"
			}
		}
		for _, fr := range frames {
			if ContainsSecretBytes(fr, sentinel) {
				ok = false
				detail = "secret bytes in ipc frame"
			}
		}
		ipcOK = add("ipc_boundary", ok, detail)
	}

	// 7. WAL torn-tail recovery and corruption fail-closed.
	walOK := false
	{
		dir, err := os.MkdirTemp("", "rail-selftest-wal-")
		if err != nil {
			add("wal_recovery", false, "wal temp dir failed")
		} else {
			defer os.RemoveAll(dir)
			ok := true
			detail := "torn tail truncated and corruption rejected"
			path := filepath.Join(dir, "receipt.wal")
			raw1, e1 := selfTestEntry(1, [32]byte{}, 1)
			if e1 != nil {
				ok = false
				detail = "wal entry encode failed"
			}
			var raw2 []byte
			if ok {
				raw2, e1 = selfTestEntry(2, LeafHash(raw1), 2)
				if e1 != nil {
					ok = false
					detail = "wal entry encode failed"
				}
			}
			if ok {
				w, _, oerr := OpenWAL(path, WALOptions{})
				if oerr != nil {
					ok = false
					detail = "wal open failed"
				} else if _, aerr := w.AppendBatch([][]byte{raw1, raw2}); aerr != nil {
					ok = false
					detail = "wal append failed"
					w.Close()
				} else if cerr := w.Close(); cerr != nil {
					ok = false
					detail = "wal close failed"
				}
			}
			if ok {
				f, ferr := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
				if ferr != nil {
					ok = false
					detail = "wal torn write failed"
				} else {
					_, werr := f.Write(make([]byte, 20))
					cerr := f.Close()
					if werr != nil || cerr != nil {
						ok = false
						detail = "wal torn write failed"
					}
				}
			}
			if ok {
				w, rep, oerr := OpenWAL(path, WALOptions{})
				if oerr != nil || !rep.Truncated || rep.TornTailBytes != 20 || rep.Entries != 2 {
					ok = false
					detail = "wal torn tail not recovered"
					if w != nil {
						w.Close()
					}
				} else {
					raw3, e3 := selfTestEntry(3, LeafHash(raw2), 3)
					if e3 != nil {
						ok = false
						detail = "wal entry encode failed"
						w.Close()
					} else if aerr := w.Append(raw3); aerr != nil {
						ok = false
						detail = "wal append after recovery failed"
						w.Close()
					} else if cerr := w.Close(); cerr != nil {
						ok = false
						detail = "wal close failed"
					}
				}
			}
			if ok {
				corruptPath := filepath.Join(dir, "corrupt.wal")
				w, _, oerr := OpenWAL(corruptPath, WALOptions{})
				if oerr != nil {
					ok = false
					detail = "corrupt wal open failed"
				} else {
					aerr := w.Append(raw1)
					cerr := w.Close()
					if aerr != nil || cerr != nil {
						ok = false
						detail = "corrupt wal setup failed"
					} else {
						data, rerr := os.ReadFile(corruptPath)
						if rerr != nil || len(data) <= 70 {
							ok = false
							detail = "corrupt wal read failed"
						} else {
							data[70] ^= 0xff
							if werr := os.WriteFile(corruptPath, data, 0600); werr != nil {
								ok = false
								detail = "corrupt wal write failed"
							} else if _, _, oerr2 := OpenWAL(corruptPath, WALOptions{}); oerr2 == nil || oerr2.Code != ErrWALCorrupt {
								ok = false
								detail = "corrupt wal not rejected"
							}
						}
					}
				}
			}
			walOK = add("wal_recovery", ok, detail)
		}
	}

	// 8. 2-of-3 checkpoint quorum and missing-quorum denial.
	cpOK := false
	{
		ok := true
		detail := "2-of-3 checkpoint installed and missing quorum denied"
		logPub, logPriv, lkerr := ed25519.GenerateKey(rand.Reader)
		if lkerr != nil {
			ok = false
			detail = "log key generation failed"
		}
		wPrivs := make([]ed25519.PrivateKey, 3)
		wPubs := make([]ed25519.PublicKey, 3)
		for i := 0; i < 3; i++ {
			pu, pr, gerr := ed25519.GenerateKey(rand.Reader)
			if gerr != nil {
				ok = false
				detail = "witness key generation failed"
				break
			}
			wPrivs[i] = pr
			wPubs[i] = pu
		}
		if ok {
			sink := &MemorySink{}
			log, lerr := NewReceiptLog(ReceiptLogConfig{
				Sink: sink, LogSigner: logPriv, LogPub: logPub, WitnessPubs: wPubs, CheckpointEntries: 64,
			})
			if lerr != nil {
				ok = false
				detail = "receipt log init failed"
			} else {
				wits := make([]CheckpointWitness, 3)
				for i := 0; i < 3; i++ {
					lw, werr := NewLocalWitness(wPrivs[i], nil)
					if werr != nil {
						ok = false
						detail = "local witness init failed"
						break
					}
					wits[i] = lw
				}
				coord, cerr := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
					Log: log, LogSigner: logPriv, Witnesses: wits, WitnessPubs: wPubs, MaxEntries: 1,
				})
				if cerr != nil {
					ok = false
					detail = "coordinator init failed"
				} else {
					raw, eerr := selfTestEntry(1, [32]byte{}, 9)
					if eerr != nil {
						ok = false
						detail = "entry encode failed"
					} else if entry, derr := DecodeReceiptEntry(raw); derr != nil {
						ok = false
						detail = "entry decode failed"
					} else if _, aerr := log.AppendDurable(&entry); aerr != nil {
						ok = false
						detail = "checkpoint log append failed"
					} else {
						coord.NotifyAppend(tick)
						if !coord.Due(tick) {
							ok = false
							detail = "checkpoint not due at entry bound"
						} else if _, merr := coord.MaybeCheckpoint(tick); merr != nil {
							ok = false
							detail = "2-of-3 checkpoint failed"
						} else if body, bundle, lerr := log.LastCheckpoint(); lerr != nil || VerifyCheckpointBundle(bundle, body, logPub, wPubs, DefaultSuitePolicy()) != nil {
							ok = false
							detail = "checkpoint bundle verification failed"
						} else if coord.Stats().Checkpoints != 1 {
							ok = false
							detail = "checkpoint count mismatch"
						}
					}
				}
			}
		}
		if ok {
			// Missing quorum: two witnesses fail, one signs.
			sink2 := &MemorySink{}
			log2, lerr := NewReceiptLog(ReceiptLogConfig{
				Sink: sink2, LogSigner: logPriv, LogPub: logPub, WitnessPubs: wPubs, CheckpointEntries: 64,
			})
			if lerr != nil {
				ok = false
				detail = "quorum log init failed"
			} else {
				goodWitness, _ := NewLocalWitness(wPrivs[0], nil)
				wits2 := []CheckpointWitness{goodWitness, failingWitness{ErrWitnessTimeout}, failingWitness{ErrCustodianDenied}}
				coord2, cerr := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
					Log: log2, LogSigner: logPriv, Witnesses: wits2, WitnessPubs: wPubs, MaxEntries: 1,
				})
				if cerr != nil {
					ok = false
					detail = "quorum coordinator init failed"
				} else {
					raw, _ := selfTestEntry(1, [32]byte{}, 10)
					entry, derr := DecodeReceiptEntry(raw)
					if derr != nil {
						ok = false
						detail = "entry decode failed"
					} else if _, aerr := log2.AppendDurable(&entry); aerr != nil {
						ok = false
						detail = "quorum log append failed"
					} else {
						coord2.NotifyAppend(tick)
						if _, merr := coord2.MaybeCheckpoint(tick); merr == nil {
							ok = false
							detail = "missing quorum checkpoint accepted"
						} else if berr := coord2.BeforeMutation(tick + 1); berr == nil || berr.Code != ErrCheckpointNoQuorum {
							ok = false
							detail = "blocked coordinator admitted mutation"
						}
					}
				}
			}
		}
		cpOK = add("checkpoint_quorum", ok, detail)
	}

	// 9. Zeroization on close.
	zeroOK := false
	if cust != nil {
		if cerr := cust.Close(); cerr != nil {
			add("zeroization", false, cerr.Code)
		} else if cust.InternalZeroized() && cust.MemoryLockedCount() == 0 && cust.SecretCount() == 0 {
			zeroOK = add("zeroization", true, "secret buffers zeroized and unlocked")
		} else {
			add("zeroization", false, "secret buffers not zeroized")
		}
	} else {
		add("zeroization", false, "custodian unavailable")
	}

	// 10. Startup duration bound.
	ticks := uint64(time.Since(start) / time.Millisecond)
	add("startup_budget", ticks <= 5000, "self-test within 5000 ticks")
	report.DurationTicks = ticks
	report.Passed = allPassed
	report.I1BoundaryVerified = memOK && secretBoundaryOK && leaseNegOK && attNegOK && redirectOK && ipcOK && zeroOK
	report.I4Verified = walOK && cpOK
	return report
}

// EnforceI1 refuses I1 workloads when the self-test failed, memory locking is
// unavailable, the boundary was not verified, or the substrate does not
// declare external isolation.
func EnforceI1(report *SelfTestReport, externalIsolation bool) *Error {
	if report == nil || !report.Passed || !report.MemoryLocked || !report.I1BoundaryVerified {
		return errCode(ErrSelfTestFailed, "substrate I1 self-test failed")
	}
	if !externalIsolation {
		return errCode(ErrUnsupportedSubstrate, "substrate does not declare external isolation")
	}
	return nil
}

// EnforceI4 refuses operation when the WAL/checkpoint self-test failed.
func EnforceI4(report *SelfTestReport) *Error {
	if report == nil || !report.Passed || !report.I4Verified {
		return errCode(ErrSelfTestFailed, "substrate I4 self-test failed")
	}
	return nil
}
