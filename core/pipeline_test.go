// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type pipeEnv struct {
	att      *attestEnv
	cust     *Custodian
	secretID [16]byte
	secret   []byte
	logPriv  ed25519.PrivateKey
	logPub   ed25519.PublicKey
	wPrivs   []ed25519.PrivateKey
	wPubs    []ed25519.PublicKey
	dir      string
	walPath  string
	tick     uint64
	sender   *MemorySender
}

func newPipeEnv(t *testing.T) *pipeEnv {
	t.Helper()
	att := newAttestEnv(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(0x3c + i)
	}
	cust, err := NewCustodian(CustodianConfig{LeaseKey: key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cust.Close() })
	secretID := custID(0x51)
	secret := []byte("rail-pipeline-secret-0123456789")
	if rerr := cust.RegisterSecret(secretID, secret, "Authorization", "Bearer ", []string{"api.example.test"}, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	logPrivs, logPubs := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	dir := t.TempDir()
	return &pipeEnv{
		att: att, cust: cust, secretID: secretID, secret: secret,
		logPriv: logPrivs[0], logPub: logPubs[0], wPrivs: wPrivs, wPubs: wPubs,
		dir: dir, walPath: filepath.Join(dir, "receipts.wal"), tick: 1000,
		sender: ipcEchoSender(),
	}
}

func (e *pipeEnv) newRequest(t *testing.T, idemByte byte, fencing uint64) *PipelineRequest {
	t.Helper()
	ev, _ := e.att.evidence(t, e.tick, e.tick, e.tick+MaxAttestationFreshness)
	res, verr := e.att.verifier.Verify(ev, e.tick)
	if verr != nil {
		t.Fatalf("verify: %v", verr)
	}
	req := &PipelineRequest{
		WorkloadID:     e.att.workload,
		SecretID:       e.secretID,
		IdempotencyKey: custID(idemByte),
		RequestDigest:  custDigest(idemByte),
		ActionDigest:   custDigest(idemByte + 1),
		DecisionDigest: custDigest(idemByte + 2),
		PolicyHash:     custDigest(idemByte + 3),
		FencingToken:   fencing,
		PolicyEpoch:    1,
		AuthorityEpoch: 1,
	}
	leaseReq := LeaseRequest{
		WorkloadID: req.WorkloadID, SecretID: req.SecretID, RequestDigest: req.RequestDigest,
		IdempotencyKey: req.IdempotencyKey, FencingToken: req.FencingToken,
		PolicyEpoch: req.PolicyEpoch, AuthorityEpoch: req.AuthorityEpoch,
	}
	token, ierr := e.cust.IssueLease(res, leaseReq, e.tick)
	if ierr != nil {
		t.Fatalf("issue lease: %v", ierr)
	}
	req.LeaseToken = token
	req.Egress = egressFor(req.WorkloadID, req.SecretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	return req
}

// freshLease obtains a new single-use lease for the same request binding, as
// a workload would after restarting against an out-of-band custodian.
func (e *pipeEnv) freshLease(t *testing.T, req *PipelineRequest) {
	t.Helper()
	ev, _ := e.att.evidence(t, e.tick, e.tick, e.tick+MaxAttestationFreshness)
	res, verr := e.att.verifier.Verify(ev, e.tick)
	if verr != nil {
		t.Fatalf("verify: %v", verr)
	}
	leaseReq := LeaseRequest{
		WorkloadID: req.WorkloadID, SecretID: req.SecretID, RequestDigest: req.RequestDigest,
		IdempotencyKey: req.IdempotencyKey, FencingToken: req.FencingToken,
		PolicyEpoch: req.PolicyEpoch, AuthorityEpoch: req.AuthorityEpoch,
	}
	token, ierr := e.cust.IssueLease(res, leaseReq, e.tick)
	if ierr != nil {
		t.Fatalf("fresh lease: %v", ierr)
	}
	req.LeaseToken = token
}

type pipeRig struct {
	p    *EgressPipeline
	wal  *WAL
	log  *ReceiptLog
	sink *MemorySink
	rep  *RecoveryReport
}

func (e *pipeEnv) open(t *testing.T, walOpts WALOptions, mutate func(*EgressPipelineConfig)) (*pipeRig, *Error) {
	t.Helper()
	walOpts.Path = e.walPath
	wal, _, werr := OpenWAL(e.walPath, walOpts)
	if werr != nil {
		return nil, werr
	}
	t.Cleanup(func() { _ = wal.Close() })
	sink := &MemorySink{}
	log, lerr := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: e.logPriv, LogPub: e.logPub, WitnessPubs: e.wPubs,
		Suite: DefaultSuitePolicy(), CheckpointEntries: 64,
	})
	if lerr != nil {
		_ = wal.Close()
		t.Fatal(lerr)
	}
	cfg := EgressPipelineConfig{
		Log: log, WAL: wal, Injector: e.cust, Sender: e.sender,
		Tick: FuncTick(func() uint64 { return e.tick }),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, rep, perr := OpenEgressPipeline(cfg)
	if perr != nil {
		_ = wal.Close()
		return nil, perr
	}
	return &pipeRig{p: p, wal: wal, log: log, sink: sink, rep: rep}, nil
}

func TestPipelineSuccessAndIdempotency(t *testing.T) {
	env := newPipeEnv(t)
	rig, err := env.open(t, WALOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rig.rep.Entries != 0 || rig.log.Size() != 0 || rig.wal.Stats().Entries != 0 {
		t.Fatalf("fresh rig not empty: %+v", rig.rep)
	}
	req1 := env.newRequest(t, 0x21, 1)
	resp, serr := rig.p.Submit(req1)
	if serr != nil {
		t.Fatal(serr)
	}
	if resp.ReceiptSequence != 1 || resp.Replayed || resp.Reconciled {
		t.Fatalf("first response: %+v", resp)
	}
	if resp.Egress.Status != 200 || string(resp.Egress.Body) != "echo:[REDACTED]" {
		t.Fatalf("egress response: %+v", resp.Egress)
	}
	if bytes.Contains(resp.Egress.Encoded, env.secret) || bytes.Contains(resp.Egress.Body, env.secret) {
		t.Fatal("response leaked secret")
	}
	if env.sender.Calls() != 1 || env.sender.Applied() != 1 {
		t.Fatalf("sender calls=%d applied=%d", env.sender.Calls(), env.sender.Applied())
	}
	if rig.wal.Stats().Entries != 1 || rig.log.Size() != 1 {
		t.Fatalf("durable state: wal=%d log=%d", rig.wal.Stats().Entries, rig.log.Size())
	}
	if st := rig.p.Stats(); st.Committed != 1 || st.Aborted != 0 || st.Records != 1 {
		t.Fatalf("stats: %+v", st)
	}

	// Exact retry returns the stored response without a second effect or frame.
	resp2, serr2 := rig.p.Submit(req1)
	if serr2 != nil {
		t.Fatal(serr2)
	}
	if !resp2.Replayed || resp2.Reconciled || resp2.ReceiptSequence != 1 || string(resp2.Egress.Body) != "echo:[REDACTED]" {
		t.Fatalf("replay response: %+v", resp2)
	}
	if env.sender.Calls() != 1 || env.sender.Applied() != 1 || rig.wal.Stats().Entries != 1 || rig.log.Size() != 1 {
		t.Fatal("replay produced duplicate effect or frame")
	}
	if st := rig.p.Stats(); st.Replayed != 1 || st.Committed != 1 {
		t.Fatalf("stats after replay: %+v", st)
	}

	// Same idempotency key with a different request digest conflicts.
	conflict := *req1
	conflict.ActionDigest[0] ^= 0x01
	if _, cerr := rig.p.Submit(&conflict); cerr == nil || cerr.Code != ErrIdempotencyConflict {
		t.Fatalf("conflict: %v", cerr)
	}
	if env.sender.Calls() != 1 || rig.wal.Stats().Entries != 1 {
		t.Fatal("conflict produced effect or frame")
	}

	// Second distinct request commits at sequence 2.
	req2 := env.newRequest(t, 0x22, 2)
	resp3, serr3 := rig.p.Submit(req2)
	if serr3 != nil {
		t.Fatal(serr3)
	}
	if resp3.ReceiptSequence != 2 || env.sender.Applied() != 2 || rig.wal.Stats().Entries != 2 || rig.log.Size() != 2 {
		t.Fatalf("second submit: resp=%+v applied=%d wal=%d log=%d", resp3, env.sender.Applied(), rig.wal.Stats().Entries, rig.log.Size())
	}
	// Receipt entries are chained and decodable from the WAL image.
	records, _, rerr := rig.wal.ReadRecords()
	if rerr != nil || len(records) != 2 {
		t.Fatalf("wal records: %d %v", len(records), rerr)
	}
	var prev [32]byte
	for i, rec := range records {
		entry, derr := DecodeReceiptEntry(rec.Payload)
		if derr != nil {
			t.Fatal(derr)
		}
		if entry.Sequence != uint64(i+1) || entry.PrevEntryHash != prev || entry.OutcomeCode != OutcomeCommitted {
			t.Fatalf("wal entry %d chain mismatch: %+v", i, entry)
		}
		prev = LeafHash(rec.Payload)
	}

	// Closed pipeline rejects work.
	rig.p.Close()
	req3 := env.newRequest(t, 0x23, 3)
	if _, cerr := rig.p.Submit(req3); cerr == nil || cerr.Code != ErrInvalidArgument {
		t.Fatalf("closed pipeline accepted: %v", cerr)
	}
}

func TestPipelineValidationAndAdmission(t *testing.T) {
	env := newPipeEnv(t)
	// Config validation.
	if _, _, err := OpenEgressPipeline(EgressPipelineConfig{}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatal("empty pipeline config accepted")
	}
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		cfg.MaxIdempotency = 2
		adm, aerr := NewAdmissionController(AdmissionConfig{MaxEntries: 2, MaxBytes: 1 << 20, MaxPerTenant: 2})
		if aerr != nil {
			t.Fatal(aerr)
		}
		cfg.Admission = adm
	})
	if err != nil {
		t.Fatal(err)
	}
	req := env.newRequest(t, 0x31, 1)

	// Request validation failures never touch the WAL or the sender.
	if _, err := rig.p.Submit(nil); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("nil request: %v", err)
	}
	bad := *req
	bad.LeaseToken = bad.LeaseToken[:10]
	if _, err := rig.p.Submit(&bad); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("short lease: %v", err)
	}
	bad = *req
	bad.Egress = nil
	if _, err := rig.p.Submit(&bad); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatalf("nil egress: %v", err)
	}
	bad = *req
	bad.Egress = egressFor(req.WorkloadID, req.SecretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	bad.Egress.WorkloadID = custID(0xfe)
	if _, err := rig.p.Submit(&bad); err == nil || err.Code != ErrEgressRequestInvalid {
		t.Fatalf("binding mismatch: %v", err)
	}
	bad = *req
	bad.LeaseToken = append([]byte(nil), req.LeaseToken...)
	bad.LeaseToken[100] ^= 0x01
	if _, err := rig.p.Submit(&bad); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("forged lease: %v", err)
	}
	if rig.wal.Stats().Entries != 0 || env.sender.Calls() != 0 {
		t.Fatal("validation failure produced durable state or effect")
	}

	// Idempotency table capacity is enforced.
	r1 := env.newRequest(t, 0x32, 2)
	r2 := env.newRequest(t, 0x33, 3)
	r3 := env.newRequest(t, 0x34, 4)
	if _, err := rig.p.Submit(r1); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.p.Submit(r2); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.p.Submit(r3); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("idempotency table cap: %v", err)
	}
	if rig.wal.Stats().Entries != 2 || env.sender.Applied() != 2 {
		t.Fatal("table cap failure produced effect")
	}
}

func TestPipelineAdmissionBackpressure(t *testing.T) {
	env := newPipeEnv(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	blocking := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		once.Do(func() { close(started) })
		<-release
		return UpstreamResponse{Status: 200, Body: []byte("ok")}, nil
	})
	env.sender = blocking
	adm, aerr := NewAdmissionController(AdmissionConfig{MaxEntries: 1, MaxBytes: 1 << 20, MaxPerTenant: 1})
	if aerr != nil {
		t.Fatal(aerr)
	}
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) { cfg.Admission = adm })
	if err != nil {
		t.Fatal(err)
	}
	req1 := env.newRequest(t, 0x41, 1)
	req2 := env.newRequest(t, 0x42, 2)
	done := make(chan *Error, 1)
	go func() {
		_, serr := rig.p.Submit(req1)
		done <- serr
	}()
	<-started
	if _, serr := rig.p.Submit(req2); serr == nil || serr.Code != ErrResourceExhausted {
		t.Fatalf("second in-flight mutation not denied: %v", serr)
	}
	close(release)
	if serr := <-done; serr != nil {
		t.Fatalf("first mutation: %v", serr)
	}
	if st := rig.p.Stats(); st.AdmissionDenied != 1 || st.Committed != 1 {
		t.Fatalf("pipeline stats: %+v", st)
	}
	ast := adm.Stats()
	if ast.DeniedFull != 1 || ast.PeakEntries != 1 || ast.InFlightEntries != 0 || ast.Acquired != 1 || ast.Released != 1 {
		t.Fatalf("admission stats: %+v", ast)
	}
	if rig.wal.Stats().Entries != 1 || blocking.Applied() != 1 {
		t.Fatalf("wal=%d applied=%d", rig.wal.Stats().Entries, blocking.Applied())
	}
}

func TestPipelineCrashBeforeDurability(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stage  WALStage
		expect int64
	}{
		{"before write", WALStageBeforeWrite, 0},
		{"after write before sync", WALStageAfterWriteBeforeSync, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPipeEnv(t)
			hookErr := errCode(ErrWALIOError, "injected crash")
			rig, err := env.open(t, WALOptions{FaultHook: func(stage WALStage, offset int64) *Error {
				if stage == tc.stage {
					return hookErr
				}
				return nil
			}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			req := env.newRequest(t, 0x51, 1)
			if _, serr := rig.p.Submit(req); serr == nil || serr.Code != ErrWALIOError {
				t.Fatalf("crash hook not surfaced: %v", serr)
			}
			if env.sender.Calls() != 0 || env.sender.Applied() != 0 {
				t.Fatalf("effect executed before durability: calls=%d applied=%d", env.sender.Calls(), env.sender.Applied())
			}
			if rig.log.Size() != 0 {
				t.Fatalf("receipt committed without durable frame: %d", rig.log.Size())
			}
			if st := rig.p.Stats(); st.Failed || st.Aborted != 1 || st.Records != 0 {
				t.Fatalf("pre-durability crash stats: %+v", st)
			}
			// The failed WAL object rejects further appends; the durable image
			// on disk contains no valid frame.
			if _, serr := rig.p.Submit(env.newRequest(t, 0x52, 2)); serr == nil {
				t.Fatal("failed WAL accepted another append")
			}
			if err := rig.wal.Close(); err == nil {
				t.Fatal("failed WAL closed without error")
			}
			data, rerr := os.ReadFile(env.walPath)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if len(data) != 0 {
				t.Fatalf("durable bytes after pre-durability crash: %d", len(data))
			}
			// Recovery sees an empty log and the retry executes normally.
			rig2, err2 := env.open(t, WALOptions{}, nil)
			if err2 != nil {
				t.Fatal(err2)
			}
			if rig2.rep.Entries != 0 || rig2.log.Size() != 0 {
				t.Fatalf("recovery report: %+v", rig2.rep)
			}
			resp, serr := rig2.p.Submit(req)
			if serr != nil {
				t.Fatal(serr)
			}
			if resp.ReceiptSequence != 1 || resp.Replayed || resp.Reconciled {
				t.Fatalf("retry response: %+v", resp)
			}
			if env.sender.Applied() != 1 || rig2.wal.Stats().Entries != 1 || rig2.log.Size() != 1 {
				t.Fatalf("retry state: applied=%d wal=%d log=%d", env.sender.Applied(), rig2.wal.Stats().Entries, rig2.log.Size())
			}
		})
	}
}

func TestPipelineCrashAfterFSync(t *testing.T) {
	env := newPipeEnv(t)
	hookErr := errCode(ErrCustodianDenied, "injected crash after fsync")
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		cfg.CrashHook = func(step PipelineStep) *Error {
			if step == StepAfterFSync {
				return hookErr
			}
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	req := env.newRequest(t, 0x61, 1)
	if _, serr := rig.p.Submit(req); serr == nil || serr.Code != ErrCustodianDenied {
		t.Fatalf("crash hook not surfaced: %v", serr)
	}
	if env.sender.Calls() != 0 || env.sender.Applied() != 0 {
		t.Fatal("effect executed despite crash after fsync before egress")
	}
	if rig.wal.Stats().Entries != 1 || rig.log.Size() != 0 {
		t.Fatalf("post-fsync state: wal=%d log=%d", rig.wal.Stats().Entries, rig.log.Size())
	}
	if !rig.p.Failed() {
		t.Fatal("pipeline not failed closed")
	}
	// A failed pipeline rejects new work and never appends more frames.
	if _, serr := rig.p.Submit(env.newRequest(t, 0x62, 2)); serr == nil || serr.Code != ErrCustodianDenied {
		t.Fatalf("failed pipeline accepted work: %v", serr)
	}
	if rig.wal.Stats().Entries != 1 || env.sender.Calls() != 0 {
		t.Fatal("failed pipeline performed work")
	}
	if err := rig.wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Recovery replays the durable entry into the receipt log.
	rig2, err2 := env.open(t, WALOptions{}, nil)
	if err2 != nil {
		t.Fatal(err2)
	}
	if rig2.rep.Entries != 1 || rig2.log.Size() != 1 {
		t.Fatalf("recovery: rep=%+v log=%d", rig2.rep, rig2.log.Size())
	}
	if st := rig2.p.Stats(); st.Records != 1 {
		t.Fatalf("recovered records: %+v", st)
	}
	// Retry with the same unconsumed lease reconciles: no new WAL frame, one
	// effect, stored receipt sequence returned.
	resp, serr := rig2.p.Submit(req)
	if serr != nil {
		t.Fatal(serr)
	}
	if !resp.Replayed || !resp.Reconciled || resp.ReceiptSequence != 1 || string(resp.Egress.Body) != "echo:[REDACTED]" {
		t.Fatalf("reconciled response: %+v", resp)
	}
	if env.sender.Applied() != 1 || rig2.wal.Stats().Entries != 1 || rig2.log.Size() != 1 {
		t.Fatalf("reconcile state: applied=%d wal=%d log=%d", env.sender.Applied(), rig2.wal.Stats().Entries, rig2.log.Size())
	}
	if st := rig2.p.Stats(); st.Reconciled != 1 || st.Committed != 0 || st.Replayed != 0 {
		t.Fatalf("reconcile stats: %+v", st)
	}
	// Second retry is a plain replay of the committed in-memory record.
	resp2, serr2 := rig2.p.Submit(req)
	if serr2 != nil {
		t.Fatal(serr2)
	}
	if !resp2.Replayed || resp2.Reconciled || resp2.ReceiptSequence != 1 {
		t.Fatalf("second replay: %+v", resp2)
	}
	if env.sender.Calls() != 1 || env.sender.Applied() != 1 {
		t.Fatalf("second replay produced effect: calls=%d applied=%d", env.sender.Calls(), env.sender.Applied())
	}
}

func TestPipelineCrashAfterEgressApplyAndBeforeReceiptCommit(t *testing.T) {
	for _, step := range []PipelineStep{StepAfterEgressApply, StepBeforeReceiptCommit} {
		name := "after egress apply"
		if step == StepBeforeReceiptCommit {
			name = "before receipt commit"
		}
		t.Run(name, func(t *testing.T) {
			env := newPipeEnv(t)
			hookErr := errCode(ErrEgressFailed, "injected crash")
			rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
				cfg.CrashHook = func(s PipelineStep) *Error {
					if s == step {
						return hookErr
					}
					return nil
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			req := env.newRequest(t, 0x71, 1)
			if _, serr := rig.p.Submit(req); serr == nil || serr.Code != ErrEgressFailed {
				t.Fatalf("crash hook not surfaced: %v", serr)
			}
			// The effect executed and the lease was consumed, but the in-memory
			// receipt was not committed.
			if env.sender.Applied() != 1 || env.sender.Calls() != 1 {
				t.Fatalf("effect state: calls=%d applied=%d", env.sender.Calls(), env.sender.Applied())
			}
			if rig.wal.Stats().Entries != 1 || rig.log.Size() != 0 || !rig.p.Failed() {
				t.Fatalf("post-effect state: wal=%d log=%d failed=%v", rig.wal.Stats().Entries, rig.log.Size(), rig.p.Failed())
			}
			if err := rig.wal.Close(); err != nil {
				t.Fatal(err)
			}

			rig2, err2 := env.open(t, WALOptions{}, nil)
			if err2 != nil {
				t.Fatal(err2)
			}
			if rig2.rep.Entries != 1 || rig2.log.Size() != 1 {
				t.Fatalf("recovery: rep=%+v log=%d", rig2.rep, rig2.log.Size())
			}
			// The old lease was consumed before the crash; retrying with it is
			// rejected without touching the sender.
			if _, serr := rig2.p.Submit(req); serr == nil || serr.Code != ErrSecretLeaseReplayed {
				t.Fatalf("consumed lease retry: %v", serr)
			}
			if env.sender.Calls() != 1 {
				t.Fatal("replayed lease reached sender")
			}
			// A fresh lease for the same request binding reconciles; the
			// idempotent sender deduplicates the repeated idempotency key.
			env.freshLease(t, req)
			resp, serr := rig2.p.Submit(req)
			if serr != nil {
				t.Fatal(serr)
			}
			if !resp.Replayed || !resp.Reconciled || resp.ReceiptSequence != 1 || string(resp.Egress.Body) != "echo:[REDACTED]" {
				t.Fatalf("reconciled response: %+v", resp)
			}
			if env.sender.Applied() != 1 {
				t.Fatalf("reconcile applied duplicate effect: applied=%d", env.sender.Applied())
			}
			if env.sender.Calls() != 2 {
				t.Fatalf("reconcile did not call idempotent sender: calls=%d", env.sender.Calls())
			}
			if rig2.wal.Stats().Entries != 1 || rig2.log.Size() != 1 {
				t.Fatalf("reconcile durable state: wal=%d log=%d", rig2.wal.Stats().Entries, rig2.log.Size())
			}
			// A different request digest under the same idempotency key conflicts.
			conflict := *req
			conflict.ActionDigest[0] ^= 0x01
			if _, cerr := rig2.p.Submit(&conflict); cerr == nil || cerr.Code != ErrIdempotencyConflict {
				t.Fatalf("recovered conflict: %v", cerr)
			}
		})
	}
}

func TestPipelineTornTailAndCorruptRecovery(t *testing.T) {
	env := newPipeEnv(t)
	rig, err := env.open(t, WALOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := env.newRequest(t, 0x81, 1)
	if _, serr := rig.p.Submit(req); serr != nil {
		t.Fatal(serr)
	}
	if err := rig.wal.Close(); err != nil {
		t.Fatal(err)
	}
	validData, rerr := os.ReadFile(env.walPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	// Append a torn tail simulating a crash mid-frame write.
	f, oerr := os.OpenFile(env.walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if _, werr := f.Write(bytes.Repeat([]byte{0xab}, 37)); werr != nil {
		_ = f.Close()
		t.Fatal(werr)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	rig2, err2 := env.open(t, WALOptions{}, nil)
	if err2 != nil {
		t.Fatal(err2)
	}
	if !rig2.rep.Truncated || rig2.rep.TornTailBytes != 37 || rig2.rep.Entries != 1 || rig2.log.Size() != 1 {
		t.Fatalf("torn tail recovery report: %+v log=%d", rig2.rep, rig2.log.Size())
	}
	afterData, rerr2 := os.ReadFile(env.walPath)
	if rerr2 != nil {
		t.Fatal(rerr2)
	}
	if !bytes.Equal(afterData, validData) {
		t.Fatalf("torn tail not truncated to valid prefix: %d vs %d", len(afterData), len(validData))
	}
	// Reconcile the recovered request with a fresh lease; no second frame.
	env.freshLease(t, req)
	resp, serr := rig2.p.Submit(req)
	if serr != nil {
		t.Fatal(serr)
	}
	if !resp.Replayed || !resp.Reconciled || resp.ReceiptSequence != 1 {
		t.Fatalf("torn tail reconcile: %+v", resp)
	}
	if env.sender.Applied() != 1 || rig2.wal.Stats().Entries != 1 {
		t.Fatalf("torn tail reconcile state: applied=%d wal=%d", env.sender.Applied(), rig2.wal.Stats().Entries)
	}
	if err := rig2.wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Corruption in the middle of a valid frame fails closed without truncation.
	corruptPath := filepath.Join(env.dir, "corrupt.wal")
	corruptData := append([]byte(nil), validData...)
	corruptData[70] ^= 0x01
	if werr := os.WriteFile(corruptPath, corruptData, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, _, oerr := OpenWAL(corruptPath, WALOptions{}); oerr == nil || oerr.Code != ErrWALCorrupt {
		t.Fatalf("corrupt WAL open: %v", oerr)
	}
	afterCorrupt, rerr3 := os.ReadFile(corruptPath)
	if rerr3 != nil {
		t.Fatal(rerr3)
	}
	if !bytes.Equal(afterCorrupt, corruptData) {
		t.Fatal("corrupt WAL was modified")
	}

	// A valid WAL frame whose payload is not a receipt entry fails recovery.
	badEntryPath := filepath.Join(env.dir, "badentry.wal")
	badWAL, _, berr := OpenWAL(badEntryPath, WALOptions{})
	if berr != nil {
		t.Fatal(berr)
	}
	if aerr := badWAL.Append([]byte("not-a-receipt-entry")); aerr != nil {
		t.Fatal(aerr)
	}
	if cerr := badWAL.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	sink := &MemorySink{}
	log, lerr := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: env.logPriv, LogPub: env.logPub, WitnessPubs: env.wPubs,
		Suite: DefaultSuitePolicy(), CheckpointEntries: 64,
	})
	if lerr != nil {
		t.Fatal(lerr)
	}
	badOpen, _, boerr := OpenWAL(badEntryPath, WALOptions{})
	if boerr != nil {
		t.Fatal(boerr)
	}
	defer func() { _ = badOpen.Close() }()
	_, _, perr := OpenEgressPipeline(EgressPipelineConfig{
		Log: log, WAL: badOpen, Injector: env.cust, Sender: env.sender,
		Tick: FuncTick(func() uint64 { return env.tick }),
	})
	if perr == nil || perr.Code != ErrWALCorrupt {
		t.Fatalf("non-receipt WAL payload accepted: %v", perr)
	}
	// Recovery requires an empty receipt log.
	nonEmptyLog, nerr := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: env.logPriv, LogPub: env.logPub, WitnessPubs: env.wPubs,
		Suite: DefaultSuitePolicy(), CheckpointEntries: 64,
	})
	if nerr != nil {
		t.Fatal(nerr)
	}
	if _, aerr := nonEmptyLog.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); aerr != nil {
		t.Fatal(aerr)
	}
	emptyPath := filepath.Join(env.dir, "empty.wal")
	emptyWAL, _, eerr := OpenWAL(emptyPath, WALOptions{})
	if eerr != nil {
		t.Fatal(eerr)
	}
	defer func() { _ = emptyWAL.Close() }()
	if _, _, rerr := OpenEgressPipeline(EgressPipelineConfig{
		Log: nonEmptyLog, WAL: emptyWAL, Injector: env.cust, Sender: env.sender,
		Tick: FuncTick(func() uint64 { return env.tick }),
	}); rerr == nil || rerr.Code != ErrInvalidArgument {
		t.Fatalf("recovery into non-empty log accepted: %v", rerr)
	}
}

func TestPipelineCheckpointIntegration(t *testing.T) {
	// Successful checkpoint scheduling: every MaxEntries commits triggers a
	// 2-of-3 witness checkpoint that is installed in the log.
	env := newPipeEnv(t)
	witnesses := cpWitnesses(t, env.wPrivs, nil)
	var coord *CheckpointCoordinator
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		c, cerr := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
			Log: cfg.Log, LogSigner: env.logPriv, Witnesses: witnesses, WitnessPubs: env.wPubs, MaxEntries: 2,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		coord = c
		cfg.Coordinator = c
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		req := env.newRequest(t, byte(0x90+i), uint64(i+1))
		if _, serr := rig.p.Submit(req); serr != nil {
			t.Fatalf("submit %d: %v", i, serr)
		}
	}
	st := coord.Stats()
	if st.Checkpoints != 2 || st.LastTreeSize != 4 || st.EntriesSince != 0 || st.Blocked {
		t.Fatalf("coordinator stats: %+v", st)
	}
	body, bundle, lerr := rig.log.LastCheckpoint()
	if lerr != nil {
		t.Fatal(lerr)
	}
	dec, derr := DecodeCheckpointBody(body)
	if derr != nil || dec.TreeSize != 4 {
		t.Fatalf("checkpoint body: %+v %v", dec, derr)
	}
	if verr := VerifyCheckpointBundle(bundle, body, env.logPub, env.wPubs, DefaultSuitePolicy()); verr != nil {
		t.Fatalf("checkpoint bundle: %v", verr)
	}
	if env.sender.Applied() != 4 || rig.wal.Stats().Entries != 4 || rig.log.Size() != 4 {
		t.Fatalf("state: applied=%d wal=%d log=%d", env.sender.Applied(), rig.wal.Stats().Entries, rig.log.Size())
	}

	// Missing witness quorum blocks live mutation with zero effects/frames.
	env2 := newPipeEnv(t)
	good, _ := NewLocalWitness(env2.wPrivs[0], nil)
	badWitness := &scriptedWitness{fn: func([]byte, uint64) ([]byte, *Error) {
		return nil, errCode(ErrWitnessTimeout, "witness timeout")
	}}
	downWitness := &scriptedWitness{fn: func([]byte, uint64) ([]byte, *Error) {
		return nil, errCode(ErrCustodianDenied, "witness down")
	}}
	var coord2 *CheckpointCoordinator
	rig2, err := env2.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		c, cerr := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
			Log: cfg.Log, LogSigner: env2.logPriv,
			Witnesses: []CheckpointWitness{good, badWitness, downWitness}, WitnessPubs: env2.wPubs, MaxEntries: 1,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		coord2 = c
		cfg.Coordinator = c
	})
	if err != nil {
		t.Fatal(err)
	}
	r1 := env2.newRequest(t, 0xa1, 1)
	if _, serr := rig2.p.Submit(r1); serr != nil {
		t.Fatalf("first submit: %v", serr)
	}
	if !coord2.Blocked() {
		t.Fatal("coordinator not blocked after failed checkpoint")
	}
	if coord2.Stats().Checkpoints != 0 || coord2.Stats().QuorumFailures != 1 {
		t.Fatalf("coordinator stats: %+v", coord2.Stats())
	}
	r2 := env2.newRequest(t, 0xa2, 2)
	if _, serr := rig2.p.Submit(r2); serr == nil || serr.Code != ErrCheckpointNoQuorum {
		t.Fatalf("blocked mutation not denied: %v", serr)
	}
	st2 := rig2.p.Stats()
	if st2.CheckpointDenied != 1 || st2.Committed != 1 {
		t.Fatalf("pipeline stats: %+v", st2)
	}
	if env2.sender.Applied() != 1 || rig2.wal.Stats().Entries != 1 || rig2.log.Size() != 1 {
		t.Fatalf("blocked mutation produced state: applied=%d wal=%d log=%d", env2.sender.Applied(), rig2.wal.Stats().Entries, rig2.log.Size())
	}
	// No receipt checkpoint was installed while quorum was missing.
	if _, _, lerr := rig2.log.LastCheckpoint(); lerr == nil {
		t.Fatal("checkpoint installed without quorum")
	}
}

func TestPipelineConcurrentSubmissions(t *testing.T) {
	env := newPipeEnv(t)
	rig, err := env.open(t, WALOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	reqs := make([]*PipelineRequest, n)
	for i := 0; i < n; i++ {
		reqs[i] = env.newRequest(t, byte(0xb0+i), uint64(i+1))
	}
	var wg sync.WaitGroup
	errs := make([]*Error, n)
	seqs := make([]uint64, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, serr := rig.p.Submit(reqs[i])
			errs[i] = serr
			seqs[i] = resp.ReceiptSequence
		}(i)
	}
	wg.Wait()
	seen := make(map[uint64]bool, n)
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("submit %d: %v", i, errs[i])
		}
		if seqs[i] < 1 || seqs[i] > n || seen[seqs[i]] {
			t.Fatalf("duplicate or invalid sequence %d", seqs[i])
		}
		seen[seqs[i]] = true
	}
	st := rig.p.Stats()
	if st.Committed != n || st.Records != n {
		t.Fatalf("stats: %+v", st)
	}
	if env.sender.Applied() != n || rig.wal.Stats().Entries != n || rig.log.Size() != n {
		t.Fatalf("state: applied=%d wal=%d log=%d", env.sender.Applied(), rig.wal.Stats().Entries, rig.log.Size())
	}
	// Every idempotency key replays its stored response without new effects.
	for i := 0; i < n; i++ {
		resp, serr := rig.p.Submit(reqs[i])
		if serr != nil || !resp.Replayed || resp.ReceiptSequence != seqs[i] {
			t.Fatalf("replay %d: resp=%+v err=%v", i, resp, serr)
		}
	}
	if env.sender.Applied() != n || rig.wal.Stats().Entries != n {
		t.Fatal("concurrent replay produced new effect or frame")
	}
}

func TestPipelineRecoveryRejectsTamperedEntries(t *testing.T) {
	env := newPipeEnv(t)
	// Build a WAL whose receipt entry sequence does not match the frame
	// sequence: write two frames with a hand-built entry claiming sequence 2.
	walPath := filepath.Join(env.dir, "seqmismatch.wal")
	wal, _, werr := OpenWAL(walPath, WALOptions{})
	if werr != nil {
		t.Fatal(werr)
	}
	raw1, eerr := EncodeReceiptEntryAlloc(testEntry(2, [32]byte{}, 1, 1))
	if eerr != nil {
		t.Fatal(eerr)
	}
	if aerr := wal.Append(raw1); aerr != nil {
		t.Fatal(aerr)
	}
	if cerr := wal.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	wal2, _, oerr := OpenWAL(walPath, WALOptions{})
	if oerr != nil {
		t.Fatal(oerr)
	}
	defer func() { _ = wal2.Close() }()
	log, lerr := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: env.logPriv, LogPub: env.logPub, WitnessPubs: env.wPubs,
		Suite: DefaultSuitePolicy(), CheckpointEntries: 64,
	})
	if lerr != nil {
		t.Fatal(lerr)
	}
	_, _, perr := OpenEgressPipeline(EgressPipelineConfig{
		Log: log, WAL: wal2, Injector: env.cust, Sender: env.sender,
		Tick: FuncTick(func() uint64 { return env.tick }),
	})
	if perr == nil || perr.Code != ErrWALCorrupt {
		t.Fatalf("sequence mismatch accepted: %v", perr)
	}
}
