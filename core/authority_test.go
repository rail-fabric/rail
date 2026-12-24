// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"testing"
)

type authEnv struct {
	tick         uint64
	auth         *MutationAuthority
	log          *ReceiptLog
	sink         *MemorySink
	policyRaw    []byte
	approverID   [16]byte
	approverPriv ed25519.PrivateKey
	logPriv      ed25519.PrivateKey
	wPrivs       []ed25519.PrivateKey
	wPubs        []ed25519.PublicKey
}

func newAuthEnv(t *testing.T, maxIdem, maxEscrows int) *authEnv {
	t.Helper()
	logPrivs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	sink := &MemorySink{}
	rl, err := NewReceiptLog(ReceiptLogConfig{
		Sink:           sink,
		LogSigner:      logPrivs[0],
		WitnessSigners: wPrivs,
		WitnessPubs:    wPubs,
		Suite:          DefaultSuitePolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &authEnv{
		sink:         sink,
		log:          rl,
		approverID:   [16]byte{0x42},
		approverPriv: testPriv(123),
		logPriv:      logPrivs[0],
		wPrivs:       wPrivs,
		wPubs:        wPubs,
	}
	approvers := map[[16]byte]ed25519.PublicKey{
		e.approverID: e.approverPriv.Public().(ed25519.PublicKey),
	}
	auth, aerr := NewMutationAuthority(AuthorityConfig{
		Tick:           FuncTick(func() uint64 { return e.tick }),
		Log:            rl,
		Approvers:      approvers,
		MaxIdempotency: maxIdem,
		MaxEscrows:     maxEscrows,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	e.auth = auth
	_, raw := mustPolicy(t, 1, 1)
	e.policyRaw = raw
	if err := auth.ApplyPolicy(raw, 0); err != nil {
		t.Fatal(err)
	}
	return e
}

func testPriv(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed + byte(i)
	}
	return ed25519.NewKeyFromSeed(s)
}

func (e *authEnv) advanceLease(t *testing.T, target uint64) {
	t.Helper()
	for e.tick < target {
		if target < e.auth.leaseExpiresTick {
			e.tick = target
			return
		}
		next := e.auth.leaseExpiresTick - 1
		if next <= e.tick || next-e.tick < RenewMinInterval {
			t.Fatalf("cannot advance lease from tick %d expiry %d", e.tick, e.auth.leaseExpiresTick)
		}
		e.tick = next
		if err := e.auth.RenewLease(next); err != nil {
			t.Fatalf("renew at %d: %v", next, err)
		}
	}
}

func (e *authEnv) env(opcode uint8, flags uint16, epoch uint64, fencing, seq uint64, amount int64, resource uint64, idem byte, payload []byte) []byte {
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

func (e *authEnv) approvalFor(env []byte, token, expires uint64) []byte {
	v, _ := ParseEnvelope(env)
	a := &Approval{
		RequestDigest:  v.RequestDigest,
		IdempotencyKey: v.IdempotencyKey,
		FencingToken:   token,
		PolicyEpoch:    v.PolicyEpoch,
		AuthorityEpoch: 1,
		ExpiresTick:    expires,
		ApproverID:     e.approverID,
	}
	if err := SignApproval(a, e.approverPriv); err != nil {
		panic(err)
	}
	raw := EncodeApproval(a)
	out := make([]byte, ApprovalSize)
	copy(out, raw[:])
	return out
}

func TestAuthorityAllowLifecycleAndReplay(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 100
	env1 := e.env(1, 0, 1, 0, 1, 100, 7, 1, []byte("a"))
	resp, err := e.auth.Submit(env1)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if resp.Decision() != DecisionAllow || resp.Reason() != ReasonOK || resp.FencingToken() != 1 || resp.ReceiptSeq() != 1 {
		t.Fatalf("response mismatch: dec=%d reason=%d token=%d seq=%d", resp.Decision(), resp.Reason(), resp.FencingToken(), resp.ReceiptSeq())
	}
	if resp.AuthorityEpoch() != 1 || resp.PolicyEpoch() != 1 {
		t.Fatal("response epochs mismatch")
	}
	if e.log.Size() != 1 || e.sink.Len() != 1 {
		t.Fatalf("log size %d sink %d", e.log.Size(), e.sink.Len())
	}
	entryRaw, _ := e.log.Entry(1)
	entry, derr := DecodeReceiptEntry(entryRaw)
	if derr != nil {
		t.Fatal(derr)
	}
	if entry.Sequence != 1 || entry.FencingToken != 1 || entry.OutcomeCode != OutcomeCommitted ||
		entry.ActionDigest != ActionDigest(env1) || entry.DecisionDigest != resp.DecisionDigest() ||
		entry.PolicyHash != e.auth.Snapshot().PolicyHash || entry.AuthorityEpoch != 1 || entry.PrevEntryHash != [32]byte{} {
		t.Fatalf("entry mismatch: %+v", entry)
	}
	// Durable sink received the exact canonical bytes.
	if string(e.sink.Entry(0)) != string(entryRaw) {
		t.Fatal("sink bytes differ from log entry")
	}
	snap := e.auth.Snapshot()
	if snap.Rules[0].SpentMinor != 100 || snap.Rules[0].RateUsed != 1 || snap.Workloads[0].LastSequence != 1 || snap.CurrentTick != 100 {
		t.Fatalf("snapshot after commit mismatch: %+v", snap.Rules[0])
	}
	// Duplicate replay returns stored response, no new receipt or effect.
	dup, derr2 := e.auth.Submit(env1)
	if derr2 != nil {
		t.Fatalf("duplicate replay error: %v", derr2)
	}
	if dup != resp {
		t.Fatal("duplicate response differs")
	}
	if e.log.Size() != 1 || e.sink.Len() != 1 || e.auth.Snapshot().Rules[0].SpentMinor != 100 {
		t.Fatal("duplicate replay caused effect")
	}
	// Same idempotency key with different digest conflicts.
	conflict := e.env(1, 0, 1, 0, 2, 101, 7, 1, []byte("different"))
	cresp, cerr := e.auth.Submit(conflict)
	if cerr == nil || cerr.Code != ErrIdempotencyConflict || cresp.Decision() != DecisionDeny || cresp.Reason() != ReasonIdempotencyConflict {
		t.Fatalf("conflict: resp=%+v err=%v", cresp, cerr)
	}
	if e.log.Size() != 1 {
		t.Fatal("conflict appended receipt")
	}
	// Next mutation gets next token and sequence.
	env2 := e.env(1, 0, 1, 0, 2, 200, 7, 2, []byte("b"))
	resp2, err := e.auth.Submit(env2)
	if err != nil || resp2.Decision() != DecisionAllow || resp2.FencingToken() != 2 || resp2.ReceiptSeq() != 2 {
		t.Fatalf("second mutation: %+v %v", resp2, err)
	}
	if e.log.Size() != 2 {
		t.Fatal("second receipt missing")
	}
	entry2Raw, _ := e.log.Entry(2)
	entry2, _ := DecodeReceiptEntry(entry2Raw)
	if entry2.PrevEntryHash != LeafHash(entryRaw) {
		t.Fatal("entry2 prev hash mismatch")
	}
	if e.auth.Snapshot().Rules[0].SpentMinor != 300 {
		t.Fatal("spend accounting mismatch")
	}
	// Inclusion proof for both entries verifies against log root.
	root := e.log.Root()
	for seq := uint64(1); seq <= 2; seq++ {
		proof, perr := e.log.InclusionProof(seq)
		if perr != nil {
			t.Fatal(perr)
		}
		raw, _ := e.log.Entry(seq)
		if verr := VerifyInclusion(LeafHash(raw), proof.LeafIndex, proof.TreeSize, proof.Path[:proof.PathLen], root); verr != nil {
			t.Fatalf("proof seq %d: %v", seq, verr)
		}
	}
}

func TestAuthoritySequenceReplayAndRead(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 10
	env1 := e.env(1, 0, 1, 0, 1, 100, 7, 1, nil)
	if _, err := e.auth.Submit(env1); err != nil {
		t.Fatal(err)
	}
	// Replay same sequence with a different idempotency key -> SEQUENCE_REPLAY, no receipt.
	replay := e.env(1, 0, 1, 0, 1, 100, 7, 2, nil)
	resp, err := e.auth.Submit(replay)
	if err != nil {
		t.Fatalf("sequence replay returned error: %v", err)
	}
	if resp.Decision() != DecisionDeny || resp.Reason() != ReasonSequenceReplay {
		t.Fatalf("sequence replay: dec=%d reason=%d", resp.Decision(), resp.Reason())
	}
	if e.log.Size() != 1 || e.auth.Snapshot().Workloads[0].LastSequence != 1 {
		t.Fatal("replay changed state")
	}
	// Read opcode does not append a receipt or consume a token.
	read := e.env(2, 0, 1, 0, 2, 0, 7, 3, nil)
	rresp, rerr := e.auth.Submit(read)
	if rerr != nil || rresp.Decision() != DecisionAllow || rresp.FencingToken() != 0 || rresp.ReceiptSeq() != 0 {
		t.Fatalf("read: %+v %v", rresp, rerr)
	}
	if e.log.Size() != 1 {
		t.Fatal("read appended receipt")
	}
}

func TestAuthorityEscrowLifecycle(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 100
	payload := []byte("escrow")
	envEsc := e.env(1, 0, 1, 0, 1, 600, 7, 10, payload)
	escResp, err := e.auth.Submit(envEsc)
	if err != nil {
		t.Fatalf("escrow submit: %v", err)
	}
	if escResp.Decision() != DecisionEscrow || escResp.Reason() != ReasonEscrowRequired || escResp.FencingToken() != 1 || escResp.ReceiptSeq() != 0 {
		t.Fatalf("escrow response: %+v", escResp)
	}
	if e.log.Size() != 0 {
		t.Fatal("escrow pending produced receipt")
	}
	if e.auth.Snapshot().Rules[0].SpentMinor != 0 || e.auth.Snapshot().Workloads[0].LastSequence != 1 {
		t.Fatal("escrow pending snapshot accounting wrong")
	}
	// Duplicate escrow submit returns stored response.
	dup, derr := e.auth.Submit(envEsc)
	if derr != nil || dup != escResp {
		t.Fatalf("escrow duplicate: %+v %v", dup, derr)
	}
	// Release before approval is rejected.
	relEnv := e.env(3, 0, 1, 1, 2, 600, 7, 10, payload)
	if resp, rerr := e.auth.Submit(relEnv); rerr == nil || rerr.Code != ErrEscrowInvalid || resp.Reason() != ReasonEscrowInvalid {
		t.Fatalf("release before approval: %+v %v", resp, rerr)
	}
	if e.log.Size() != 0 {
		t.Fatal("unapproved release produced receipt")
	}
	// Mismatched approval rejected: wrong token.
	badApproval := e.approvalFor(envEsc, 1, 100+900000)
	badApproval[64] ^= 0x01 // token byte inside approval
	if aerr := e.auth.Approve(badApproval); aerr == nil {
		t.Fatal("mismatched approval accepted")
	}
	// Valid approval.
	approval := e.approvalFor(envEsc, 1, 100+900000)
	if aerr := e.auth.Approve(approval); aerr != nil {
		t.Fatalf("approve: %v", aerr)
	}
	// Duplicate identical approval idempotent.
	if aerr := e.auth.Approve(approval); aerr != nil {
		t.Fatalf("duplicate approve: %v", aerr)
	}
	// Mismatched approval after approval is rejected.
	other := e.approvalFor(envEsc, 1, 100+900000)
	other[96] ^= 0x01 // approver id -> unknown key, but parse still valid; signature invalid
	if aerr := e.auth.Approve(other); aerr == nil {
		t.Fatal("mismatched approval after approval accepted")
	}
	// Release commits.
	relResp, rerr := e.auth.Submit(relEnv)
	if rerr != nil || relResp.Decision() != DecisionAllow || relResp.Reason() != ReasonOK || relResp.FencingToken() != 1 || relResp.ReceiptSeq() != 1 {
		t.Fatalf("release: %+v %v", relResp, rerr)
	}
	if e.log.Size() != 1 {
		t.Fatal("release receipt missing")
	}
	if e.auth.Snapshot().Rules[0].SpentMinor != 600 || e.auth.Snapshot().Workloads[0].LastSequence != 2 {
		t.Fatalf("snapshot after release: %+v", e.auth.Snapshot().Rules[0])
	}
	// Duplicate release after commit returns stored ALLOW response, no new receipt.
	relDup, rderr := e.auth.Submit(relEnv)
	if rderr != nil || relDup != relResp {
		t.Fatalf("duplicate release: %+v %v", relDup, rderr)
	}
	if e.log.Size() != 1 {
		t.Fatal("duplicate release produced receipt")
	}
	// Duplicate approval after commit with same digest is idempotent.
	if aerr := e.auth.Approve(approval); aerr != nil {
		t.Fatalf("approve after commit: %v", aerr)
	}
}

func TestAuthorityEscrowExpiryAndStaleToken(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 100
	envEsc := e.env(1, 0, 1, 0, 1, 600, 7, 20, []byte("e"))
	escResp, err := e.auth.Submit(envEsc)
	if err != nil || escResp.Decision() != DecisionEscrow {
		t.Fatalf("escrow: %+v %v", escResp, err)
	}
	// Expire without approval (advance the authority lease so the lease is valid).
	e.advanceLease(t, 100+900000)
	if aerr := e.auth.Approve(e.approvalFor(envEsc, 1, 100+900000)); aerr == nil || aerr.Code != ErrEscrowExpired {
		t.Fatalf("approve expired: %v", aerr)
	}
	relEnv := e.env(3, 0, 1, 1, 2, 600, 7, 20, []byte("e"))
	if resp, rerr := e.auth.Submit(relEnv); rerr == nil || rerr.Code != ErrEscrowExpired || resp.Reason() != ReasonEscrowExpired {
		t.Fatalf("release expired: %+v %v", resp, rerr)
	}
	// Token never reused after expiry: resource 8 starts at token 1, resource 7
	// (which consumed token 1 for the expired escrow) gets token 2.
	e.advanceLease(t, 100+900001)
	next := e.env(1, 0, 1, 0, 2, 10, 8, 21, nil)
	nresp, nerr := e.auth.Submit(next)
	if nerr != nil || nresp.Decision() != DecisionAllow || nresp.FencingToken() != 1 || nresp.ReceiptSeq() != 1 {
		t.Fatalf("next after expiry: %+v %v", nresp, nerr)
	}
	next7 := e.env(1, 0, 1, 0, 3, 10, 7, 24, nil)
	nresp7, nerr7 := e.auth.Submit(next7)
	if nerr7 != nil || nresp7.Decision() != DecisionAllow || nresp7.FencingToken() != 2 || nresp7.ReceiptSeq() != 2 {
		t.Fatalf("resource7 after expiry: %+v %v", nresp7, nerr7)
	}
	// Stale token scenario: new escrow on resource 7 amount 600 -> token 3.
	envEsc2 := e.env(1, 0, 1, 0, 4, 600, 7, 22, []byte("e2"))
	esc2, err := e.auth.Submit(envEsc2)
	if err != nil || esc2.Decision() != DecisionEscrow || esc2.FencingToken() != 3 {
		t.Fatalf("escrow2: %+v %v", esc2, err)
	}
	if aerr := e.auth.Approve(e.approvalFor(envEsc2, 3, 100+900001+900000)); aerr != nil {
		t.Fatalf("approve2: %v", aerr)
	}
	// Another mutation on resource 7 takes token 4.
	envAdv := e.env(1, 0, 1, 0, 5, 10, 7, 23, nil)
	if r, err := e.auth.Submit(envAdv); err != nil || r.FencingToken() != 4 {
		t.Fatalf("advance token: %+v %v", r, err)
	}
	rel2 := e.env(3, 0, 1, 3, 6, 600, 7, 22, []byte("e2"))
	if resp, rerr := e.auth.Submit(rel2); rerr == nil || rerr.Code != ErrFencingRegression || resp.Reason() != ReasonFencingRegression {
		t.Fatalf("stale token release: %+v %v", resp, rerr)
	}
	if e.log.Size() != 3 {
		t.Fatalf("stale release produced receipt: log size %d", e.log.Size())
	}
}

func TestAuthorityPolicyAndLease(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 0
	// Lease renewal rules.
	if err := e.auth.RenewLease(1000); err == nil || err.Code != ErrLeaseRenewTooSoon {
		t.Fatalf("renew too soon: %v", err)
	}
	if err := e.auth.RenewLease(2000); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if snap := e.auth.Snapshot(); snap.LeaseExpiresTick != 7000 || snap.CurrentTick != 2000 {
		t.Fatalf("lease after renew: %+v", snap)
	}
	if err := e.auth.RenewLease(3000); err == nil || err.Code != ErrLeaseRenewTooSoon {
		t.Fatalf("renew second too soon: %v", err)
	}
	// Tick regression.
	e.tick = 1000
	if _, err := e.auth.Submit(e.env(1, 0, 1, 0, 1, 10, 8, 1, nil)); err == nil || err.Code != ErrTickRegression {
		t.Fatalf("tick regression submit: %v", err)
	}
	// Lease expiry denies new mutation.
	e.tick = 7000
	resp, err := e.auth.Submit(e.env(1, 0, 1, 0, 1, 10, 8, 1, nil))
	if err != nil {
		// Authority may deny with nil error or lease error; either way no commit.
		t.Logf("submit after expiry error: %v", err)
	}
	if resp.Decision() != DecisionDeny || resp.Reason() != ReasonLeaseExpired {
		t.Fatalf("submit after expiry: dec=%d reason=%d", resp.Decision(), resp.Reason())
	}
	if err := e.auth.RenewLease(7000); err == nil || err.Code != ErrLeaseExpired {
		t.Fatalf("renew after expiry: %v", err)
	}
	if e.log.Size() != 0 {
		t.Fatal("expired lease committed")
	}
	// Policy change advances authority epoch by exactly one and resets counters.
	e.tick = 8000
	if err := e.auth.RenewLease(9000); err == nil {
		t.Fatal("renew after expiry accepted")
	}
	// Apply new policy with authority epoch 2, policy epoch 2.
	rules := []PolicyRule{{ResourceID: 7, AllowedOps: 0x0007, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500}}
	raw2, berr := BuildPolicy(2, 2, 2, 5000, 900000, 0x0007, rules)
	if berr != nil {
		t.Fatal(berr)
	}
	if aerr := e.auth.ApplyPolicy(raw2, 8000); aerr != nil {
		t.Fatalf("apply policy2: %v", aerr)
	}
	snap := e.auth.Snapshot()
	if snap.AuthorityEpoch != 2 || snap.PolicyEpoch != 2 || snap.LeaseExpiresTick != 13000 {
		t.Fatalf("snapshot after policy2: %+v", snap)
	}
	// Old epoch request denied.
	oldReq := e.env(1, 0, 1, 0, 1, 10, 7, 1, nil)
	oresp, oerr := e.auth.Submit(oldReq)
	if oerr != nil || oresp.Decision() != DecisionDeny || oresp.Reason() != ReasonStaleEpoch {
		t.Fatalf("old epoch request: %+v %v", oresp, oerr)
	}
	// Policy with authority epoch 2 again (not incrementing) rejected.
	rawBad, _ := BuildPolicy(3, 2, 3, 5000, 900000, 0x0007, rules)
	if aerr := e.auth.ApplyPolicy(rawBad, 8100); aerr == nil || aerr.Code != ErrAuthorityEpoch {
		t.Fatalf("non-incrementing authority epoch: %v", aerr)
	}
	// Policy with non-increasing policy epoch rejected.
	rawBad2, _ := BuildPolicy(2, 3, 2, 5000, 900000, 0x0007, rules)
	if aerr := e.auth.ApplyPolicy(rawBad2, 8100); aerr == nil || aerr.Code != ErrStaleEpoch {
		t.Fatalf("non-increasing policy epoch: %v", aerr)
	}
	// Valid third policy.
	raw3, _ := BuildPolicy(3, 3, 3, 5000, 900000, 0x0007, rules)
	if aerr := e.auth.ApplyPolicy(raw3, 8200); aerr != nil {
		t.Fatalf("apply policy3: %v", aerr)
	}
	if e.auth.Snapshot().AuthorityEpoch != 3 {
		t.Fatal("authority epoch not 3")
	}
}

func TestAuthorityRecovery(t *testing.T) {
	// Case 1: PendingCommit record with matching durable entry -> COMMITTED.
	e := newAuthEnv(t, 0, 0)
	e.tick = 10
	env := e.env(1, 0, 1, 0, 1, 100, 7, 30, []byte("rec"))
	v, _ := ParseEnvelope(env)
	entry := &ReceiptEntry{
		Sequence: 1, ActionDigest: ActionDigest(env), DecisionDigest: [32]byte{1}, PolicyHash: e.auth.Snapshot().PolicyHash,
		FencingToken: 1, IdempotencyKey: v.IdempotencyKey, AuthorityEpoch: 1, OutcomeCode: OutcomeCommitted,
	}
	if seq, err := e.log.AppendDurable(entry); err != nil || seq != 1 {
		t.Fatalf("seed log: %v", err)
	}
	rec := &idemRecord{
		Key: v.IdempotencyKey, RequestDigest: v.RequestDigest, ActionDigest: ActionDigest(env), State: IdemPendingCommit,
		FencingToken: 1, CreatedTick: 10, AmountMinor: 100, ResourceID: 7, WorkloadID: v.WorkloadID,
		RequestSequence: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	rec.Response = denyFor(&v, e.auth.Snapshot(), ReasonOK)
	e.auth.idem[v.IdempotencyKey] = rec
	e.auth.highestToken[7] = 1
	if rerr := e.auth.Recover(); rerr != nil {
		t.Fatalf("recover: %v", rerr)
	}
	if rec.State != IdemCommitted || rec.ReceiptSeq != 1 || !rec.Applied {
		t.Fatalf("reconciled record: %+v", rec)
	}
	if e.auth.Snapshot().Rules[0].SpentMinor != 100 || e.auth.Snapshot().Workloads[0].LastSequence != 1 {
		t.Fatal("recovery did not apply snapshot counters")
	}
	if e.log.Size() != 1 {
		t.Fatal("recovery appended receipt")
	}

	// Case 2: PendingCommit record without durable entry -> ABORTED, retry allowed.
	e2 := newAuthEnv(t, 0, 0)
	e2.tick = 20
	env2 := e2.env(1, 0, 1, 0, 1, 100, 7, 31, []byte("rec2"))
	v2, _ := ParseEnvelope(env2)
	rec2 := &idemRecord{
		Key: v2.IdempotencyKey, RequestDigest: v2.RequestDigest, ActionDigest: ActionDigest(env2), State: IdemPendingCommit,
		FencingToken: 1, CreatedTick: 20, AmountMinor: 100, ResourceID: 7, WorkloadID: v2.WorkloadID,
		RequestSequence: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	e2.auth.idem[v2.IdempotencyKey] = rec2
	e2.auth.highestToken[7] = 1
	if rerr := e2.auth.Recover(); rerr != nil {
		t.Fatalf("recover2: %v", rerr)
	}
	if rec2.State != IdemAborted {
		t.Fatalf("record not aborted: %+v", rec2)
	}
	resp, err := e2.auth.Submit(env2)
	if err != nil || resp.Decision() != DecisionAllow || resp.FencingToken() != 2 || resp.ReceiptSeq() != 1 {
		t.Fatalf("retry after abort: %+v %v", resp, err)
	}

	// Case 3: sink failure leaves PENDING_COMMIT, token consumed, no snapshot change; recovery aborts.
	e3 := newAuthEnv(t, 0, 0)
	e3.tick = 30
	e3.sink.failAt = 1
	env3 := e3.env(1, 0, 1, 0, 1, 100, 7, 32, []byte("sinkfail"))
	resp3, err3 := e3.auth.Submit(env3)
	if err3 == nil || err3.Code != ErrReceiptUnavailable || resp3.Decision() != DecisionDeny {
		t.Fatalf("sink failure: %+v %v", resp3, err3)
	}
	if e3.log.Size() != 0 || e3.auth.Snapshot().Rules[0].SpentMinor != 0 || e3.auth.Snapshot().Workloads[0].LastSequence != 0 {
		t.Fatal("failed append changed snapshot or log")
	}
	v3, _ := ParseEnvelope(env3)
	rec3 := e3.auth.idem[v3.IdempotencyKey]
	if rec3 == nil || rec3.State != IdemPendingCommit || e3.auth.highestToken[7] != 1 {
		t.Fatalf("failed append record/token: %+v", rec3)
	}
	if rerr := e3.auth.Recover(); rerr != nil {
		t.Fatal(rerr)
	}
	if rec3.State != IdemAborted {
		t.Fatalf("sink failure recovery state %d", rec3.State)
	}
	resp3b, err3b := e3.auth.Submit(env3)
	if err3b != nil || resp3b.Decision() != DecisionAllow || resp3b.FencingToken() != 2 || resp3b.ReceiptSeq() != 1 {
		t.Fatalf("retry after sink failure: %+v %v", resp3b, err3b)
	}

	// Case 4: escrow recovery -> ABORTED or EXPIRED, never committed.
	e4 := newAuthEnv(t, 0, 0)
	e4.tick = 40
	escEnv := e4.env(1, 0, 1, 0, 1, 600, 7, 33, []byte("e"))
	if resp, err := e4.auth.Submit(escEnv); err != nil || resp.Decision() != DecisionEscrow {
		t.Fatalf("escrow: %+v %v", resp, err)
	}
	if rerr := e4.auth.Recover(); rerr != nil {
		t.Fatal(rerr)
	}
	esc := e4.auth.escrows[[16]byte{33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55}]
	if esc == nil {
		// locate by scanning if key layout differs
		for _, x := range e4.auth.escrows {
			esc = x
		}
	}
	if esc == nil || esc.State != EscrowAborted {
		t.Fatalf("escrow recovery state: %+v", esc)
	}
	// Approved escrow also becomes aborted on recovery.
	escEnv2 := e4.env(1, 0, 1, 0, 2, 600, 7, 34, []byte("e2"))
	escResp2, err := e4.auth.Submit(escEnv2)
	if err != nil || escResp2.Decision() != DecisionEscrow {
		t.Fatalf("escrow2: %+v %v", escResp2, err)
	}
	if aerr := e4.auth.Approve(e4.approvalFor(escEnv2, 2, 40+900000)); aerr != nil {
		t.Fatalf("approve2: %v", aerr)
	}
	if rerr := e4.auth.Recover(); rerr != nil {
		t.Fatal(rerr)
	}
	foundAborted := false
	for _, x := range e4.auth.escrows {
		if x.State == EscrowAborted {
			foundAborted = true
		}
		if x.State == EscrowCommitted {
			t.Fatal("recovery committed an escrow")
		}
	}
	if !foundAborted {
		t.Fatal("approved escrow not aborted on recovery")
	}
	// Expired escrow recovery.
	escEnv3 := e4.env(1, 0, 1, 0, 3, 600, 7, 35, []byte("e3"))
	if resp, err := e4.auth.Submit(escEnv3); err != nil || resp.Decision() != DecisionEscrow {
		t.Fatalf("escrow3: %+v %v", resp, err)
	}
	e4.tick = 40 + 900000
	if rerr := e4.auth.Recover(); rerr != nil {
		t.Fatal(rerr)
	}
	foundExpired := false
	for _, x := range e4.auth.escrows {
		if x.State == EscrowExpired {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("expired escrow not marked expired")
	}
	if e4.log.Size() != 0 {
		t.Fatal("recovery appended receipts")
	}
}

func TestAuthorityCapacityAndExhaustion(t *testing.T) {
	// Idempotency table full.
	e := newAuthEnv(t, 1, 0)
	e.tick = 10
	if _, err := e.auth.Submit(e.env(1, 0, 1, 0, 1, 10, 8, 1, nil)); err != nil {
		t.Fatal(err)
	}
	resp, err := e.auth.Submit(e.env(1, 0, 1, 0, 2, 10, 8, 2, nil))
	if err == nil || err.Code != ErrIdempotencyTableFull || resp.Decision() != DecisionDeny || resp.Reason() != ReasonResourceExhausted {
		t.Fatalf("idem full: %+v %v", resp, err)
	}
	if e.log.Size() != 1 {
		t.Fatal("idem full committed")
	}
	// Escrow table full.
	e2 := newAuthEnv(t, 0, 1)
	e2.tick = 10
	if resp, err := e2.auth.Submit(e2.env(1, 0, 1, 0, 1, 600, 7, 1, nil)); err != nil || resp.Decision() != DecisionEscrow {
		t.Fatalf("escrow1: %+v %v", resp, err)
	}
	resp, err = e2.auth.Submit(e2.env(1, 0, 1, 0, 2, 600, 7, 2, nil))
	if err == nil || err.Code != ErrEscrowTableFull || resp.Reason() != ReasonResourceExhausted {
		t.Fatalf("escrow full: %+v %v", resp, err)
	}
	// Fencing exhaustion.
	e3 := newAuthEnv(t, 0, 0)
	e3.tick = 10
	e3.auth.highestToken[8] = math.MaxUint64
	resp, err = e3.auth.Submit(e3.env(1, 0, 1, 0, 1, 10, 8, 1, nil))
	if err == nil || err.Code != ErrFencingExhausted || resp.Decision() != DecisionDeny {
		t.Fatalf("fencing exhausted: %+v %v", resp, err)
	}
	if e3.log.Size() != 0 {
		t.Fatal("fencing exhaustion committed")
	}
	// Workload table capacity: fill 16 workloads then 17th rejected.
	e4 := newAuthEnv(t, 0, 0)
	e4.tick = 10
	for i := 0; i < MaxWorkloads; i++ {
		var w [16]byte
		binary.LittleEndian.PutUint64(w[0:8], uint64(i+1))
		var k [16]byte
		binary.LittleEndian.PutUint64(k[0:8], uint64(100+i))
		env, berr := BuildEnvelope(1, 0, 1, 0, 1, 10, w, 8, k, nil)
		if berr != nil {
			t.Fatal(berr)
		}
		if resp, err := e4.auth.Submit(env); err != nil || resp.Decision() != DecisionAllow {
			t.Fatalf("workload %d: %+v %v", i, resp, err)
		}
	}
	var w17 [16]byte
	binary.LittleEndian.PutUint64(w17[0:8], 999)
	var k17 [16]byte
	binary.LittleEndian.PutUint64(k17[0:8], 999)
	env17, _ := BuildEnvelope(1, 0, 1, 0, 1, 10, w17, 8, k17, nil)
	resp, err = e4.auth.Submit(env17)
	if err == nil || err.Code != ErrResourceExhausted || resp.Reason() != ReasonResourceExhausted {
		t.Fatalf("workload 17: %+v %v", resp, err)
	}
}

func TestAuthorityApprovalFailures(t *testing.T) {
	e := newAuthEnv(t, 0, 0)
	e.tick = 100
	envEsc := e.env(1, 0, 1, 0, 1, 600, 7, 50, []byte("a"))
	if resp, err := e.auth.Submit(envEsc); err != nil || resp.Decision() != DecisionEscrow {
		t.Fatalf("escrow: %+v %v", resp, err)
	}
	approval := e.approvalFor(envEsc, 1, 100+900000)
	// Unknown approver id.
	badID := append([]byte(nil), approval...)
	badID[96] ^= 0xff
	if err := e.auth.Approve(badID); err == nil || err.Code != ErrApprovalInvalid {
		t.Fatalf("unknown approver: %v", err)
	}
	// Tampered signature.
	badSig := append([]byte(nil), approval...)
	badSig[len(badSig)-1] ^= 0x01
	if err := e.auth.Approve(badSig); err == nil || err.Code != ErrApprovalInvalid {
		t.Fatalf("bad signature: %v", err)
	}
	// Malformed length.
	if err := e.auth.Approve(approval[:100]); err == nil || err.Code != ErrApprovalInvalid {
		t.Fatalf("short approval: %v", err)
	}
	// Unknown escrow (different idempotency key, valid signature).
	var k [16]byte
	k[0] = 0x77
	v, _ := ParseEnvelope(envEsc)
	a2 := &Approval{
		RequestDigest: v.RequestDigest, IdempotencyKey: k, FencingToken: 1,
		PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: 100 + 900000, ApproverID: e.approverID,
	}
	if err := SignApproval(a2, e.approverPriv); err != nil {
		t.Fatal(err)
	}
	raw2 := EncodeApproval(a2)
	if err := e.auth.Approve(raw2[:]); err == nil || err.Code != ErrEscrowNotFound {
		t.Fatalf("unknown escrow: %v", err)
	}
	// Expiry mismatch.
	wrongExp := e.approvalFor(envEsc, 1, 100+900000-1)
	if err := e.auth.Approve(wrongExp); err == nil || err.Code != ErrEscrowInvalid {
		t.Fatalf("expiry mismatch: %v", err)
	}
	// Policy change invalidates pending approval.
	rules := []PolicyRule{{ResourceID: 7, AllowedOps: 7, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500}}
	rawP2, _ := BuildPolicy(2, 2, 2, 5000, 900000, 7, rules)
	if err := e.auth.ApplyPolicy(rawP2, 100); err != nil {
		t.Fatal(err)
	}
	if err := e.auth.Approve(approval); err == nil || err.Code != ErrEscrowInvalid {
		t.Fatalf("approval after policy change: %v", err)
	}
}

func TestAuthorityReceiptQueueFull(t *testing.T) {
	logPrivs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	sink := &MemorySink{}
	rl, lerr := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: logPrivs[0], WitnessSigners: wPrivs, WitnessPubs: wPubs,
		Suite: DefaultSuitePolicy(), MaxEntries: 1,
	})
	if lerr != nil {
		t.Fatal(lerr)
	}
	tick := uint64(10)
	auth, aerr := NewMutationAuthority(AuthorityConfig{Tick: FuncTick(func() uint64 { return tick }), Log: rl})
	if aerr != nil {
		t.Fatal(aerr)
	}
	_, raw := mustPolicy(t, 1, 1)
	if err := auth.ApplyPolicy(raw, 0); err != nil {
		t.Fatal(err)
	}
	var w [16]byte
	w[0] = 0xAA
	env1, _ := BuildEnvelope(1, 0, 1, 0, 1, 10, w, 8, [16]byte{1}, nil)
	if resp, err := auth.Submit(env1); err != nil || resp.Decision() != DecisionAllow {
		t.Fatalf("first: %+v %v", resp, err)
	}
	env2, _ := BuildEnvelope(1, 0, 1, 0, 2, 10, w, 8, [16]byte{2}, nil)
	resp, err := auth.Submit(env2)
	if err == nil || err.Code != ErrQueueFull || resp.Decision() != DecisionDeny || resp.Reason() != ReasonQueueFull {
		t.Fatalf("queue full: %+v %v", resp, err)
	}
	if rl.Size() != 1 || auth.Snapshot().Rules[1].SpentMinor != 10 {
		t.Fatal("queue full changed state")
	}
	if rerr := auth.Recover(); rerr != nil {
		t.Fatal(rerr)
	}
	if rec := auth.idem[[16]byte{2}]; rec == nil || rec.State != IdemAborted {
		t.Fatalf("queue full record recovery: %+v", rec)
	}
}
