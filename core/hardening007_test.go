// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"testing"
	"time"
)

func TestBootTickDomain(t *testing.T) {
	a := BootTick()
	time.Sleep(2 * time.Millisecond)
	b := BootTick()
	if b < a {
		t.Fatalf("boot tick regressed: %d -> %d", a, b)
	}
	if b == 0 {
		t.Fatal("boot tick returned zero")
	}
	if !BootTimeClockAvailable() {
		t.Fatal("expected a boot-time clock on this platform")
	}
	var _ TickSource = BootClock{}
}

func TestHybridReceiptAndDowngrade(t *testing.T) {
	edPrivs, edPubs := testKeys(31, 1)
	seed := [32]byte{}
	for i := range seed {
		seed[i] = byte(0x80 + i)
	}
	mlPriv := MLDSA65KeyFromSeed(seed)
	mlPubBytes := MLDSA65PublicFromSeed(seed)
	mlPub, err := MLDSA65PublicKeyFromBytes(mlPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewMerkleTree()
	entries := make([][]byte, 4)
	for i := range entries {
		raw, eerr := EncodeReceiptEntryAlloc(testEntry(uint64(i+1), [32]byte{byte(i)}, uint64(i+1), byte(i+1)))
		if eerr != nil {
			t.Fatal(eerr)
		}
		entries[i] = raw
		tree.AppendLeaf(LeafHash(entries[i]))
	}
	var pathArr [MaxProofHashes][32]byte
	n, perr := tree.InclusionPath(2, &pathArr)
	if perr != nil {
		t.Fatal(perr)
	}
	path := make([][32]byte, n)
	for i := 0; i < n; i++ {
		path[i] = pathArr[i]
	}
	hybrid, herr := BuildHybridInclusionReceipt(entries[2], 4, 2, path, edPrivs[0], mlPriv)
	if herr != nil {
		t.Fatal(herr)
	}
	root, verr := VerifyHybridInclusionReceipt(hybrid, entries[2], edPubs[0], mlPub, DefaultSuitePolicy())
	if verr != nil {
		t.Fatalf("hybrid verify: %v", verr)
	}
	if root != tree.Root() {
		t.Fatalf("hybrid root mismatch")
	}
	// Downgrade: a single-signature receipt must be rejected when hybrid is required.
	single, serr := BuildInclusionReceipt(entries[2], 4, 2, path, EmitAlg, edPrivs[0])
	if serr != nil {
		t.Fatal(serr)
	}
	reqHybrid := DefaultSuitePolicy()
	reqHybrid.RequireHybrid = true
	if _, rerr := VerifyInclusionReceipt(single, entries[2], edPubs[0], reqHybrid); rerr == nil || rerr.Code != ErrHybridRequired {
		t.Fatalf("downgrade not rejected: %v", rerr)
	}
	// Tampered ML-DSA signature must fail.
	tampered := append([]byte(nil), hybrid...)
	tampered[len(tampered)-1] ^= 0x01
	if _, rerr := VerifyHybridInclusionReceipt(tampered, entries[2], edPubs[0], mlPub, DefaultSuitePolicy()); rerr == nil {
		t.Fatal("tampered hybrid accepted")
	}
	// Tampered proof/entry must fail.
	if _, rerr := VerifyHybridInclusionReceipt(hybrid, entries[3], edPubs[0], mlPub, DefaultSuitePolicy()); rerr == nil {
		t.Fatal("hybrid accepted for wrong entry")
	}
	// Wrong ML-DSA key must fail.
	otherSeed := seed
	otherSeed[0] ^= 0xff
	otherPub, _ := MLDSA65PublicKeyFromBytes(MLDSA65PublicFromSeed(otherSeed))
	if _, rerr := VerifyHybridInclusionReceipt(hybrid, entries[2], edPubs[0], otherPub, DefaultSuitePolicy()); rerr == nil {
		t.Fatal("hybrid accepted with wrong mldsa key")
	}
}

func TestVerifyInclusionBatch(t *testing.T) {
	privs, pubs := testKeys(31, 1)
	tree := NewMerkleTree()
	entries := make([][]byte, 8)
	for i := range entries {
		raw, eerr := EncodeReceiptEntryAlloc(testEntry(uint64(i+1), [32]byte{byte(i)}, uint64(i+1), byte(i+1)))
		if eerr != nil {
			t.Fatal(eerr)
		}
		entries[i] = raw
		tree.AppendLeaf(LeafHash(entries[i]))
	}
	receipts := make([][]byte, len(entries))
	for i := range entries {
		var arr [MaxProofHashes][32]byte
		n, err := tree.InclusionPath(uint64(i), &arr)
		if err != nil {
			t.Fatal(err)
		}
		path := make([][32]byte, n)
		for j := 0; j < n; j++ {
			path[j] = arr[j]
		}
		r, err := BuildInclusionReceipt(entries[i], uint64(len(entries)), uint64(i), path, EmitAlg, privs[0])
		if err != nil {
			t.Fatal(err)
		}
		receipts[i] = r
	}
	roots, err := VerifyInclusionBatch(entries, receipts, pubs[0], DefaultSuitePolicy())
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range roots {
		if r != tree.Root() {
			t.Fatalf("batch root %d mismatch", i)
		}
	}
	// A tampered member fails the whole batch.
	bad := make([][]byte, len(receipts))
	copy(bad, receipts)
	bad[3] = append([]byte(nil), receipts[3]...)
	bad[3][len(bad[3])-1] ^= 0x01
	if _, err := VerifyInclusionBatch(entries, bad, pubs[0], DefaultSuitePolicy()); err == nil {
		t.Fatal("tampered batch member accepted")
	}
}

func TestCapabilityPinning(t *testing.T) {
	att := newAttestEnv(t)
	cust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	secretID := custID(0x61)
	capability := SecretCapability{
		Methods:      []uint8{EgressMethodPOST},
		PathPrefix:   "/v1/",
		MaxBodyBytes: 8,
	}
	if rerr := cust.RegisterSecretWithCapability(secretID, []byte("cap-secret-0123456789"), "X-Auth-Token", "", []string{"api.example.test"}, capability, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	issue := func(idemByte byte) ([]byte, LeaseRequest) {
		ev, _ := att.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
		res, verr := att.verifier.Verify(ev, 1000)
		if verr != nil {
			t.Fatal(verr)
		}
		req := LeaseRequest{
			WorkloadID: att.workload, SecretID: secretID,
			RequestDigest: custDigest(idemByte), IdempotencyKey: custID(idemByte),
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}
		tok, ierr := cust.IssueLease(res, req, 1000)
		if ierr != nil {
			t.Fatal(ierr)
		}
		return tok, req
	}
	egress := func(req LeaseRequest) *EgressRequest {
		return &EgressRequest{
			Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443,
			Path: "/v1/items", Body: []byte(`{"a":1}`),
			WorkloadID: att.workload, SecretID: secretID,
			IdempotencyKey: req.IdempotencyKey, RequestDigest: req.RequestDigest,
		}
	}
	// Allowed.
	tok, req := issue(0x11)
	if _, uerr := cust.UseLease(tok, egress(req), NewMemorySender(nil), 1000); uerr != nil {
		t.Fatalf("allowed request denied: %v", uerr)
	}
	// Wrong method.
	tok, req = issue(0x12)
	er := egress(req)
	er.Method = EgressMethodGET
	if _, uerr := cust.UseLease(tok, er, NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("wrong method: %v", uerr)
	}
	// Wrong path.
	tok, req = issue(0x13)
	er = egress(req)
	er.Path = "/v2/items"
	if _, uerr := cust.UseLease(tok, er, NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("wrong path: %v", uerr)
	}
	// Body over limit.
	tok, req = issue(0x14)
	er = egress(req)
	er.Body = []byte(`{"a":1234567}`)
	if _, uerr := cust.UseLease(tok, er, NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("body over limit: %v", uerr)
	}
}

func TestProductionRequiresHardwareAttestation(t *testing.T) {
	att := newAttestEnv(t)
	cust, err := NewCustodian(CustodianConfig{RequireHardwareAttestation: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	secretID := custID(0x71)
	if rerr := cust.RegisterSecret(secretID, []byte("prod-secret-0123456789"), "Authorization", "Bearer ", []string{"api.example.test"}, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	ev, _ := att.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
	res, verr := att.verifier.Verify(ev, 1000)
	if verr != nil {
		t.Fatal(verr)
	}
	req := LeaseRequest{
		WorkloadID: att.workload, SecretID: secretID,
		RequestDigest: custDigest(0x21), IdempotencyKey: custID(0x21),
		FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	if _, ierr := cust.IssueLease(res, req, 1000); ierr == nil || ierr.Code != ErrAttestationRequired {
		t.Fatalf("software attestation accepted for production: %v", ierr)
	}
}

func TestCustomSecretHeaderName(t *testing.T) {
	att := newAttestEnv(t)
	cust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	secretID := custID(0x81)
	if rerr := cust.RegisterSecret(secretID, []byte("custom-header-secret"), "X-Auth-Token", "", []string{"api.example.test"}, 1000); rerr != nil {
		t.Fatalf("custom header rejected: %v", rerr)
	}
	ev, _ := att.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
	res, verr := att.verifier.Verify(ev, 1000)
	if verr != nil {
		t.Fatal(verr)
	}
	req := LeaseRequest{
		WorkloadID: att.workload, SecretID: secretID,
		RequestDigest: custDigest(0x31), IdempotencyKey: custID(0x31),
		FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	tok, ierr := cust.IssueLease(res, req, 1000)
	if ierr != nil {
		t.Fatal(ierr)
	}
	var seen string
	sender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		for _, h := range up.Headers {
			if h.Name == "X-Auth-Token" {
				seen = string(h.Value)
			}
		}
		return UpstreamResponse{Status: 200}, nil
	})
	er := &EgressRequest{
		Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443,
		Path: "/v1/items", Body: []byte(`{}`),
		WorkloadID: att.workload, SecretID: secretID,
		IdempotencyKey: req.IdempotencyKey, RequestDigest: req.RequestDigest,
	}
	if _, uerr := cust.UseLease(tok, er, sender, 1000); uerr != nil {
		t.Fatal(uerr)
	}
	if seen != "custom-header-secret" {
		t.Fatalf("custom header not injected: %q", seen)
	}
}

func TestReceiptLogRetentionBeyond4096(t *testing.T) {
	privs, _ := testKeys(31, 1)
	sink := &MemorySink{}
	log, err := NewReceiptLog(ReceiptLogConfig{
		Sink: sink, LogSigner: privs[0], CheckpointEntries: 100000,
		RetentionEntries: 128, MaxEntries: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	var prev [32]byte
	const total = 5000
	for i := 1; i <= total; i++ {
		entry := testEntry(uint64(i), prev, uint64(i), byte(i))
		seq, aerr := log.AppendDurable(entry)
		if aerr != nil {
			t.Fatalf("append %d: %v", i, aerr)
		}
		if seq != uint64(i) {
			t.Fatalf("seq %d != %d", seq, i)
		}
		raw, eerr := log.Entry(uint64(i))
		if eerr != nil {
			t.Fatalf("entry %d: %v", i, eerr)
		}
		prev = LeafHash(raw)
	}
	if log.Size() != total {
		t.Fatalf("size %d", log.Size())
	}
	if _, err := log.Entry(1); err == nil {
		t.Fatal("pruned entry still available")
	}
	if _, err := log.Entry(total); err != nil {
		t.Fatalf("latest entry unavailable: %v", err)
	}
	proof, err := log.InclusionProof(total)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := log.Entry(total)
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	root, cerr := ComputeInclusionRoot(LeafHash(raw), proof.LeafIndex, proof.TreeSize, path)
	if cerr != nil || root != log.Root() {
		t.Fatalf("proof after pruning invalid: %v", cerr)
	}
}

func TestCheckpointRequiresExternalWitnesses(t *testing.T) {
	privs, _ := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	log, err := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: privs[0], WitnessSigners: wPrivs, WitnessPubs: wPubs,
		CheckpointEntries: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, aerr := log.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); aerr != nil {
		t.Fatal(aerr)
	}
	if _, cerr := log.Checkpoint(1000); cerr == nil || cerr.Code != ErrCheckpointNoQuorum {
		t.Fatalf("local witness signing allowed without opt-in: %v", cerr)
	}
}

type hangingWitness struct {
	block chan struct{}
}

func (h *hangingWitness) Cosign(body []byte, deadlineTick uint64) ([]byte, *Error) {
	<-h.block
	return nil, errCode(ErrWitnessTimeout, "unblocked")
}

func TestCoordinatorHangingWitness(t *testing.T) {
	logPrivs, logPubs := testKeys(31, 1)
	wPrivs, wPubs := testKeys(71, 3)
	log, err := NewReceiptLog(ReceiptLogConfig{
		Sink: &MemorySink{}, LogSigner: logPrivs[0], LogPub: logPubs[0],
		WitnessPubs: wPubs, CheckpointEntries: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, aerr := log.AppendDurable(testEntry(1, [32]byte{}, 1, 1)); aerr != nil {
		t.Fatal(aerr)
	}
	lw0, _ := NewLocalWitness(wPrivs[0], nil)
	lw1, _ := NewLocalWitness(wPrivs[1], nil)
	hang := &hangingWitness{block: make(chan struct{})}
	defer close(hang.block)
	coord, cerr := NewCheckpointCoordinator(CheckpointCoordinatorConfig{
		Log: log, LogSigner: logPrivs[0],
		Witnesses:   []CheckpointWitness{lw0, lw1, hang},
		WitnessPubs: wPubs, MaxEntries: 64, MaxIntervalTicks: 1000,
		WitnessTimeoutTicks: 100, Quorum: 2,
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	done := make(chan *Error, 1)
	go func() {
		_, e := coord.MaybeCheckpoint(1000)
		done <- e
	}()
	select {
	case e := <-done:
		if e != nil {
			t.Fatalf("checkpoint with hanging witness failed: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("checkpoint wedged on hanging witness")
	}
	if coord.Stats().Checkpoints != 1 {
		t.Fatalf("checkpoint not installed: %+v", coord.Stats())
	}
}

func TestPipelineIndeterminateHalt(t *testing.T) {
	env := newPipeEnv(t)
	hookErr := errCode(ErrEgressFailed, "injected crash")
	rig, err := env.open(t, WALOptions{}, func(cfg *EgressPipelineConfig) {
		cfg.CrashHook = func(s PipelineStep) *Error {
			if s == StepAfterEgressApply {
				return hookErr
			}
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	req := env.newRequest(t, 0x77, 1)
	req.IdempotencyClass = IdempotencyClassNonIdempotentUnknown
	if _, serr := rig.p.Submit(req); serr == nil || serr.Code != ErrEgressFailed {
		t.Fatalf("crash hook not surfaced: %v", serr)
	}
	if env.sender.Applied() != 1 {
		t.Fatalf("effect not applied before crash")
	}
	if err := rig.wal.Close(); err != nil {
		t.Fatal(err)
	}
	rig2, err2 := env.open(t, WALOptions{}, nil)
	if err2 != nil {
		t.Fatal(err2)
	}
	env.freshLease(t, req)
	if _, serr := rig2.p.Submit(req); serr == nil || serr.Code != ErrIndeterminateHalt {
		t.Fatalf("non-idempotent recovered record did not halt: %v", serr)
	}
	if env.sender.Applied() != 1 || env.sender.Calls() != 1 {
		t.Fatalf("halt path reached sender: calls=%d applied=%d", env.sender.Calls(), env.sender.Applied())
	}
}

func TestReasonNamesHardening(t *testing.T) {
	for code, want := range map[ReasonCode]string{
		ReasonIndeterminateHalt:   "INDETERMINATE_HALT",
		ReasonAttestationRequired: "ATTESTATION_REQUIRED",
		ReasonCapabilityDenied:    "CAPABILITY_DENIED",
		ReasonHybridRequired:      "HYBRID_REQUIRED",
	} {
		if got := ReasonName(code); got != want {
			t.Fatalf("reason %d = %q want %q", code, got, want)
		}
	}
	if ReasonCodeOf(&Error{Code: ErrHybridRequired}) != ReasonHybridRequired {
		t.Fatal("reason code mapping failed")
	}
}

func TestProductionSecretClassRequiresSubstrate(t *testing.T) {
	att := newAttestEnv(t)
	// Development-only custodian refuses production secret registration.
	devCust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer devCust.Close()
	if rerr := devCust.RegisterProductionSecretWithCapability(custID(0x91), []byte("prod-secret-0123456789"), "Authorization", "", []string{"api.example.test"}, SecretCapability{}, 1000); rerr == nil || rerr.Code != ErrAttestationRequired {
		t.Fatalf("production secret registered without hardware attestation: %v", rerr)
	}
	// Hardware flag alone is insufficient without external isolation and a boot clock.
	partial, err := NewCustodian(CustodianConfig{RequireHardwareAttestation: true})
	if err != nil {
		t.Fatal(err)
	}
	defer partial.Close()
	if rerr := partial.RegisterProductionSecretWithCapability(custID(0x92), []byte("prod-secret-0123456789"), "Authorization", "", []string{"api.example.test"}, SecretCapability{}, 1000); rerr == nil || rerr.Code != ErrUnsupportedSubstrate {
		t.Fatalf("production secret registered without substrate guarantees: %v", rerr)
	}
	// Full production configuration accepts registration, then gates the lease.
	prod, err := NewCustodian(CustodianConfig{
		RequireHardwareAttestation: true,
		ExternalIsolation:          true,
		BootTimeClock:              true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prod.Close()
	secretID := custID(0x93)
	if rerr := prod.RegisterProductionSecretWithCapability(secretID, []byte("prod-secret-0123456789"), "Authorization", "Bearer ", []string{"api.example.test"}, SecretCapability{}, 1000); rerr != nil {
		t.Fatalf("production secret rejected on compliant substrate: %v", rerr)
	}
	ev, _ := att.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
	res, verr := att.verifier.Verify(ev, 1000)
	if verr != nil {
		t.Fatal(verr)
	}
	req := LeaseRequest{
		WorkloadID: att.workload, SecretID: secretID,
		RequestDigest: custDigest(0x41), IdempotencyKey: custID(0x41),
		FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
	}
	if _, ierr := prod.IssueLease(res, req, 1000); ierr == nil || ierr.Code != ErrAttestationRequired {
		t.Fatalf("production lease issued with software attestation: %v", ierr)
	}
	for _, class := range SubstrateClasses() {
		d, derr := DeclarationFor(class)
		if derr != nil {
			t.Fatalf("declaration %s: %v", class, derr)
		}
		if d.BootTimeClock != BootTimeClockAvailable() {
			t.Fatalf("declaration %s boot clock mismatch", class)
		}
		if verr := d.Validate(); verr != nil {
			t.Fatalf("declaration %s invalid: %v", class, verr)
		}
	}
}
