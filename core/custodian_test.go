// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func custID(seed byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = seed + byte(i)
	}
	return id
}

func custDigest(seed byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = seed + byte(i*3)
	}
	return d
}

type custodianEnv struct {
	att      *attestEnv
	cust     *Custodian
	secretID [16]byte
	secret   []byte
}

func newCustodianEnv(t *testing.T) *custodianEnv {
	t.Helper()
	att := newAttestEnv(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(0x5a + i)
	}
	cust, err := NewCustodian(CustodianConfig{LeaseKey: key})
	if err != nil {
		t.Fatal(err)
	}
	secretID := custID(0x51)
	secret := []byte("rail-test-secret-material-0123456789")
	if rerr := cust.RegisterSecret(secretID, secret, "Authorization", "Bearer ", []string{"api.example.test"}, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	t.Cleanup(func() { _ = cust.Close() })
	return &custodianEnv{att: att, cust: cust, secretID: secretID, secret: secret}
}

func (e *custodianEnv) leaseReq(idemByte byte, fencing uint64) LeaseRequest {
	return LeaseRequest{
		WorkloadID:     e.att.workload,
		SecretID:       e.secretID,
		RequestDigest:  custDigest(idemByte),
		IdempotencyKey: custID(idemByte),
		FencingToken:   fencing,
		PolicyEpoch:    1,
		AuthorityEpoch: 1,
	}
}

func (e *custodianEnv) issueLease(t *testing.T, nowTick uint64, idemByte byte, fencing uint64) ([]byte, LeaseRequest) {
	t.Helper()
	ev, _ := e.att.evidence(t, nowTick, nowTick, nowTick+MaxAttestationFreshness)
	res, verr := e.att.verifier.Verify(ev, nowTick)
	if verr != nil {
		t.Fatalf("verify: %v", verr)
	}
	req := e.leaseReq(idemByte, fencing)
	token, err := e.cust.IssueLease(res, req, nowTick)
	if err != nil {
		t.Fatalf("issue lease: %v", err)
	}
	return token, req
}

func egressFor(workload, secretID, idem [16]byte, digest [32]byte, host string) *EgressRequest {
	return &EgressRequest{
		Method:         EgressMethodPOST,
		Scheme:         1,
		Host:           host,
		Port:           443,
		Path:           "/v1/items",
		Headers:        []EgressHeader{{Name: "x-client", Value: "rail"}},
		Body:           []byte(`{"a":1}`),
		WorkloadID:     workload,
		SecretID:       secretID,
		IdempotencyKey: idem,
		RequestDigest:  digest,
	}
}

func TestCustodianConfigValidation(t *testing.T) {
	if _, err := NewCustodian(CustodianConfig{LeaseTTL: MaxSecretLeaseTTL + 1}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("ttl bound: %v", err)
	}
	if _, err := NewCustodian(CustodianConfig{RotationMaxAge: MaxSecretRotationAge + 1}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("rotation bound: %v", err)
	}
	if _, err := NewCustodian(CustodianConfig{MaxSecrets: MaxSecrets + 1}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("secret bound: %v", err)
	}
	if _, err := NewCustodian(CustodianConfig{MaxLeases: MaxSecretLeases + 1}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("lease bound: %v", err)
	}
	c, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if c.leaseKey == ([32]byte{}) {
		t.Fatal("random lease key not generated")
	}
	_ = c.Close()
}

func TestCustodianRegisterSecretValidation(t *testing.T) {
	att := newAttestEnv(t)
	cust, err := NewCustodian(CustodianConfig{MaxSecrets: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cust.Close() }()
	id := custID(0x11)
	material := []byte("secret-material-1")
	hosts := []string{"api.example.test"}

	cases := []struct {
		name      string
		id        [16]byte
		material  []byte
		header    string
		prefix    string
		hosts     []string
		wantCode  string
		avoidFull bool
	}{
		{"zero id", [16]byte{}, material, "Authorization", "Bearer ", hosts, ErrCustodianDenied, false},
		{"bad header", id, material, "Bad Header", "Bearer ", hosts, ErrCustodianDenied, false},
		{"bad prefix", id, material, "Authorization", "Bad\nPrefix", hosts, ErrCustodianDenied, false},
		{"long prefix", id, material, "Authorization", string(bytes.Repeat([]byte("a"), MaxSecretPrefixBytes+1)), hosts, ErrCustodianDenied, false},
		{"no hosts", id, material, "Authorization", "", nil, ErrCustodianDenied, false},
		{"too many hosts", id, material, "Authorization", "", []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test", "f.example.test", "g.example.test", "h.example.test", "i.example.test", "j.example.test", "k.example.test", "l.example.test", "m.example.test", "n.example.test", "o.example.test", "p.example.test", "q.example.test"}, ErrCustodianDenied, false},
		{"duplicate host", id, material, "Authorization", "", []string{"api.example.test", "api.example.test"}, ErrCustodianDenied, false},
		{"invalid host", id, material, "Authorization", "", []string{"127.0.0.1"}, ErrCustodianDenied, false},
		{"metadata host", id, material, "Authorization", "", []string{"metadata.google.internal"}, ErrCustodianDenied, false},
		{"empty material", id, nil, "Authorization", "", hosts, ErrCustodianDenied, false},
		{"oversize material", id, bytes.Repeat([]byte("x"), MaxSecretBytes+1), "Authorization", "", hosts, ErrCustodianDenied, false},
	}
	for _, tc := range cases {
		err := cust.RegisterSecret(tc.id, tc.material, tc.header, tc.prefix, tc.hosts, 1000)
		if err == nil || err.Code != tc.wantCode {
			t.Fatalf("%s: got %v want %s", tc.name, err, tc.wantCode)
		}
	}
	if cust.SecretCount() != 0 {
		t.Fatalf("failed registrations stored secrets: %d", cust.SecretCount())
	}
	if err := cust.RegisterSecret(id, material, "X-API-Key", "", hosts, 1000); err != nil {
		t.Fatal(err)
	}
	if cust.SecretCount() != 1 || cust.MemoryLockedCount() != 1 {
		t.Fatalf("counts: secrets=%d locked=%d", cust.SecretCount(), cust.MemoryLockedCount())
	}
	if err := cust.RegisterSecret(id, material, "X-API-Key", "", hosts, 1000); err == nil || err.Code != ErrCustodianDenied {
		t.Fatalf("duplicate accepted: %v", err)
	}
	id2 := custID(0x22)
	if err := cust.RegisterSecret(id2, []byte("secret-material-2"), "Authorization", "Bearer ", hosts, 1000); err != nil {
		t.Fatal(err)
	}
	id3 := custID(0x33)
	if err := cust.RegisterSecret(id3, []byte("secret-material-3"), "Authorization", "Bearer ", hosts, 1000); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("secret table cap: %v", err)
	}
	_ = att
}

func TestCustodianLeaseIssueAndUse(t *testing.T) {
	env := newCustodianEnv(t)
	const now = uint64(1000)
	token, req := env.issueLease(t, now, 0x61, 7)
	if len(token) != SecretLeaseSize {
		t.Fatalf("lease length %d", len(token))
	}
	if string(token[0:8]) != SecretLeaseMagic || token[8] != SecretLeaseVersion || token[9] != 1 ||
		le16(token[10:12]) != 0 || le32(token[12:16]) != SecretLeaseSize {
		t.Fatal("lease header layout")
	}
	if bytes.Contains(token, env.secret) {
		t.Fatal("lease token contains secret bytes")
	}
	parsed, err := env.cust.ParseLease(token)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.WorkloadID != env.att.workload || parsed.SecretID != env.secretID || parsed.SecretVersion != 1 ||
		parsed.RequestDigest != req.RequestDigest || parsed.IdempotencyKey != req.IdempotencyKey ||
		parsed.FencingToken != 7 || parsed.PolicyEpoch != 1 || parsed.AuthorityEpoch != 1 ||
		parsed.IssuedTick != now || parsed.ExpiresTick != now+DefaultSecretLeaseTTL {
		t.Fatalf("parsed lease mismatch: %+v", parsed)
	}
	if parsed.LeaseID == ([16]byte{}) {
		t.Fatal("zero lease id")
	}

	var seenHeader []byte
	var seenHost string
	sender := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				seenHeader = append([]byte(nil), h.Value...)
			}
		}
		seenHost = up.Host
		return UpstreamResponse{
			Status: 200,
			Headers: []EgressHeader{
				{Name: "content-type", Value: "application/json"},
				{Name: "x-echo", Value: "echo:" + string(up.Headers[len(up.Headers)-1].Value)},
			},
			Body: append([]byte("echo:"), up.Headers[len(up.Headers)-1].Value...),
		}, nil
	})
	eg := egressFor(env.att.workload, env.secretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	res, uerr := env.cust.UseLease(token, eg, sender, now+1)
	if uerr != nil {
		t.Fatal(uerr)
	}
	if !bytes.Equal(seenHeader, append([]byte("Bearer "), env.secret...)) {
		t.Fatalf("injected header mismatch: %q", seenHeader)
	}
	if seenHost != "api.example.test" {
		t.Fatalf("upstream host %q", seenHost)
	}
	if res.Status != 200 {
		t.Fatalf("status %d", res.Status)
	}
	if string(res.Body) != "echo:[REDACTED]" {
		t.Fatalf("body not redacted: %q", res.Body)
	}
	for _, h := range res.Headers {
		if h.Name == "x-echo" && h.Value != "echo:[REDACTED]" {
			t.Fatalf("header not redacted: %+v", h)
		}
	}
	if len(res.Encoded) == 0 || bytes.Contains(res.Encoded, env.secret) {
		t.Fatal("encoded response missing or leaks secret")
	}
	if env.cust.LeaseCount() != 1 {
		t.Fatalf("lease count %d", env.cust.LeaseCount())
	}
	if _, rerr := env.cust.UseLease(token, eg, sender, now+2); rerr == nil || rerr.Code != ErrSecretLeaseReplayed {
		t.Fatalf("replay: %v", rerr)
	}
}

func TestCustodianLeaseTokenTamper(t *testing.T) {
	env := newCustodianEnv(t)
	token, _ := env.issueLease(t, 1000, 0x62, 3)
	for i := 0; i < len(token); i++ {
		mut := append([]byte(nil), token...)
		mut[i] ^= 0x01
		if _, err := env.cust.ParseLease(mut); err == nil || err.Code != ErrSecretLeaseInvalid {
			t.Fatalf("byte %d mutation accepted: %v", i, err)
		}
	}
	if _, err := env.cust.ParseLease(token[:len(token)-1]); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatal("truncated lease accepted")
	}
	if _, err := env.cust.ParseLease(append(append([]byte(nil), token...), 0)); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatal("extended lease accepted")
	}
	// A token minted under a different custodian key must be rejected.
	var otherKey [32]byte
	otherKey[0] = 0x99
	other, oerr := NewCustodian(CustodianConfig{LeaseKey: otherKey})
	if oerr != nil {
		t.Fatal(oerr)
	}
	defer func() { _ = other.Close() }()
	if _, err := other.ParseLease(token); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatal("foreign lease accepted")
	}
}

func TestCustodianLeaseUseRejections(t *testing.T) {
	env := newCustodianEnv(t)
	sender := NewMemorySender(nil)
	base := uint64(1000)

	// Binding mismatch on each bound field must not consume the lease.
	token, req := env.issueLease(t, base, 0x63, 4)
	good := egressFor(env.att.workload, env.secretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	badWorkload := *good
	badWorkload.WorkloadID = custID(0x71)
	if _, err := env.cust.UseLease(token, &badWorkload, sender, base+1); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("workload mismatch: %v", err)
	}
	badSecret := *good
	badSecret.SecretID = custID(0x72)
	if _, err := env.cust.UseLease(token, &badSecret, sender, base+1); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("secret mismatch: %v", err)
	}
	badIdem := *good
	badIdem.IdempotencyKey = custID(0x73)
	if _, err := env.cust.UseLease(token, &badIdem, sender, base+1); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("idempotency mismatch: %v", err)
	}
	badDigest := *good
	badDigest.RequestDigest = custDigest(0x74)
	if _, err := env.cust.UseLease(token, &badDigest, sender, base+1); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("digest mismatch: %v", err)
	}
	// Host not allowed: denied without consuming the lease.
	badHost := *good
	badHost.Host = "other.example.test"
	if _, err := env.cust.UseLease(token, &badHost, sender, base+1); err == nil || err.Code != ErrEgressHostDenied {
		t.Fatalf("host denial: %v", err)
	}
	if sender.Calls() != 0 {
		t.Fatalf("denied use reached sender: %d", sender.Calls())
	}
	if _, err := env.cust.UseLease(token, good, sender, base+1); err != nil {
		t.Fatalf("lease consumed by denied use: %v", err)
	}

	// Expiry: at exactly IssuedTick+TTL the lease is expired.
	token2, req2 := env.issueLease(t, base, 0x64, 5)
	eg2 := egressFor(env.att.workload, env.secretID, req2.IdempotencyKey, req2.RequestDigest, "api.example.test")
	if _, err := env.cust.UseLease(token2, eg2, sender, base+DefaultSecretLeaseTTL); err == nil || err.Code != ErrSecretLeaseExpired {
		t.Fatalf("expired lease: %v", err)
	}
	if sender.Calls() != 1 {
		t.Fatalf("expired lease reached sender: %d", sender.Calls())
	}

	// Sender failure consumes the lease and returns EGRESS_FAILED without
	// leaking secret bytes.
	failing := NewMemorySender(func(UpstreamRequest) (UpstreamResponse, *Error) {
		return UpstreamResponse{}, errCode(ErrEgressFailed, "upstream unavailable")
	})
	token3, req3 := env.issueLease(t, base, 0x65, 6)
	eg3 := egressFor(env.att.workload, env.secretID, req3.IdempotencyKey, req3.RequestDigest, "api.example.test")
	_, ferr := env.cust.UseLease(token3, eg3, failing, base+1)
	if ferr == nil || ferr.Code != ErrEgressFailed {
		t.Fatalf("sender failure: %v", ferr)
	}
	if bytes.Contains([]byte(ferr.Error()), env.secret) {
		t.Fatal("error leaked secret")
	}
	if _, err := env.cust.UseLease(token3, eg3, sender, base+2); err == nil || err.Code != ErrSecretLeaseReplayed {
		t.Fatalf("failed lease not consumed: %v", err)
	}
}

func TestCustodianRotationAndEpochs(t *testing.T) {
	env := newCustodianEnv(t)
	sender := NewMemorySender(nil)
	const base = uint64(1000)

	token, req := env.issueLease(t, base, 0x66, 8)
	eg := egressFor(env.att.workload, env.secretID, req.IdempotencyKey, req.RequestDigest, "api.example.test")
	newSecret := []byte("rotated-secret-material-9876543210")
	oldBuf := env.cust.secrets[env.secretID].buf
	if err := env.cust.RotateSecret(env.secretID, newSecret, base+10); err != nil {
		t.Fatal(err)
	}
	if !oldBuf.zeroized || oldBuf.full != nil {
		t.Fatal("old secret buffer not zeroized and freed")
	}
	if env.cust.secrets[env.secretID].version != 2 {
		t.Fatal("secret version not incremented")
	}
	if _, err := env.cust.UseLease(token, eg, sender, base+11); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("lease survived rotation: %v", err)
	}
	if sender.Calls() != 0 {
		t.Fatal("stale lease reached sender")
	}
	var injected []byte
	sender2 := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				injected = append([]byte(nil), h.Value...)
			}
		}
		return UpstreamResponse{Status: 204}, nil
	})
	token2, req2 := env.issueLease(t, base+20, 0x67, 9)
	eg2 := egressFor(env.att.workload, env.secretID, req2.IdempotencyKey, req2.RequestDigest, "api.example.test")
	if _, err := env.cust.UseLease(token2, eg2, sender2, base+21); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(injected, append([]byte("Bearer "), newSecret...)) {
		t.Fatalf("rotated secret not injected: %q", injected)
	}

	// Metadata rotation changes header, prefix, and host allowlist.
	if err := env.cust.RotateSecretWithMetadata(env.secretID, []byte("metadata-secret-1111"), "X-API-Key", "Key ", []string{"new.example.test"}, base+30); err != nil {
		t.Fatal(err)
	}
	var injectedName, injectedValue string
	sender3 := NewMemorySender(func(up UpstreamRequest) (UpstreamResponse, *Error) {
		for _, h := range up.Headers {
			if h.Name == "X-API-Key" {
				injectedName = h.Name
				injectedValue = string(h.Value)
			}
		}
		return UpstreamResponse{Status: 200}, nil
	})
	token3, req3 := env.issueLease(t, base+40, 0x68, 10)
	eg3 := egressFor(env.att.workload, env.secretID, req3.IdempotencyKey, req3.RequestDigest, "api.example.test")
	if _, err := env.cust.UseLease(token3, eg3, sender3, base+41); err == nil || err.Code != ErrEgressHostDenied {
		t.Fatalf("old host accepted after metadata rotation: %v", err)
	}
	eg4 := egressFor(env.att.workload, env.secretID, req3.IdempotencyKey, req3.RequestDigest, "new.example.test")
	if _, err := env.cust.UseLease(token3, eg4, sender3, base+42); err != nil {
		t.Fatal(err)
	}
	if injectedName != "X-API-Key" || injectedValue != "Key metadata-secret-1111" {
		t.Fatalf("metadata rotation not applied: %q %q", injectedName, injectedValue)
	}

	// Rotation validation failures.
	if err := env.cust.RotateSecret(custID(0xfe), []byte("x"), base); err == nil || err.Code != ErrSecretNotFound {
		t.Fatalf("rotate unknown: %v", err)
	}
	if err := env.cust.RotateSecret(env.secretID, nil, base); err == nil || err.Code != ErrCustodianDenied {
		t.Fatalf("rotate empty material: %v", err)
	}
	if err := env.cust.RotateSecretWithMetadata(env.secretID, []byte("x"), "Bad Header", "", []string{"api.example.test"}, base); err == nil || err.Code != ErrCustodianDenied {
		t.Fatalf("rotate bad metadata: %v", err)
	}
	if err := env.cust.RotateSecretWithMetadata(env.secretID, []byte("x"), "Authorization", "Bearer ", nil, base); err == nil || err.Code != ErrCustodianDenied {
		t.Fatalf("rotate empty hosts: %v", err)
	}
	// The failed metadata rotation must not have changed the stored secret.
	token5, req5 := env.issueLease(t, base+50, 0x69, 11)
	eg5 := egressFor(env.att.workload, env.secretID, req5.IdempotencyKey, req5.RequestDigest, "new.example.test")
	if _, err := env.cust.UseLease(token5, eg5, NewMemorySender(nil), base+51); err != nil {
		t.Fatalf("secret broken by failed rotation: %v", err)
	}

	// Epoch advancement invalidates older leases and rejects regressions.
	if err := env.cust.AdvanceEpochs(2, 2); err != nil {
		t.Fatal(err)
	}
	if err := env.cust.AdvanceEpochs(1, 2); err == nil || err.Code != ErrStaleEpoch {
		t.Fatalf("epoch regression: %v", err)
	}
	if err := env.cust.AdvanceEpochs(0, 2); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("zero epoch: %v", err)
	}
	// Existing leases from the old epoch are invalidated and an issue request
	// bound to the old epoch is rejected.
	if _, err := env.cust.UseLease(token5, eg5, sender, base+61); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("old epoch lease survived advance: %v", err)
	}
	ev0, _ := env.att.evidence(t, base+60, base+60, base+60+MaxAttestationFreshness)
	res0, verr0 := env.att.verifier.Verify(ev0, base+60)
	if verr0 != nil {
		t.Fatal(verr0)
	}
	if _, err := env.cust.IssueLease(res0, env.leaseReq(0x6a, 12), base+60); err == nil || err.Code != ErrStaleEpoch {
		t.Fatalf("stale epoch issue accepted: %v", err)
	}
	// New epoch lease succeeds.
	ev, _ := env.att.evidence(t, base+70, base+70, base+70+MaxAttestationFreshness)
	res, verr := env.att.verifier.Verify(ev, base+70)
	if verr != nil {
		t.Fatal(verr)
	}
	req7 := env.leaseReq(0x6b, 13)
	req7.PolicyEpoch = 2
	req7.AuthorityEpoch = 2
	token7, ierr := env.cust.IssueLease(res, req7, base+70)
	if ierr != nil {
		t.Fatal(ierr)
	}
	eg7 := egressFor(env.att.workload, env.secretID, req7.IdempotencyKey, req7.RequestDigest, "new.example.test")
	if _, err := env.cust.UseLease(token7, eg7, NewMemorySender(nil), base+71); err != nil {
		t.Fatalf("current epoch lease rejected: %v", err)
	}
	// Old epoch issue request is rejected.
	ev2, _ := env.att.evidence(t, base+80, base+80, base+80+MaxAttestationFreshness)
	res2, verr2 := env.att.verifier.Verify(ev2, base+80)
	if verr2 != nil {
		t.Fatal(verr2)
	}
	if _, err := env.cust.IssueLease(res2, env.leaseReq(0x6c, 14), base+80); err == nil || err.Code != ErrStaleEpoch {
		t.Fatalf("stale epoch issue: %v", err)
	}
}

func TestCustodianIssueLeaseRejections(t *testing.T) {
	env := newCustodianEnv(t)
	const now = uint64(1000)
	ev, _ := env.att.evidence(t, now, now, now+MaxAttestationFreshness)
	res, err := env.att.verifier.Verify(ev, now)
	if err != nil {
		t.Fatal(err)
	}
	// Unknown secret.
	req := env.leaseReq(0x70, 1)
	req.SecretID = custID(0xfe)
	if _, err := env.cust.IssueLease(res, req, now); err == nil || err.Code != ErrSecretNotFound {
		t.Fatalf("unknown secret: %v", err)
	}
	// Zero request fields.
	bad := env.leaseReq(0x71, 1)
	bad.FencingToken = 0
	if _, err := env.cust.IssueLease(res, bad, now); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("zero fencing: %v", err)
	}
	// Workload mismatch between attestation result and lease request.
	req2 := env.leaseReq(0x72, 2)
	req2.WorkloadID = custID(0xaa)
	if _, err := env.cust.IssueLease(res, req2, now); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("workload mismatch: %v", err)
	}
	// Expired attestation result.
	expired := *res
	expired.ExpiresTick = now + 1
	expired.ResultDigest = computeAttestationResultDigest(&expired)
	if _, err := env.cust.IssueLease(&expired, env.leaseReq(0x73, 3), now+1); err == nil || err.Code != ErrAttestationExpired {
		t.Fatalf("expired attestation: %v", err)
	}
	// Tampered attestation result digest.
	tampered := *res
	tampered.ResultDigest[0] ^= 0x01
	if _, err := env.cust.IssueLease(&tampered, env.leaseReq(0x74, 4), now); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("tampered result: %v", err)
	}
	if _, err := env.cust.IssueLease(nil, env.leaseReq(0x75, 5), now); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("nil result: %v", err)
	}

	// Rotation overdue blocks issue and use.
	rot, rerr := NewCustodian(CustodianConfig{RotationMaxAge: 1000})
	if rerr != nil {
		t.Fatal(rerr)
	}
	defer func() { _ = rot.Close() }()
	if err := rot.RegisterSecret(env.secretID, env.secret, "Authorization", "Bearer ", []string{"api.example.test"}, now); err != nil {
		t.Fatal(err)
	}
	ev2, _ := env.att.evidence(t, now, now, now+MaxAttestationFreshness)
	res2, verr := env.att.verifier.Verify(ev2, now)
	if verr != nil {
		t.Fatal(verr)
	}
	token, ierr := rot.IssueLease(res2, env.leaseReq(0x76, 6), now)
	if ierr != nil {
		t.Fatal(ierr)
	}
	eg := egressFor(env.att.workload, env.secretID, custID(0x76), custDigest(0x76), "api.example.test")
	if _, err := rot.UseLease(token, eg, NewMemorySender(nil), now+1001); err == nil || err.Code != ErrSecretRotationOverdue {
		t.Fatalf("overdue use: %v", err)
	}
	ev3, _ := env.att.evidence(t, now+1001, now+1001, now+1001+MaxAttestationFreshness)
	res3, verr3 := env.att.verifier.Verify(ev3, now+1001)
	if verr3 != nil {
		t.Fatal(verr3)
	}
	if _, err := rot.IssueLease(res3, env.leaseReq(0x77, 7), now+1001); err == nil || err.Code != ErrSecretRotationOverdue {
		t.Fatalf("overdue issue: %v", err)
	}
	if err := rot.RotateSecret(env.secretID, []byte("fresh-secret-material"), now+1001); err != nil {
		t.Fatal(err)
	}
	ev4, _ := env.att.evidence(t, now+1002, now+1002, now+1002+MaxAttestationFreshness)
	res4, verr4 := env.att.verifier.Verify(ev4, now+1002)
	if verr4 != nil {
		t.Fatal(verr4)
	}
	if _, err := rot.IssueLease(res4, env.leaseReq(0x78, 8), now+1002); err != nil {
		t.Fatalf("issue after rotation: %v", err)
	}
}

func TestCustodianLeaseTableBounds(t *testing.T) {
	env := newCustodianEnv(t)
	limited, err := NewCustodian(CustodianConfig{MaxLeases: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = limited.Close() }()
	if rerr := limited.RegisterSecret(env.secretID, env.secret, "Authorization", "Bearer ", []string{"api.example.test"}, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	issue := func(idem byte, fencing uint64, now uint64) ([]byte, *Error) {
		ev, _ := env.att.evidence(t, now, now, now+MaxAttestationFreshness)
		res, verr := env.att.verifier.Verify(ev, now)
		if verr != nil {
			t.Fatal(verr)
		}
		return limited.IssueLease(res, env.leaseReq(idem, fencing), now)
	}
	if _, err := issue(0x80, 1, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := issue(0x81, 2, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := issue(0x82, 3, 1000); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("lease table cap: %v", err)
	}
	// Expiring the leases allows pruning on the next issue.
	if _, err := issue(0x83, 4, 1000+DefaultSecretLeaseTTL); err != nil {
		t.Fatalf("prune expired leases: %v", err)
	}
	if limited.LeaseCount() != 1 {
		t.Fatalf("lease count after prune: %d", limited.LeaseCount())
	}
}

func TestCustodianZeroizationAndLeakScan(t *testing.T) {
	env := newCustodianEnv(t)
	secondID := custID(0x52)
	secondSecret := []byte("rail-second-secret-material-abcdef")
	if err := env.cust.RegisterSecret(secondID, secondSecret, "X-API-Key", "", []string{"api.example.test"}, 1000); err != nil {
		t.Fatal(err)
	}
	if env.cust.MemoryLockedCount() != 2 || env.cust.SecretCount() != 2 {
		t.Fatalf("counts: locked=%d secrets=%d", env.cust.MemoryLockedCount(), env.cust.SecretCount())
	}
	clean := []byte("no secrets here")
	leaky := append([]byte("prefix-"), env.secret...)
	leaky2 := append([]byte("prefix-"), secondSecret...)
	if got := env.cust.LeakScan([][]byte{clean, leaky, leaky2}); got != 2 {
		t.Fatalf("leak scan found %d, want 2", got)
	}
	if env.cust.LeakScan([][]byte{clean}) != 0 {
		t.Fatal("clean buffer flagged")
	}
	if !ContainsSecretBytes(leaky, env.secret) || ContainsSecretBytes(clean, env.secret) {
		t.Fatal("ContainsSecretBytes mismatch")
	}
	if ContainsSecretBytes(leaky, nil) || ContainsSecretBytes(nil, env.secret) {
		t.Fatal("empty inputs must not match")
	}
	bufs := make([]*secretBuffer, 0, 2)
	for _, rec := range env.cust.secrets {
		bufs = append(bufs, rec.buf)
	}
	if err := env.cust.Close(); err != nil {
		t.Fatal(err)
	}
	if env.cust.SecretCount() != 0 || env.cust.MemoryLockedCount() != 0 || env.cust.LeaseCount() != 0 {
		t.Fatal("custodian not drained on close")
	}
	if !env.cust.InternalZeroized() {
		t.Fatal("custodian not zeroized")
	}
	for _, buf := range bufs {
		if !buf.zeroized || buf.locked || buf.full != nil {
			t.Fatal("secret buffer not zeroized and unlocked")
		}
	}
	if err := env.cust.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := env.cust.ParseLease(make([]byte, SecretLeaseSize)); err == nil || err.Code != ErrSecretLeaseInvalid {
		t.Fatalf("parse after close: %v", err)
	}
}

var _ = ed25519.PublicKeySize
