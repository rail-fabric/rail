// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func selftestCheckMap(rep *SelfTestReport) map[string]SelfTestCheck {
	out := make(map[string]SelfTestCheck, len(rep.Checks))
	for _, c := range rep.Checks {
		out[c.Name] = c
	}
	return out
}

func TestSubstrateSelfTestPasses(t *testing.T) {
	rep := RunSubstrateSelfTest(SelfTestConfig{ExternalIsolation: true})
	if !rep.Passed {
		t.Fatalf("self-test failed: %+v", rep.Checks)
	}
	if !rep.MemoryLocked || !rep.I1BoundaryVerified || !rep.I4Verified || !rep.ExternalIsolation {
		t.Fatalf("self-test flags: %+v", rep)
	}
	if rep.DurationTicks > 5000 {
		t.Fatalf("self-test exceeded B10 startup bound: %d ticks", rep.DurationTicks)
	}
	checks := selftestCheckMap(&rep)
	for _, name := range []string{
		"memory_lock", "secret_boundary", "lease_negative", "attestation_negative",
		"egress_redirect", "ipc_boundary", "wal_recovery", "checkpoint_quorum",
		"zeroization", "startup_budget",
	} {
		c, ok := checks[name]
		if !ok {
			t.Fatalf("missing self-test check %q", name)
		}
		if !c.Passed {
			t.Fatalf("self-test check %q failed: %s", name, c.Detail)
		}
	}
	if len(rep.Checks) != 10 {
		t.Fatalf("unexpected check count %d", len(rep.Checks))
	}
	if err := EnforceI1(&rep, true); err != nil {
		t.Fatalf("EnforceI1 with external isolation: %v", err)
	}
	if err := EnforceI1(&rep, false); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("EnforceI1 without external isolation: %v", err)
	}
	if err := EnforceI4(&rep); err != nil {
		t.Fatalf("EnforceI4: %v", err)
	}
}

func TestSubstrateSelfTestForcedMemoryLockFailure(t *testing.T) {
	rep := RunSubstrateSelfTest(SelfTestConfig{ExternalIsolation: true, ForceMemoryLockFailure: true})
	if rep.Passed {
		t.Fatal("forced memory lock failure reported pass")
	}
	if rep.MemoryLocked || rep.I1BoundaryVerified {
		t.Fatalf("I1 boundary verified despite lock failure: %+v", rep)
	}
	checks := selftestCheckMap(&rep)
	if c, ok := checks["memory_lock"]; !ok || c.Passed {
		t.Fatalf("memory_lock check: %+v", c)
	}
	if err := EnforceI1(&rep, true); err == nil || err.Code != ErrSelfTestFailed {
		t.Fatalf("EnforceI1 after forced failure: %v", err)
	}
	// I4 checks are independent of memory locking and still verify, but the
	// failed overall report still fails closed for I4 enforcement.
	if !rep.I4Verified {
		t.Fatal("I4 verification affected by memory lock failure")
	}
	if err := EnforceI4(&rep); err == nil || err.Code != ErrSelfTestFailed {
		t.Fatalf("EnforceI4 after failed report: %v", err)
	}
}

func TestEnforceSelfTestNilAndIncompleteReports(t *testing.T) {
	if err := EnforceI1(nil, true); err == nil || err.Code != ErrSelfTestFailed {
		t.Fatalf("EnforceI1 nil: %v", err)
	}
	if err := EnforceI4(nil); err == nil || err.Code != ErrSelfTestFailed {
		t.Fatalf("EnforceI4 nil: %v", err)
	}
	base := SelfTestReport{Passed: true, MemoryLocked: true, I1BoundaryVerified: true, I4Verified: true}
	if err := EnforceI1(&base, true); err != nil {
		t.Fatalf("complete report rejected: %v", err)
	}
	cases := []struct {
		name string
		rep  SelfTestReport
		i1   string
		i4   string
	}{
		{"not passed", SelfTestReport{Passed: false, MemoryLocked: true, I1BoundaryVerified: true, I4Verified: true}, ErrSelfTestFailed, ErrSelfTestFailed},
		{"not locked", SelfTestReport{Passed: true, MemoryLocked: false, I1BoundaryVerified: true, I4Verified: true}, ErrSelfTestFailed, ""},
		{"boundary unverified", SelfTestReport{Passed: true, MemoryLocked: true, I1BoundaryVerified: false, I4Verified: true}, ErrSelfTestFailed, ""},
		{"i4 unverified", SelfTestReport{Passed: true, MemoryLocked: true, I1BoundaryVerified: true, I4Verified: false}, "", ErrSelfTestFailed},
	}
	for _, tc := range cases {
		rep := tc.rep
		if tc.i1 != "" {
			if err := EnforceI1(&rep, true); err == nil || err.Code != tc.i1 {
				t.Fatalf("%s EnforceI1: %v", tc.name, err)
			}
		} else if err := EnforceI1(&rep, true); err != nil {
			t.Fatalf("%s EnforceI1 unexpected: %v", tc.name, err)
		}
		if tc.i4 != "" {
			if err := EnforceI4(&rep); err == nil || err.Code != tc.i4 {
				t.Fatalf("%s EnforceI4: %v", tc.name, err)
			}
		} else if err := EnforceI4(&rep); err != nil {
			t.Fatalf("%s EnforceI4 unexpected: %v", tc.name, err)
		}
	}
}

func TestSubstrateDeclarationExternalIsolation(t *testing.T) {
	for _, class := range []string{SubstrateTEE, SubstrateMicroVM} {
		d, derr := DeclarationFor(class)
		if derr != nil {
			t.Fatalf("class %s: %v", class, derr)
		}
		if !d.ExternalIsolation {
			t.Fatalf("class %s declaration missing external isolation", class)
		}
		if err := d.Validate(); err != nil {
			t.Fatalf("class %s declaration invalid: %v", class, err)
		}
	}
	for _, class := range []string{SubstrateNativeHost, SubstrateWasm, SubstrateEdgeWorker, SubstrateEmbedded} {
		d, derr := DeclarationFor(class)
		if derr != nil {
			t.Fatalf("class %s: %v", class, derr)
		}
		if d.ExternalIsolation {
			t.Fatalf("class %s must not claim external isolation", class)
		}
	}
	bad, berr := DeclarationFor(SubstrateNativeHost)
	if berr != nil {
		t.Fatal(berr)
	}
	bad.ExternalIsolation = true
	if err := bad.Validate(); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("external isolation without I1 accepted: %v", err)
	}
}
