// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func TestSubstrateDeclarations(t *testing.T) {
	classes := SubstrateClasses()
	if len(classes) != 6 {
		t.Fatalf("expected 6 substrate classes, got %d", len(classes))
	}
	for _, class := range classes {
		d, err := DeclarationFor(class)
		if err != nil {
			t.Fatalf("class %s: %v", class, err)
		}
		if verr := d.Validate(); verr != nil {
			t.Fatalf("class %s declaration invalid: %v", class, verr)
		}
		if d.Name != class {
			t.Fatalf("class %s name mismatch %q", class, d.Name)
		}
		// Every capability must appear in exactly one set for a complete declaration.
		seen := map[Capability]bool{}
		for _, c := range d.Enforced {
			seen[c] = true
		}
		for _, ic := range d.Inherited {
			seen[ic.Capability] = true
		}
		for _, c := range d.Unavailable {
			seen[c] = true
		}
		for _, c := range allCapabilities {
			if !seen[c] {
				t.Errorf("class %s does not declare capability %s", class, c)
			}
		}
	}
	if _, err := DeclarationFor("unknown-class"); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("unknown class: %v", err)
	}
}

func TestSubstrateRequirementMatrix(t *testing.T) {
	// TEE: I1 inherited; deterministic/fencing/log/offline enforced.
	d, _ := DeclarationFor(SubstrateTEE)
	if err := CheckRequirements([]Capability{CapI1Isolation, CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapOfflineVerification}, &d); err != nil {
		t.Fatalf("TEE full requirements: %v", err)
	}
	if err := CheckRequirements([]Capability{CapWasmPortable}, &d); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("TEE wasm requirement: %v", err)
	}
	if err := CheckRequirements([]Capability{CapNativeJS}, &d); err == nil {
		t.Fatal("TEE native JS requirement accepted")
	}
	// MicroVM: I1 inherited only with separate custodian microVM + IOMMU.
	d, _ = DeclarationFor(SubstrateMicroVM)
	if err := CheckRequirements([]Capability{CapI1Isolation, CapDeterministicHotPath}, &d); err != nil {
		t.Fatalf("microvm: %v", err)
	}
	// Native host: I1 unavailable without external custodian; must refuse.
	d, _ = DeclarationFor(SubstrateNativeHost)
	if err := CheckRequirements([]Capability{CapDeterministicHotPath}, &d); err != nil {
		t.Fatalf("native host deterministic: %v", err)
	}
	if err := CheckRequirements([]Capability{CapI1Isolation}, &d); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("native host I1 should be refused: %v", err)
	}
	// Wasm: deterministic and wasm portable enforced; I1 unavailable.
	d, _ = DeclarationFor(SubstrateWasm)
	if err := CheckRequirements([]Capability{CapDeterministicHotPath, CapWasmPortable, CapOfflineVerification}, &d); err != nil {
		t.Fatalf("wasm: %v", err)
	}
	if err := CheckRequirements([]Capability{CapI1Isolation}, &d); err == nil {
		t.Fatal("wasm I1 accepted")
	}
	// Edge worker: provider-declared inherited isolation/fencing/log.
	d, _ = DeclarationFor(SubstrateEdgeWorker)
	if err := CheckRequirements([]Capability{CapI1Isolation, CapDeterministicHotPath, CapOfflineVerification}, &d); err != nil {
		t.Fatalf("edge: %v", err)
	}
	// Embedded JS/TS/Rust: I1 unavailable, native adapters enforced.
	d, _ = DeclarationFor(SubstrateEmbedded)
	if err := CheckRequirements([]Capability{CapNativeJS, CapNativeRust, CapOfflineVerification}, &d); err != nil {
		t.Fatalf("embedded: %v", err)
	}
	if err := CheckRequirements([]Capability{CapI1Isolation}, &d); err == nil {
		t.Fatal("embedded I1 accepted")
	}
	// Missing required capability fails closed.
	if err := CheckRequirements([]Capability{CapDurableReceiptLog}, &Declaration{Name: "partial", Enforced: []Capability{CapOfflineVerification}, Unavailable: []Capability{CapI1Isolation, CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapWasmPortable, CapNativeJS, CapNativeRust}}); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("missing capability: %v", err)
	}
}

func TestSubstrateDeclarationValidation(t *testing.T) {
	bad := Declaration{Name: "bad", Enforced: []Capability{CapOfflineVerification}, Unavailable: []Capability{CapOfflineVerification}}
	if err := bad.Validate(); err == nil {
		t.Fatal("contradictory declaration accepted")
	}
	bad = Declaration{Name: "bad", Enforced: []Capability{"Unknown"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("unknown capability accepted")
	}
	bad = Declaration{Name: "bad", Inherited: []InheritedCapability{{Capability: CapI1Isolation}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("inherited without provider accepted")
	}
	bad = Declaration{Name: ""}
	if err := bad.Validate(); err == nil {
		t.Fatal("empty name accepted")
	}
	if err := CheckRequirements([]Capability{CapOfflineVerification}, &Declaration{Name: "dup", Enforced: []Capability{CapOfflineVerification}, Unavailable: []Capability{CapOfflineVerification}}); err == nil {
		t.Fatal("invalid declaration passed requirements")
	}
}

type recordingCustodian struct {
	called      bool
	requestHash [32]byte
	token       uint64
	epoch       uint64
	key         [16]byte
	opcode      uint8
}

func (c *recordingCustodian) UseSecret(requestDigest [32]byte, fencingToken uint64, policyEpoch uint64, idempotencyKey [16]byte, opcode uint8) error {
	c.called = true
	c.requestHash = requestDigest
	c.token = fencingToken
	c.epoch = policyEpoch
	c.key = idempotencyKey
	c.opcode = opcode
	return nil
}

func TestSecretCustodianBoundary(t *testing.T) {
	var cust SecretCustodian = &recordingCustodian{}
	if err := cust.UseSecret([32]byte{1}, 7, 3, [16]byte{2}, OpcodeAuthorizeMutation); err != nil {
		t.Fatal(err)
	}
	rc := cust.(*recordingCustodian)
	if !rc.called || rc.token != 7 || rc.epoch != 3 || rc.opcode != OpcodeAuthorizeMutation {
		t.Fatalf("custodian metadata mismatch: %+v", rc)
	}
}
