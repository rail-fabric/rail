// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "crypto/ed25519"

// Capability traits and substrate declarations (SPEC-002 §7).

type Capability string

const (
	CapI1Isolation          Capability = "I1Isolation"
	CapDeterministicHotPath Capability = "DeterministicHotPath"
	CapMonotonicFencing     Capability = "MonotonicFencing"
	CapDurableReceiptLog    Capability = "DurableReceiptLog"
	CapOfflineVerification  Capability = "OfflineVerification"
	CapWasmPortable         Capability = "WasmPortable"
	CapNativeJS             Capability = "NativeJS"
	CapNativeRust           Capability = "NativeRust"
)

var allCapabilities = []Capability{
	CapI1Isolation, CapDeterministicHotPath, CapMonotonicFencing,
	CapDurableReceiptLog, CapOfflineVerification, CapWasmPortable,
	CapNativeJS, CapNativeRust,
}

type InheritedCapability struct {
	Capability Capability
	Provider   string
}

type Declaration struct {
	Name        string
	Enforced    []Capability
	Inherited   []InheritedCapability
	Unavailable []Capability
	// ExternalIsolation declares that the substrate provides an isolation
	// boundary outside the workload address space (TEE, confidential VM, or
	// microVM+IOMMU) capable of hosting the out-of-band custodian for I1.
	ExternalIsolation bool
	// BootTimeClock declares that the substrate provides a boot-time
	// monotonic tick that includes suspend (SPEC-007 §3.1). Production secret
	// classes are refused when false.
	BootTimeClock bool
}

// Validate rejects contradictory declarations (a capability in more than one set
// or an unknown capability name).
func (d *Declaration) Validate() *Error {
	if d == nil || d.Name == "" {
		return errCode(ErrInvalidArgument, "declaration name")
	}
	seen := map[Capability]bool{}
	for _, c := range allCapabilities {
		_ = c
	}
	for _, c := range d.Enforced {
		if !knownCapability(c) {
			return errCode(ErrInvalidArgument, "unknown capability "+string(c))
		}
		if seen[c] {
			return errCode(ErrInvalidArgument, "capability in multiple sets "+string(c))
		}
		seen[c] = true
	}
	for _, ic := range d.Inherited {
		if !knownCapability(ic.Capability) {
			return errCode(ErrInvalidArgument, "unknown inherited capability "+string(ic.Capability))
		}
		if ic.Provider == "" {
			return errCode(ErrInvalidArgument, "inherited capability missing provider")
		}
		if seen[ic.Capability] {
			return errCode(ErrInvalidArgument, "capability in multiple sets "+string(ic.Capability))
		}
		seen[ic.Capability] = true
	}
	for _, c := range d.Unavailable {
		if !knownCapability(c) {
			return errCode(ErrInvalidArgument, "unknown unavailable capability "+string(c))
		}
		if seen[c] {
			return errCode(ErrInvalidArgument, "capability in multiple sets "+string(c))
		}
		seen[c] = true
	}
	if d.ExternalIsolation {
		i1Available := false
		for _, c := range d.Enforced {
			if c == CapI1Isolation {
				i1Available = true
			}
		}
		for _, ic := range d.Inherited {
			if ic.Capability == CapI1Isolation {
				i1Available = true
			}
		}
		for _, c := range d.Unavailable {
			if c == CapI1Isolation {
				i1Available = false
			}
		}
		if !i1Available {
			return errCode(ErrInvalidArgument, "external isolation declaration without I1")
		}
	}
	return nil
}

func knownCapability(c Capability) bool {
	for _, k := range allCapabilities {
		if k == c {
			return true
		}
	}
	return false
}

// CheckRequirements succeeds only if every required capability is in
// Enforced union Inherited and not in Unavailable. There is no degraded mode.
func CheckRequirements(required []Capability, d *Declaration) *Error {
	if err := d.Validate(); err != nil {
		return err
	}
	avail := map[Capability]bool{}
	for _, c := range d.Enforced {
		avail[c] = true
	}
	for _, ic := range d.Inherited {
		avail[ic.Capability] = true
	}
	for _, c := range d.Unavailable {
		delete(avail, c)
	}
	for _, req := range required {
		if !knownCapability(req) || !avail[req] {
			return errCode(ErrUnsupportedSubstrate, "missing capability "+string(req)+" on "+d.Name)
		}
	}
	return nil
}

// Substrate class identifiers from SPEC-000 §5.7.
const (
	SubstrateTEE        = "confidential-vm-tee"
	SubstrateMicroVM    = "microvm-iommu"
	SubstrateNativeHost = "native-host"
	SubstrateWasm       = "wasm-runtime"
	SubstrateEdgeWorker = "edge-worker"
	SubstrateEmbedded   = "native-js-ts-rust-embedded"
)

// DeclarationFor returns the core's declaration for a SPEC-000 §5.7 substrate class.
func DeclarationFor(class string) (Declaration, *Error) {
	switch class {
	case SubstrateTEE:
		return Declaration{
			Name:              class,
			Enforced:          []Capability{CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapOfflineVerification},
			Inherited:         []InheritedCapability{{Capability: CapI1Isolation, Provider: "TEE or confidential VM isolation boundary"}},
			Unavailable:       []Capability{CapWasmPortable, CapNativeJS, CapNativeRust},
			ExternalIsolation: true,
			BootTimeClock:     BootTimeClockAvailable(),
		}, nil
	case SubstrateMicroVM:
		return Declaration{
			Name:              class,
			Enforced:          []Capability{CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapOfflineVerification},
			Inherited:         []InheritedCapability{{Capability: CapI1Isolation, Provider: "custodian in a separate microVM with IOMMU; host remains in TCB"}},
			Unavailable:       []Capability{CapWasmPortable, CapNativeJS, CapNativeRust},
			ExternalIsolation: true,
			BootTimeClock:     BootTimeClockAvailable(),
		}, nil
	case SubstrateNativeHost:
		return Declaration{
			Name:          class,
			Enforced:      []Capability{CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapOfflineVerification},
			Inherited:     []InheritedCapability{},
			Unavailable:   []Capability{CapI1Isolation, CapWasmPortable, CapNativeJS, CapNativeRust},
			BootTimeClock: BootTimeClockAvailable(),
		}, nil
	case SubstrateWasm:
		return Declaration{
			Name:          class,
			Enforced:      []Capability{CapDeterministicHotPath, CapMonotonicFencing, CapDurableReceiptLog, CapOfflineVerification, CapWasmPortable},
			Inherited:     []InheritedCapability{},
			Unavailable:   []Capability{CapI1Isolation, CapNativeJS, CapNativeRust},
			BootTimeClock: BootTimeClockAvailable(),
		}, nil
	case SubstrateEdgeWorker:
		return Declaration{
			Name:     class,
			Enforced: []Capability{CapDeterministicHotPath, CapOfflineVerification, CapWasmPortable},
			Inherited: []InheritedCapability{
				{Capability: CapI1Isolation, Provider: "edge provider isolation"},
				{Capability: CapMonotonicFencing, Provider: "edge provider storage CAS"},
				{Capability: CapDurableReceiptLog, Provider: "edge provider durable log"},
			},
			Unavailable:   []Capability{CapNativeJS, CapNativeRust},
			BootTimeClock: BootTimeClockAvailable(),
		}, nil
	case SubstrateEmbedded:
		return Declaration{
			Name:     class,
			Enforced: []Capability{CapOfflineVerification, CapNativeJS, CapNativeRust},
			Inherited: []InheritedCapability{
				{Capability: CapDeterministicHotPath, Provider: "embedded JS/TS/Rust adapter deterministic core"},
				{Capability: CapMonotonicFencing, Provider: "external authority"},
				{Capability: CapDurableReceiptLog, Provider: "external receipt log"},
			},
			Unavailable:   []Capability{CapI1Isolation, CapWasmPortable},
			BootTimeClock: BootTimeClockAvailable(),
		}, nil
	default:
		return Declaration{}, errCode(ErrUnsupportedSubstrate, "unknown substrate class")
	}
}

// SubstrateClasses returns the six SPEC-000 §5.7 classes in stable order.
func SubstrateClasses() []string {
	return []string{SubstrateTEE, SubstrateMicroVM, SubstrateNativeHost, SubstrateWasm, SubstrateEdgeWorker, SubstrateEmbedded}
}

// SecretCustodian is an opaque capability boundary. The core passes only
// metadata; raw secret bytes never cross this interface (I1).
type SecretCustodian interface {
	UseSecret(requestDigest [32]byte, fencingToken uint64, policyEpoch uint64, idempotencyKey [16]byte, opcode uint8) error
}

// SubstrateAdapter binds the substrate's tick, durable sink, and keys.
type SubstrateAdapter interface {
	Declaration() Declaration
	Tick() TickSource
	DurableSink() DurableSink
	LogPublicKey() ed25519.PublicKey
	WitnessKeys() []ed25519.PublicKey
}
