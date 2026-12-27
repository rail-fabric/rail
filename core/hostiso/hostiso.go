// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

// Package hostiso provides concrete host isolation substrate adapters,
// declarations, probes, and the mandatory SPEC-003 B10 startup self-test gate
// (SPEC-005 §3.3).
package hostiso

import (
	"context"

	"rail/core"
)

// StartConfig configures adapter startup gating.
type StartConfig struct {
	ExternalIsolation      bool
	RequireI1              bool
	NowTick                uint64
	ForceMemoryLockFailure bool
}

// Adapter is a host substrate boundary declaration plus runtime probe.
type Adapter interface {
	Name() string
	Declaration() core.Declaration
	Probe(ctx context.Context) *core.Error
	SelfTest(ctx context.Context, cfg core.SelfTestConfig) (core.SelfTestReport, *core.Error)
	Start(ctx context.Context, cfg StartConfig) *core.Error
}

type adapter struct {
	name    string
	decl    core.Declaration
	probe   func(context.Context) *core.Error
	last    core.SelfTestReport
	hasLast bool
	started bool
}

func baseDeclaration(name, provider string, external bool) core.Declaration {
	d := core.Declaration{
		Name:          name,
		Enforced:      []core.Capability{core.CapDeterministicHotPath, core.CapMonotonicFencing, core.CapDurableReceiptLog, core.CapOfflineVerification},
		BootTimeClock: core.BootTimeClockAvailable(),
	}
	if external {
		d.Inherited = []core.InheritedCapability{{Capability: core.CapI1Isolation, Provider: provider}}
		d.Unavailable = []core.Capability{core.CapWasmPortable, core.CapNativeJS, core.CapNativeRust}
		d.ExternalIsolation = true
	} else {
		d.Unavailable = []core.Capability{core.CapI1Isolation, core.CapWasmPortable, core.CapNativeJS, core.CapNativeRust}
	}
	return d
}

func newAdapter(name, provider string, external bool, probe func(context.Context) *core.Error) *adapter {
	return &adapter{name: name, decl: baseDeclaration(name, provider, external), probe: probe}
}

// NewUnixSocketAdapter returns the local Unix-domain-socket custodian adapter.
// External isolation MUST only be set when the custodian runs in a separately
// isolated trust domain (TEE, microVM, or distinct protected host).
func NewUnixSocketAdapter(externalIsolation bool) Adapter {
	return newAdapter("unix-socket-custodian", "external isolated custodian trust domain", externalIsolation, probeUnixSocket)
}

// NewVsockAdapter returns the virtio-vsock custodian adapter declaration.
func NewVsockAdapter(externalIsolation bool) Adapter {
	return newAdapter("virtio-vsock-custodian", "TEE or microVM with virtio-vsock boundary", externalIsolation, probeVsock)
}

// NewNamespaceAdapter returns the Linux namespace workload adapter declaration.
func NewNamespaceAdapter() Adapter {
	return newAdapter("linux-namespace-workload", "", false, probeNamespace)
}

// NewEBPFAdapter returns the Linux eBPF egress boundary adapter declaration.
func NewEBPFAdapter() Adapter {
	return newAdapter("linux-ebpf-egress", "", false, probeEBPF)
}

// All returns the built-in adapters in stable order with external isolation
// unset. Callers that declare an external boundary construct the adapter with
// externalIsolation=true explicitly.
func All() []Adapter {
	return []Adapter{
		NewUnixSocketAdapter(false),
		NewVsockAdapter(false),
		NewNamespaceAdapter(),
		NewEBPFAdapter(),
	}
}

// ByName resolves a substrate name used by the CLI.
func ByName(name string, externalIsolation bool) (Adapter, *core.Error) {
	switch name {
	case "unix", "unix-socket-custodian":
		return NewUnixSocketAdapter(externalIsolation), nil
	case "vsock", "virtio-vsock-custodian":
		return NewVsockAdapter(externalIsolation), nil
	case "namespace", "linux-namespace-workload":
		if externalIsolation {
			return nil, errCode(core.ErrUnsupportedSubstrate, "namespace adapter cannot declare external isolation")
		}
		return NewNamespaceAdapter(), nil
	case "ebpf", "linux-ebpf-egress":
		if externalIsolation {
			return nil, errCode(core.ErrUnsupportedSubstrate, "ebpf adapter cannot declare external isolation")
		}
		return NewEBPFAdapter(), nil
	default:
		return nil, errCode(core.ErrUnsupportedSubstrate, "unknown substrate")
	}
}

// ExternalIsolationEvidence reports whether the named substrate provides
// verifiable hardware or sandbox evidence for an external isolation boundary.
// The local unix/vsock adapters cannot prove a separate trust domain, so this
// returns false and callers must report a self-declared override as
// unverified rather than i1_enforced. Future TEE providers can extend this
// function with attestation-backed checks.
func ExternalIsolationEvidence(name string) (bool, string) {
	if name == "linux-sandbox" || name == "linux-namespace-sandbox" {
		return SandboxEvidence(context.Background())
	}
	return false, "no verifiable hardware or sandbox isolation evidence for substrate " + name
}

func errCode(code, detail string) *core.Error {
	return &core.Error{Code: code, Detail: detail}
}

func (a *adapter) Name() string { return a.name }

func (a *adapter) Declaration() core.Declaration {
	d := a.decl
	d.Enforced = append([]core.Capability(nil), a.decl.Enforced...)
	d.Inherited = append([]core.InheritedCapability(nil), a.decl.Inherited...)
	d.Unavailable = append([]core.Capability(nil), a.decl.Unavailable...)
	return d
}

func (a *adapter) Probe(ctx context.Context) *core.Error {
	if err := a.decl.Validate(); err != nil {
		return err
	}
	if ctx != nil {
		select {
		case <-ctx.Done():
			return errCode(core.ErrUnsupportedSubstrate, "probe canceled")
		default:
		}
	}
	return a.probe(ctx)
}

func (a *adapter) SelfTest(ctx context.Context, cfg core.SelfTestConfig) (core.SelfTestReport, *core.Error) {
	cfg.ExternalIsolation = a.decl.ExternalIsolation
	report := core.RunSubstrateSelfTest(cfg)
	if perr := a.Probe(ctx); perr != nil {
		report.Checks = append(report.Checks, core.SelfTestCheck{Name: "substrate_probe", Passed: false, Detail: perr.Code})
		report.Passed = false
		return report, perr
	}
	report.Checks = append(report.Checks, core.SelfTestCheck{Name: "substrate_probe", Passed: true, Detail: a.name})
	if !report.Passed {
		return report, errCode(core.ErrSelfTestFailed, "core self-test failed")
	}
	return report, nil
}

// Start runs the mandatory startup gate: declaration validation, probe, core
// self-test, I4 enforcement, and (when RequireI1) I1 enforcement. It refuses
// to start on any failure. There is no degraded mode.
func (a *adapter) Start(ctx context.Context, cfg StartConfig) *core.Error {
	if a.started {
		return errCode(core.ErrInvalidArgument, "adapter already started")
	}
	if cfg.ExternalIsolation && !a.decl.ExternalIsolation {
		return errCode(core.ErrUnsupportedSubstrate, "external isolation not declared by adapter")
	}
	report, serr := a.SelfTest(ctx, core.SelfTestConfig{
		ExternalIsolation:      a.decl.ExternalIsolation,
		ForceMemoryLockFailure: cfg.ForceMemoryLockFailure,
		NowTick:                cfg.NowTick,
	})
	if serr != nil {
		return serr
	}
	if err := core.EnforceI4(&report); err != nil {
		return err
	}
	if cfg.RequireI1 {
		if err := core.EnforceI1(&report, cfg.ExternalIsolation); err != nil {
			return err
		}
	}
	a.last = report
	a.hasLast = true
	a.started = true
	return nil
}

// LastReport returns the report captured by the most recent successful Start.
func (a *adapter) LastReport() (core.SelfTestReport, bool) {
	return a.last, a.hasLast
}
