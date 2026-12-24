// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package hostiso

import (
	"context"
	"runtime"
	"testing"

	"rail/core"
)

func TestDeclarationsValidateAndCheck(t *testing.T) {
	for _, a := range All() {
		d := a.Declaration()
		if err := d.Validate(); err != nil {
			t.Fatalf("%s declaration invalid: %v", a.Name(), err)
		}
		if d.ExternalIsolation {
			t.Fatalf("%s external isolation default must be false", a.Name())
		}
		if err := core.CheckRequirements([]core.Capability{
			core.CapDeterministicHotPath, core.CapMonotonicFencing, core.CapDurableReceiptLog, core.CapOfflineVerification,
		}, &d); err != nil {
			t.Fatalf("%s required capabilities missing: %v", a.Name(), err)
		}
		if err := core.CheckRequirements([]core.Capability{core.CapI1Isolation}, &d); err == nil {
			t.Fatalf("%s claims I1 without external isolation", a.Name())
		}
	}
	ext := NewUnixSocketAdapter(true)
	d := ext.Declaration()
	if err := d.Validate(); err != nil || !d.ExternalIsolation {
		t.Fatalf("external unix declaration invalid: %v", err)
	}
	if err := core.CheckRequirements([]core.Capability{core.CapI1Isolation}, &d); err != nil {
		t.Fatalf("external unix missing inherited I1: %v", err)
	}
}

func TestUnixSocketSelfTestAndStartGate(t *testing.T) {
	a := NewUnixSocketAdapter(false)
	report, err := a.SelfTest(context.Background(), core.SelfTestConfig{NowTick: 1000})
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		if err != nil {
			t.Fatalf("unix socket self-test failed: %v", err)
		}
		if !report.Passed || !report.I1BoundaryVerified || !report.I4Verified || report.DurationTicks > 5000 {
			t.Fatalf("unexpected report: %+v", report)
		}
	}
	// I1 requires external isolation: must refuse.
	if err := a.Start(context.Background(), StartConfig{RequireI1: true, NowTick: 1000}); err == nil {
		t.Fatal("I1 workload admitted without external isolation")
	} else if err.Code != core.ErrSelfTestFailed && err.Code != core.ErrUnsupportedSubstrate {
		t.Fatalf("unexpected refusal code: %v", err)
	}
	// Forced memory-lock failure must refuse even I4 startup.
	a2 := NewUnixSocketAdapter(false)
	if err := a2.Start(context.Background(), StartConfig{NowTick: 1000, ForceMemoryLockFailure: true}); err == nil || err.Code != core.ErrSelfTestFailed {
		t.Fatalf("forced memory lock failure not refused: %v", err)
	}
	// External declaration with I1 required succeeds only if core self-test passes.
	a3 := NewUnixSocketAdapter(true)
	if err := a3.Start(context.Background(), StartConfig{RequireI1: true, ExternalIsolation: true, NowTick: 1000}); err != nil {
		t.Fatalf("external unix start failed: %v", err)
	}
	if _, ok := a3.(*adapter).LastReport(); !ok {
		t.Fatal("last report missing")
	}
	// Adapter cannot be started twice.
	if err := a3.Start(context.Background(), StartConfig{RequireI1: true, ExternalIsolation: true}); err == nil {
		t.Fatal("adapter restarted")
	}
}

func TestLinuxOnlyAdaptersFailClosedWhenUnavailable(t *testing.T) {
	for _, a := range []Adapter{NewVsockAdapter(false), NewNamespaceAdapter(), NewEBPFAdapter()} {
		report, err := a.SelfTest(context.Background(), core.SelfTestConfig{NowTick: 1000})
		if err == nil {
			// On Linux with all facilities present, the probe may pass.
			if !report.Passed {
				t.Fatalf("%s passed error but report failed", a.Name())
			}
			continue
		}
		if err.Code != core.ErrUnsupportedSubstrate && err.Code != core.ErrSelfTestFailed {
			t.Fatalf("%s unexpected code: %v", a.Name(), err)
		}
		if report.Passed {
			t.Fatalf("%s report passed despite probe error", a.Name())
		}
		if serr := a.Start(context.Background(), StartConfig{NowTick: 1000}); serr == nil {
			t.Fatalf("%s started despite failed probe", a.Name())
		}
	}
	if _, err := ByName("unknown", false); err == nil {
		t.Fatal("unknown substrate accepted")
	}
	if _, err := ByName("namespace", true); err == nil {
		t.Fatal("namespace adapter accepted external isolation")
	}
}

// TestModelStartGateTransitions is a deterministic model check of the adapter
// lifecycle: every failed gate leaves the adapter unstarted with no report,
// the first successful start is final, and no degraded start exists.
func TestModelStartGateTransitions(t *testing.T) {
	ctx := context.Background()
	lastReport := func(ad Adapter) (core.SelfTestReport, bool) {
		if x, ok := ad.(*adapter); ok {
			return x.LastReport()
		}
		return core.SelfTestReport{}, false
	}
	a := NewUnixSocketAdapter(false)
	if _, ok := lastReport(a); ok {
		t.Fatal("new adapter reported a self-test result")
	}
	// Failed transitions must leave state untouched.
	for _, tc := range []struct {
		name string
		cfg  StartConfig
		want []string
	}{
		{"i1 without external", StartConfig{RequireI1: true, NowTick: 1000}, []string{core.ErrSelfTestFailed, core.ErrUnsupportedSubstrate}},
		{"forced memory lock failure", StartConfig{ForceMemoryLockFailure: true, NowTick: 1000}, []string{core.ErrSelfTestFailed}},
		{"undeclared external isolation", StartConfig{ExternalIsolation: true, NowTick: 1000}, []string{core.ErrUnsupportedSubstrate}},
	} {
		err := a.Start(ctx, tc.cfg)
		if err == nil {
			t.Fatalf("%s: start unexpectedly succeeded", tc.name)
		}
		matched := false
		for _, code := range tc.want {
			if err.Code == code {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("%s: code %s not in %v", tc.name, err.Code, tc.want)
		}
		if _, ok := lastReport(a); ok {
			t.Fatalf("%s: failed start recorded a report", tc.name)
		}
	}
	if err := a.Start(ctx, StartConfig{NowTick: 1000}); err != nil {
		t.Fatalf("valid start failed: %v", err)
	}
	report, ok := lastReport(a)
	if !ok || !report.Passed || !report.I4Verified || !report.MemoryLocked {
		t.Fatalf("unexpected report after valid start: ok=%v %+v", ok, report)
	}
	// Started is final; no second transition, report unchanged.
	if err := a.Start(ctx, StartConfig{NowTick: 1000}); err == nil || err.Code != core.ErrInvalidArgument {
		t.Fatalf("second start: got %v, want INVALID_ARGUMENT", err)
	}
	report2, ok2 := lastReport(a)
	if !ok2 || report2.DurationTicks != report.DurationTicks || len(report2.Checks) != len(report.Checks) {
		t.Fatal("second start mutated the recorded report")
	}

	// Every adapter refuses a forced memory-lock failure without starting.
	for _, ad := range All() {
		if err := ad.Start(ctx, StartConfig{ForceMemoryLockFailure: true, NowTick: 1000}); err == nil {
			t.Fatalf("%s started despite forced memory-lock failure", ad.Name())
		}
		if _, ok := lastReport(ad); ok {
			t.Fatalf("%s recorded a report after failed start", ad.Name())
		}
	}
}
