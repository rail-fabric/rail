// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func TestAdmissionDefaultsAndBounds(t *testing.T) {
	a, err := NewAdmissionController(AdmissionConfig{})
	if err != nil {
		t.Fatal(err)
	}
	st := a.Stats()
	if st.MaxEntries != 4096 || st.MaxBytes != 1<<20 || st.MaxPerTenant != 1024 {
		t.Fatalf("defaults: %+v", st)
	}
	if _, err := NewAdmissionController(AdmissionConfig{MaxEntries: 4, MaxPerTenant: 5}); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("per-tenant > entries accepted: %v", err)
	}
	if _, err := NewAdmissionController(AdmissionConfig{MaxEntries: -1}); err == nil {
		t.Fatal("negative entries accepted")
	}
	if _, err := NewAdmissionController(AdmissionConfig{MaxBytes: -1}); err == nil {
		t.Fatal("negative bytes accepted")
	}
	var tenant [16]byte
	tenant[0] = 1
	if err := a.TryAcquire(tenant, -1); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("negative bytes acquire: %v", err)
	}
}

func TestAdmissionEntryByteAndTenantCaps(t *testing.T) {
	a, err := NewAdmissionController(AdmissionConfig{MaxEntries: 2, MaxBytes: 10, MaxPerTenant: 2})
	if err != nil {
		t.Fatal(err)
	}
	var ta, tb, tc [16]byte
	ta[0], tb[0], tc[0] = 1, 2, 3
	if err := a.TryAcquire(ta, 6); err != nil {
		t.Fatal(err)
	}
	if err := a.TryAcquire(tb, 5); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("byte cap not enforced: %v", err)
	}
	if err := a.TryAcquire(tb, 4); err != nil {
		t.Fatal(err)
	}
	// Entry cap reached (2 in flight).
	if err := a.TryAcquire(tc, 0); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("entry cap not enforced: %v", err)
	}
	st := a.Stats()
	if st.InFlightEntries != 2 || st.InFlightBytes != 10 || st.PeakEntries != 2 || st.PeakBytes != 10 || st.DeniedFull != 2 || st.Acquired != 2 {
		t.Fatalf("stats: %+v", st)
	}
	a.Release(ta, 6)
	a.Release(ta, 6) // extra release is ignored safely
	st = a.Stats()
	if st.InFlightEntries != 1 || st.InFlightBytes != 4 || st.Released != 1 {
		t.Fatalf("after release: %+v", st)
	}
	if err := a.TryAcquire(tc, 6); err != nil {
		t.Fatal(err)
	}
	if err := a.TryAcquire(tc, 0); err == nil {
		t.Fatal("tenant cap not enforced")
	}
	a.Release(tb, 4)
	a.Release(tc, 6)
	if st := a.Stats(); st.InFlightEntries != 0 || st.InFlightBytes != 0 {
		t.Fatalf("not drained: %+v", st)
	}
	// Per-tenant cap with separate entries.
	b, err := NewAdmissionController(AdmissionConfig{MaxEntries: 4, MaxBytes: 100, MaxPerTenant: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.TryAcquire(ta, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.TryAcquire(ta, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.TryAcquire(ta, 1); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("per-tenant cap not enforced: %v", err)
	}
	if err := b.TryAcquire(tb, 1); err != nil {
		t.Fatalf("other tenant denied: %v", err)
	}
}
