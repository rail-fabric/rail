// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"testing"
)

func TestCustodianServerOnDenial(t *testing.T) {
	cust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	var events []DenialEvent
	var server *CustodianServer
	server, err = NewCustodianServer(CustodianServerConfig{
		Custodian: cust,
		OnDenial: func(ev DenialEvent) {
			// The callback runs without custodian locks held.
			_, _ = server.Stats()
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Health is allowed without a verifier.
	resp := server.Handle(BuildHealthRequestFrame(7), 1000)
	f, derr := DecodeCustodianFrame(resp)
	if derr != nil || f.Status != CustodianStatusOK {
		t.Fatalf("health failed: %v %+v", derr, f)
	}
	if len(events) != 0 {
		t.Fatalf("callback invoked on success: %+v", events)
	}
	// Challenge without a verifier is denied with CUSTODIAN_DENIED.
	challenge, cerr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 42,
		WorkloadID: [16]byte{0x11},
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	resp = server.Handle(challenge, 1000)
	f, derr = DecodeCustodianFrame(resp)
	if derr != nil || f.Status != CustodianStatusDenied || ReasonCode(f.Reason) != ReasonCustodianDenied {
		t.Fatalf("challenge not denied as expected: %v %+v", derr, f)
	}
	if len(events) != 1 {
		t.Fatalf("expected one denial event, got %+v", events)
	}
	ev := events[0]
	if ev.Op != CustodianOpChallenge || ev.RequestID != 42 || ev.ReasonCode != ReasonCustodianDenied ||
		ev.ReasonName != "CUSTODIAN_DENIED" || ev.WorkloadID[0] != 0x11 {
		t.Fatalf("unexpected denial event: %+v", ev)
	}
	// Malformed frames produce a denial event carrying the header request id.
	bad := append([]byte(nil), challenge...)
	bad[50] = 1
	resp = server.Handle(bad, 1000)
	f, derr = DecodeCustodianFrame(resp)
	if derr != nil || f.Status != CustodianStatusDenied {
		t.Fatalf("malformed frame not denied: %v %+v", derr, f)
	}
	if len(events) != 2 || events[1].RequestID != 42 || events[1].ReasonName != "MALFORMED" {
		t.Fatalf("malformed denial event mismatch: %+v", events)
	}
	// A panicking callback is suppressed and the response is still returned.
	panicServer, perr := NewCustodianServer(CustodianServerConfig{
		Custodian: cust,
		OnDenial:  func(DenialEvent) { panic("callback failure") },
	})
	if perr != nil {
		t.Fatal(perr)
	}
	resp = panicServer.Handle(challenge, 1000)
	if f, derr = DecodeCustodianFrame(resp); derr != nil || f.Status != CustodianStatusDenied {
		t.Fatalf("panic in callback broke response: %v %+v", derr, f)
	}
}

func TestCustodianServerOnDenialNil(t *testing.T) {
	cust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	server, err := NewCustodianServer(CustodianServerConfig{Custodian: cust})
	if err != nil {
		t.Fatal(err)
	}
	challenge, cerr := EncodeCustodianFrame(&CustodianFrame{
		Kind: CustodianFrameKindRequest, Op: CustodianOpChallenge, RequestID: 1, WorkloadID: [16]byte{1},
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	resp := server.Handle(challenge, 1000)
	if f, derr := DecodeCustodianFrame(resp); derr != nil || f.Status != CustodianStatusDenied {
		t.Fatalf("denial without callback: %v %+v", derr, f)
	}
}
