// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type phase4Vectors struct {
	Version     int `json:"version"`
	EgressGuard []struct {
		Name string `json:"name"`
		Rule struct {
			MaxRequestBytes     uint32 `json:"max_request_bytes"`
			AllowedContentTypes string `json:"allowed_content_types"`
			DenyBodyPatterns    string `json:"deny_body_patterns"`
		} `json:"rule"`
		ContentType  string   `json:"content_type"`
		Body         string   `json:"body"`
		CanaryTokens []string `json:"canary_tokens"`
		Expect       struct {
			Blocked bool   `json:"blocked"`
			Detail  string `json:"detail"`
		} `json:"expect"`
	} `json:"egress_guard"`
	Scrub []struct {
		Name   string   `json:"name"`
		Values []string `json:"values"`
		Input  string   `json:"input"`
		Output string   `json:"output"`
	} `json:"scrub"`
}

func loadPhase4Vectors(t *testing.T) phase4Vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "specs", "vectors", "phase4.json"))
	if err != nil {
		t.Fatalf("read phase4 vectors: %v", err)
	}
	var v phase4Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse phase4 vectors: %v", err)
	}
	if v.Version != 1 {
		t.Fatalf("phase4 vector version %d", v.Version)
	}
	return v
}

func TestPhase4EgressGuardVectors(t *testing.T) {
	v := loadPhase4Vectors(t)
	for _, tc := range v.EgressGuard {
		rule := PolicyRule{
			MaxRequestBytes: tc.Rule.MaxRequestBytes, AllowedContentTypes: tc.Rule.AllowedContentTypes,
			DenyBodyPatterns: tc.Rule.DenyBodyPatterns,
		}
		var headers []EgressHeader
		if tc.ContentType != "" {
			headers = []EgressHeader{{Name: "content-type", Value: tc.ContentType}}
		}
		err := CheckEgressGuard(&rule, headers, []byte(tc.Body), tc.CanaryTokens, nil)
		blocked := err != nil
		if blocked != tc.Expect.Blocked {
			t.Fatalf("%s: blocked=%v want %v err=%v", tc.Name, blocked, tc.Expect.Blocked, err)
		}
		if blocked && tc.Expect.Detail != "" && err.Detail != tc.Expect.Detail {
			t.Fatalf("%s: detail=%q want %q", tc.Name, err.Detail, tc.Expect.Detail)
		}
	}
	for _, tc := range v.Scrub {
		vals := make([][]byte, 0, len(tc.Values))
		for _, s := range tc.Values {
			vals = append(vals, []byte(s))
		}
		if got := string(ScrubSecretValues([]byte(tc.Input), vals)); got != tc.Output {
			t.Fatalf("%s: got %q want %q", tc.Name, got, tc.Output)
		}
	}
}

func BenchmarkEgressGuardPatterns(b *testing.B) {
	rule := PolicyRule{DenyBodyPatterns: "AKIA\nBEGIN PRIVATE KEY\nCANARY-TOKEN\nsk-live-"}
	headers := []EgressHeader{{Name: "content-type", Value: "application/json"}}
	body := make([]byte, 1024)
	for i := range body {
		body[i] = 'a'
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := CheckEgressGuard(&rule, headers, body, []string{"CANARY-9f3a"}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPhase4PolicyV3CompileAndParse(t *testing.T) {
	rules := []PolicyRule2{{
		PolicyRule: PolicyRule{
			ResourceID: 1, AllowedOps: 0x7, MaxAmountMinor: 1000, SpendLimitMinor: 10000,
			MaxRequestBytes: 256, AllowedContentTypes: "application/json,text/plain",
			DenyBodyPatterns: "AKIA\nBEGIN PRIVATE KEY",
		},
	}}
	raw, berr := BuildPolicy2(2, 1, 2, 5000, 900000, 0x7, rules)
	if berr != nil {
		t.Fatal(berr)
	}
	if raw[8] != 3 {
		t.Fatalf("expected RAILPOL2 v3, got version %d", raw[8])
	}
	p, perr := ParsePolicy(raw)
	if perr != nil {
		t.Fatal(perr)
	}
	r := p.V2.Rules[0]
	if r.MaxRequestBytes != 256 || r.AllowedContentTypes != "application/json,text/plain" || r.DenyBodyPatterns != "AKIA\nBEGIN PRIVATE KEY" {
		t.Fatalf("guard fields lost: %+v", r)
	}
	// v2 arena without guard fields stays version 2.
	raw2, err2 := BuildPolicy2(2, 1, 2, 5000, 900000, 0x7, []PolicyRule2{{PolicyRule: PolicyRule{
		ResourceID: 1, AllowedOps: 0x7, MaxAmountMinor: 1000, SpendLimitMinor: 10000, AutoReleaseAfterMs: 500,
		Flags: PolicyRuleFlagRequireEscrow,
	}}})
	if err2 != nil || raw2[8] != 2 {
		t.Fatalf("v2 selection changed: %v version=%d", err2, raw2[8])
	}
	// Invalid guard rules rejected.
	bad := []PolicyRule{
		{ResourceID: 1, AllowedOps: 0x7, MaxRequestBytes: uint32(MaxStreamBodyBytes) + 1},
		{ResourceID: 1, AllowedOps: 0x7, AllowedContentTypes: "application/json;q=1"},
		{ResourceID: 1, AllowedOps: 0x7, DenyBodyPatterns: "123456789012345678901234567890123"},
		{ResourceID: 1, AllowedOps: 0x7, AllowedContentTypes: "a,b,c,d,e"},
	}
	for i, r := range bad {
		if _, err := BuildPolicy2(2, 1, 2, 5000, 900000, 0x7, []PolicyRule2{{PolicyRule: r}}); err == nil {
			t.Fatalf("bad guard rule %d accepted", i)
		}
	}
}

func TestPhase4RecoveryInspectionAndRepair(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, ".rail", "cli.wal")
	if err := os.MkdirAll(filepath.Dir(walPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// Build two valid frames using the WAL API.
	wal, _, err := OpenWAL(walPath, WALOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if aerr := wal.Append([]byte{byte('A' + i), 1, 2, 3}); aerr != nil {
			t.Fatal(aerr)
		}
	}
	_ = wal.Close()
	validData, _ := os.ReadFile(walPath)
	// Append a truncated third frame.
	frame, _, ferr := encodeWALFrame(3, [32]byte{}, []byte("third-frame-payload"), WALMaxPayload)
	if ferr != nil {
		t.Fatal(ferr)
	}
	truncated := append(append([]byte(nil), validData...), frame[:len(frame)-7]...)
	if err := os.WriteFile(walPath, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := InspectWorkspace(dir)
	if rep.OK || len(rep.Issues) != 1 || rep.Issues[0].Code != ErrWALTornTail || !rep.Issues[0].Repairable {
		t.Fatalf("torn tail not detected: %+v", rep)
	}
	ins, rerr := RepairWALTail(walPath)
	if rerr != nil || !ins.OK || ins.Entries != 2 {
		t.Fatalf("repair failed: %v %+v", rerr, ins)
	}
	records, _, rerr := ReadWALRecords(walPath)
	if rerr != nil || len(records) != 2 {
		t.Fatalf("prior frames lost: %v %d", rerr, len(records))
	}
	// Single-bit corruption in the first frame must fail closed and never repair.
	corrupt := append([]byte(nil), validData...)
	corrupt[WALFrameHeaderSize] ^= 0x01
	if err := os.WriteFile(walPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	rep = InspectWorkspace(dir)
	if rep.OK || len(rep.Issues) != 1 || rep.Issues[0].Repairable {
		t.Fatalf("corruption not detected as non-repairable: %+v", rep)
	}
	if _, rerr := RepairWALTail(walPath); rerr == nil {
		t.Fatal("repair accepted mid-log corruption")
	}
	// Zero-byte write appended to a valid WAL is detected as corruption.
	if err := os.WriteFile(walPath, append(append([]byte(nil), validData...), make([]byte, 64)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := InspectWorkspace(dir); rep.OK {
		t.Fatal("zero-filled trailing bytes not detected")
	}
	// Escrow ticket store and delegation store single-bit corruption.
	ticketPath := filepath.Join(dir, ".rail", "escrow-tickets.json")
	var rd [32]byte
	var idem [16]byte
	rd[0], idem[0] = 1, 2
	if _, terr := CreateEscrowTicket(ticketPath, EscrowTicket{
		EscrowID: EscrowTicketID(rd, idem), RequestDigest: hexBytes(rd[:]), IdempotencyKey: hexBytes(idem[:]),
		WorkloadID: "00000000000000000000000000000000", Scope: "00000000000000000000000000000000",
		ResourceID: 1, AmountMinor: 1, AutoReleaseAfterMs: 100, ReleaseAtUnixMs: 100,
	}); terr != nil {
		t.Fatal(terr)
	}
	ticketRaw, _ := os.ReadFile(ticketPath)
	ticketRaw[len(ticketRaw)-1] ^= 0x01
	if err := os.WriteFile(ticketPath, ticketRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if ins := InspectEscrowTicketsFile(ticketPath); ins.OK {
		t.Fatal("corrupted escrow ticket store not detected")
	}
	delPath := filepath.Join(dir, ".rail", "delegations.json")
	if _, derr := DelegateLease(delPath, "root", 10, 1000, nil, nil, 100, MaxDelegationDepth); derr != nil {
		t.Fatal(derr)
	}
	delRaw, _ := os.ReadFile(delPath)
	delRaw[0] ^= 0x01
	if err := os.WriteFile(delPath, delRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if ins := InspectDelegationFile(delPath); ins.OK {
		t.Fatal("corrupted delegation store not detected")
	}
	rep = InspectWorkspace(dir)
	if len(rep.Issues) < 3 {
		t.Fatalf("expected wal+escrow+delegation issues, got %+v", rep.Issues)
	}
}

func TestPhase1EnvelopeVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "specs", "vectors", "phase1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Envelope struct {
			Hex           string `json:"hex"`
			ActionDigest  string `json:"action_digest"`
			RequestDigest string `json:"request_digest"`
			Sequence      uint64 `json:"sequence"`
			ResourceID    uint64 `json:"resource_id"`
			AmountMinor   int64  `json:"amount_minor"`
			Payload       string `json:"payload"`
		} `json:"envelope"`
	}
	if jerr := json.Unmarshal(raw, &v); jerr != nil {
		t.Fatal(jerr)
	}
	envBytes, herr := hex.DecodeString(v.Envelope.Hex)
	if herr != nil {
		t.Fatal(herr)
	}
	var wl [16]byte
	var idem [16]byte
	for i := range wl {
		wl[i] = 0x11
		idem[i] = 0x22
	}
	built, berr := BuildEnvelope(OpcodeAuthorizeMutation, 0, 1, 0, v.Envelope.Sequence, v.Envelope.AmountMinor, wl, v.Envelope.ResourceID, idem, []byte(v.Envelope.Payload))
	if berr != nil {
		t.Fatal(berr)
	}
	if string(built) != string(envBytes) {
		t.Fatalf("envelope bytes diverge from phase1 vector")
	}
	ad := ActionDigest(built)
	if hex.EncodeToString(ad[:]) != v.Envelope.ActionDigest {
		t.Fatalf("action digest %x want %s", ad, v.Envelope.ActionDigest)
	}
	req := sha256SumBytes(sha256.Sum256([]byte(v.Envelope.Payload)))
	if hex.EncodeToString(req) != v.Envelope.RequestDigest {
		t.Fatalf("request digest mismatch")
	}
}
