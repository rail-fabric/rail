// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func TestPhase4ServeEgressGuardScrubMetricsAndReadiness(t *testing.T) {
	sink := &webhookSink{}
	srv := httptest.NewServer(sink.handler())
	defer srv.Close()
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	policy := strings.Replace(initStarterTOML, "require_escrow = false", "require_escrow = false\ndeny_body_patterns = [\"AKIA\"]\nmax_request_bytes = 2048", 1)
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.CanaryTokens = []string{"CANARY-9f3a"}
	cfg.ScrubResponseSecrets = true
	cfg.WebhookURL = srv.URL + "/events"
	cfg.WebhookSecretFile = "webhook.secret"
	if err := os.WriteFile(filepath.Join(dir, "webhook.secret"), []byte(hex.EncodeToString([]byte("phase4-webhook-secret-0123456789"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, data []byte) (core.UpstreamResponse, *core.Error) {
		return core.UpstreamResponse{
			Status: 500,
			Headers: []core.EgressHeader{
				{Name: "content-type", Value: "text/plain"},
				{Name: "x-echo", Value: "leaked CANARY-9f3a"},
			},
			Body: []byte("upstream error CANARY-9f3a"),
		}, nil
	})
	rt, rerr := newServeRuntime(dir, cfg, sender, sender)
	if rerr != nil {
		t.Fatalf("runtime: %v", rerr)
	}
	t.Cleanup(rt.Close)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:0"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()

	// Guard blocks a body containing a deny pattern; no upstream call occurs.
	_, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"g1"`, "echo", `{"q":"AKIA-secret"}`, "guard-1")
	if decoded == nil || decoded["error"] == nil || decoded["error"].(map[string]any)["data"] != core.ErrEgressGuardBlocked {
		t.Fatalf("guard deny response: %s", rawText)
	}
	if sender.Calls() != 0 {
		t.Fatalf("blocked request reached upstream: %d", sender.Calls())
	}
	ev := sink.waitFor(t, WebhookEventEgressGuardBlocked, 3*time.Second)
	if !strings.Contains(string(ev.body), core.ErrEgressGuardBlocked) {
		t.Fatalf("egress guard webhook body: %s", ev.body)
	}

	// Clean call succeeds but upstream canary echo is scrubbed.
	_, decoded, rawText = serveMCPRequest(t, client, ts.URL, `"g2"`, "echo", `{"q":"ok"}`, "guard-2")
	if decoded == nil || decoded["error"] != nil {
		t.Fatalf("clean call denied: %s", rawText)
	}
	if strings.Contains(rawText, "CANARY-9f3a") {
		t.Fatalf("upstream canary leaked to workload: %s", rawText)
	}
	if !strings.Contains(rawText, "[REDACTED]") {
		t.Fatalf("scrubbed marker missing: %s", rawText)
	}

	// Readiness and metrics endpoints.
	if resp, err := client.Get(ts.URL + "/healthz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
	if resp, err := client.Get(ts.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
	resp, err := client.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	text := string(body)
	for _, want := range []string{
		"rail_clearing_decisions_total{decision=\"DENY\",reason=\"EGRESS_GUARD_BLOCKED\"}",
		"rail_clearing_decisions_total{decision=\"ALLOW\",reason=\"OK\"}",
		"rail_clearing_latency_seconds_bucket", "rail_velocity_trips_total",
		"rail_escrow_pending", "rail_webhook_queue_depth", "rail_active_leases", "# EOF",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"workload_id=", "receipt_id=", "url="} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("forbidden high-cardinality label %q in metrics", forbidden)
		}
	}
}

func TestPhase4RecoverCLIAndAuditQuery(t *testing.T) {
	dir := t.TempDir()
	railDir := filepath.Join(dir, ".rail")
	if err := os.MkdirAll(filepath.Join(railDir, "receipts"), 0o700); err != nil {
		t.Fatal(err)
	}
	walPath := filepath.Join(railDir, "cli.wal")
	wal, _, err := core.OpenWAL(walPath, core.WALOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if aerr := wal.Append([]byte{1, 2, 3, 4}); aerr != nil {
		t.Fatal(aerr)
	}
	_ = wal.Close()
	valid, _ := os.ReadFile(walPath)
	if err := os.WriteFile(walPath, append(append([]byte(nil), valid...), []byte("RAILWAL1\x01\x01\x00\x00")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runRecover([]string{"--workspace", dir, "--dry-run"}); code != 1 {
		t.Fatalf("dry-run recover exit %d want 1", code)
	}
	if code := runRecover([]string{"--workspace", dir, "--repair-tail"}); code != exitOK {
		t.Fatalf("repair-tail exit %d want 0", code)
	}
	if rep := core.InspectWorkspace(dir); !rep.OK {
		t.Fatalf("workspace still unhealthy: %+v", rep.Issues)
	}
	// Corrupted escrow store is reported and cannot be tail-repaired.
	ticketPath := filepath.Join(railDir, "escrow-tickets.json")
	var rd [32]byte
	var idem [16]byte
	rd[0], idem[0] = 1, 2
	if _, terr := core.CreateEscrowTicket(ticketPath, core.EscrowTicket{
		EscrowID: core.EscrowTicketID(rd, idem), RequestDigest: hex.EncodeToString(rd[:]),
		IdempotencyKey: hex.EncodeToString(idem[:]), WorkloadID: strings.Repeat("0", 32),
		Scope: strings.Repeat("0", 32), ResourceID: 1, AmountMinor: 10,
		AutoReleaseAfterMs: 100, ReleaseAtUnixMs: 100,
	}); terr != nil {
		t.Fatal(terr)
	}
	raw, _ := os.ReadFile(ticketPath)
	raw[len(raw)-1] ^= 0xff
	_ = os.WriteFile(ticketPath, raw, 0o600)
	if code := runRecover([]string{"--workspace", dir, "--repair-tail"}); code != 1 {
		t.Fatalf("corrupt escrow recover exit %d want 1", code)
	}
	// Audit query reads local meta.json and filters.
	meta := map[string]any{"action": "exec_launch", "decision": "ALLOW", "reason": "OK", "resource_id": 1, "amount_minor": 5, "sequence": 1}
	mb, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(railDir, "receipts", "meta.json"), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	recs := collectAuditRecords(dir)
	found := false
	for _, r := range recs {
		if r.Action == "exec_launch" && r.Decision == "ALLOW" && r.Reason == "OK" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit record missing: %+v", recs)
	}
	if code := runAudit([]string{"query", "--workspace", dir, "--decision", "ALLOW", "--reason", "OK"}); code != exitOK {
		t.Fatalf("audit query exit %d", code)
	}
	if code := runAudit([]string{"query", "--workspace", dir, "--decision", "DENY"}); code != exitOK {
		t.Fatalf("audit deny filter exit %d", code)
	}
	if code := runAudit([]string{"query", "--workspace", dir, "--decision", "BOGUS"}); code != exitUsage {
		t.Fatalf("audit invalid decision exit %d", code)
	}
}
