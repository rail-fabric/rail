// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rail/core"
)

type capturedWebhook struct {
	id        string
	timestamp string
	signature string
	body      []byte
}

type webhookSink struct {
	mu     sync.Mutex
	events []capturedWebhook
}

func (s *webhookSink) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		s.mu.Lock()
		s.events = append(s.events, capturedWebhook{
			id: r.Header.Get(core.WebhookHeaderID), timestamp: r.Header.Get(core.WebhookHeaderTimestamp),
			signature: r.Header.Get(core.WebhookHeaderSignature), body: body,
		})
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

func (s *webhookSink) snapshot() []capturedWebhook {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]capturedWebhook(nil), s.events...)
}

func (s *webhookSink) waitFor(t *testing.T, eventType string, timeout time.Duration) capturedWebhook {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ev := range s.snapshot() {
			var payload struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(ev.body, &payload) == nil && payload.Type == eventType {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("webhook %s not received; events=%d", eventType, len(s.snapshot()))
	return capturedWebhook{}
}

func TestPhase3WebhookDispatcherDeliveryAndSSRF(t *testing.T) {
	sink := &webhookSink{}
	srv := httptest.NewServer(sink.handler())
	defer srv.Close()
	secret := []byte("rail-webhook-test-secret-0123456789")
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	signer := ed25519.NewKeyFromSeed(seed)
	pub := signer.Public().(ed25519.PublicKey)
	disp, err := newWebhookDispatcher(srv.URL+"/hook", secret, signer)
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	defer disp.Close()
	disp.Enqueue(WebhookEventEscrowRequired, map[string]any{"escrow_id": "00112233445566778899aabbccddeeff"})
	ev := sink.waitFor(t, WebhookEventEscrowRequired, 3*time.Second)
	if len(ev.id) != 32 {
		t.Fatalf("webhook id %q", ev.id)
	}
	if verr := core.VerifyWebhookSignature(secret, pub, ev.timestamp, ev.body, ev.signature); verr != nil {
		t.Fatalf("signature verification failed: %v", verr)
	}
	// Tampered body must fail verification.
	if core.VerifyWebhookSignature(secret, pub, ev.timestamp, append(append([]byte(nil), ev.body...), ' '), ev.signature) == nil {
		t.Fatal("tampered webhook body verified")
	}

	// SSRF validation: non-loopback plain HTTP is rejected.
	for _, bad := range []string{
		"http://api.example.com/hook", "http://169.254.169.254/latest", "https://metadata.google.internal/x",
		"http://user:pass@127.0.0.1/hook", "ftp://127.0.0.1/hook", "http://127.0.0.1/hook?x=1",
	} {
		if _, e := newWebhookDispatcher(bad, secret, nil); e == nil {
			t.Fatalf("accepted unsafe webhook URL %s", bad)
		}
	}
	if _, e := newWebhookDispatcher("http://127.0.0.1:1/hook", nil, nil); e == nil {
		t.Fatal("accepted dispatcher without secret or signer")
	}

	// Bounded queue never blocks the hot path when the receiver is down.
	dead, e := newWebhookDispatcher("http://127.0.0.1:1/hook", secret, nil)
	if e != nil {
		t.Fatalf("dead dispatcher: %v", e)
	}
	start := time.Now()
	for i := 0; i < webhookQueueSize*4; i++ {
		dead.Enqueue(WebhookEventDeny, map[string]any{"i": i})
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("enqueue blocked hot path: %v", time.Since(start))
	}
	if dead.dropped.Load() == 0 {
		t.Fatal("bounded queue did not drop overflow events")
	}
	dead.Close()
}

func TestPhase3CLIEscrowCircuitLease(t *testing.T) {
	dir := t.TempDir()
	var rd [32]byte
	var idem [16]byte
	for i := range rd {
		rd[i] = byte(i + 1)
	}
	for i := range idem {
		idem[i] = byte(i + 2)
	}
	ticket := core.EscrowTicket{
		EscrowID: core.EscrowTicketID(rd, idem), RequestDigest: hex.EncodeToString(rd[:]),
		IdempotencyKey: hex.EncodeToString(idem[:]), WorkloadID: hex.EncodeToString(make([]byte, 16)),
		Scope: hex.EncodeToString(make([]byte, 16)), ResourceID: 1, AmountMinor: 100,
		AutoReleaseAfterMs: 100, ReleaseAtUnixMs: uint64(time.Now().Add(time.Hour).UnixMilli()),
	}
	if _, err := core.CreateEscrowTicket(escrowTicketPath(dir), ticket); err != nil {
		t.Fatal(err)
	}
	if code := runEscrow([]string{"list", "--workspace", dir}); code != exitOK {
		t.Fatalf("escrow list exit %d", code)
	}
	if code := runEscrow([]string{"poll", ticket.EscrowID, "--workspace", dir}); code != exitOK {
		t.Fatalf("escrow poll exit %d", code)
	}
	if code := runEscrow([]string{"veto", ticket.EscrowID, "--reason", "operator veto", "--workspace", dir}); code != exitOK {
		t.Fatalf("escrow veto exit %d", code)
	}
	got, err := core.GetEscrowTicket(escrowTicketPath(dir), ticket.EscrowID)
	if err != nil || got.Status != core.EscrowStatusVetoed {
		t.Fatalf("veto state: %v %+v", err, got)
	}
	// Circuit status on missing state is OK; reset writes control request.
	if code := runCircuit([]string{"status", "--workspace", dir}); code != exitOK {
		t.Fatalf("circuit status exit %d", code)
	}
	if code := runCircuit([]string{"reset", "--lease", strings.Repeat("a", 32), "--workspace", dir}); code != exitOK {
		t.Fatalf("circuit reset exit %d", code)
	}
	if _, err := os.Stat(circuitControlPath(dir)); err != nil {
		t.Fatalf("control file missing: %v", err)
	}
	// Lease delegation CLI and attenuation.
	if code := runLease([]string{"delegate", "--parent", "root", "--spend-limit", "1000", "--ttl", "30s", "--scope", "/v1/*", "--method", "POST", "--workspace", dir}); code != exitOK {
		t.Fatalf("lease delegate exit %d", code)
	}
	leases, err := core.ListDelegationLeases(delegationStorePath(dir))
	if err != nil || len(leases) != 1 || leases[0].RemainingBudgetMicros != 1000 {
		t.Fatalf("leases: %v %+v", err, leases)
	}
	rootID := leases[0].LeaseID
	if code := runLease([]string{"delegate", "--parent", rootID, "--spend-limit", "2000", "--ttl", "10s", "--workspace", dir}); code != exitVerify {
		t.Fatalf("over-budget delegate exit %d want %d", code, exitVerify)
	}
	if code := runLease([]string{"delegate", "--parent", rootID, "--spend-limit", "500", "--ttl", "10s", "--scope", "/v2/x", "--workspace", dir}); code != exitVerify {
		t.Fatalf("over-scope delegate exit %d want %d", code, exitVerify)
	}
	if code := runLease([]string{"delegate", "--parent", rootID, "--spend-limit", "500", "--ttl", "10s", "--scope", "/v1/a", "--method", "POST", "--workspace", dir}); code != exitOK {
		t.Fatalf("valid child delegate exit %d", code)
	}
	if code := runLease([]string{"revoke", rootID, "--workspace", dir}); code != exitOK {
		t.Fatalf("lease revoke exit %d", code)
	}
	leases, _ = core.ListDelegationLeases(delegationStorePath(dir))
	for _, l := range leases {
		if l.Status != core.DelegationStatusRevoked {
			t.Fatalf("lease not revoked after cascade: %+v", l)
		}
	}
}

func TestPhase3ServeEscrowAutoReleaseVetoAndWebhook(t *testing.T) {
	sink := &webhookSink{}
	srv := httptest.NewServer(sink.handler())
	defer srv.Close()
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	// Extended policy: require escrow with 100ms auto release.
	policy := strings.Replace(initStarterTOML, "require_escrow = false", "require_escrow = true\nauto_release_after_ms = 100", 1)
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := []byte("serve-webhook-secret-0123456789abcdef")
	if err := os.WriteFile(filepath.Join(dir, "webhook.secret"), []byte(hex.EncodeToString(secret)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.WebhookURL = srv.URL + "/events"
	cfg.WebhookSecretFile = "webhook.secret"
	rt, _, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:0"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()

	status, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"e1"`, "echo", `{"query":"hold"}`, "idem-escrow-0001")
	if status != http.StatusOK {
		t.Fatalf("mcp status %d: %s", status, rawText)
	}
	if decoded == nil || decoded["error"] == nil {
		t.Fatalf("escrow request not denied pending: %s", rawText)
	}
	errObj := decoded["error"].(map[string]any)
	if errObj["data"] != core.ErrEscrowPending {
		t.Fatalf("error data %v want %s: %s", errObj["data"], core.ErrEscrowPending, rawText)
	}
	tickets, lerr := core.ListEscrowTickets(rt.ticketPath)
	if lerr != nil || len(tickets) != 1 {
		t.Fatalf("tickets: %v %+v", lerr, tickets)
	}
	ticketID := tickets[0].EscrowID
	if tickets[0].Status != core.EscrowStatusPending {
		t.Fatalf("ticket not pending: %+v", tickets[0])
	}
	// ESCROW_REQUIRED webhook emitted.
	ev := sink.waitFor(t, WebhookEventEscrowRequired, 3*time.Second)
	if verr := core.VerifyWebhookSignature(secret, nil, ev.timestamp, ev.body, ev.signature); verr != nil {
		t.Fatalf("ESCROW_REQUIRED signature: %v", verr)
	}
	// Wait for automatic release.
	deadline := time.Now().Add(5 * time.Second)
	var released *core.EscrowTicket
	for time.Now().Before(deadline) {
		tk, gerr := core.GetEscrowTicket(rt.ticketPath, ticketID)
		if gerr == nil && tk.Status == core.EscrowStatusAutoReleased {
			released = tk
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if released == nil {
		cur, _ := core.GetEscrowTicket(rt.ticketPath, ticketID)
		t.Fatalf("ticket not auto released: %+v", cur)
	}
	if released.Decision != "ALLOW" || released.EscrowResolution != "AUTO_RELEASED" || released.ReceiptSeq == 0 {
		t.Fatalf("released ticket fields: %+v", released)
	}
	receipt, rerr := os.ReadFile(released.ReceiptFile)
	if rerr != nil {
		t.Fatalf("receipt file: %v", rerr)
	}
	logPub := rt.logPriv.Public().(ed25519.PublicKey)
	stmt, _, verr := core.VerifyClearingReceiptWithMode(receipt, logPub, nil, core.DefaultSuitePolicy(), true)
	if verr != nil {
		t.Fatalf("auto-release receipt verify: %v", verr)
	}
	if stmt.ExtDecision != "ALLOW" || stmt.ExtEscrowResolution != "AUTO_RELEASED" {
		t.Fatalf("receipt extension: %+v", stmt)
	}
	ev2 := sink.waitFor(t, WebhookEventEscrowAutoReleased, 3*time.Second)
	if verr := core.VerifyWebhookSignature(secret, nil, ev2.timestamp, ev2.body, ev2.signature); verr != nil {
		t.Fatalf("ESCROW_AUTO_RELEASED signature: %v", verr)
	}

	// Veto path: second request creates a ticket, veto blocks release.
	_, decoded2, rawText2 := serveMCPRequest(t, client, ts.URL, `"e2"`, "echo", `{"query":"hold2"}`, "idem-escrow-0002")
	if decoded2 == nil || decoded2["error"] == nil || decoded2["error"].(map[string]any)["data"] != core.ErrEscrowPending {
		t.Fatalf("second escrow request: %s", rawText2)
	}
	tickets, _ = core.ListEscrowTickets(rt.ticketPath)
	var secondID string
	for _, tk := range tickets {
		if tk.EscrowID != ticketID {
			secondID = tk.EscrowID
		}
	}
	if secondID == "" {
		t.Fatalf("second ticket missing: %+v", tickets)
	}
	if code := runEscrow([]string{"veto", secondID, "--reason", "human veto", "--workspace", dir}); code != exitOK {
		t.Fatalf("veto exit %d", code)
	}
	ev3 := sink.waitFor(t, WebhookEventEscrowVetoed, 3*time.Second)
	if verr := core.VerifyWebhookSignature(secret, nil, ev3.timestamp, ev3.body, ev3.signature); verr != nil {
		t.Fatalf("ESCROW_VETOED signature: %v", verr)
	}
	time.Sleep(250 * time.Millisecond)
	vetoed, _ := core.GetEscrowTicket(rt.ticketPath, secondID)
	if vetoed.Status != core.EscrowStatusVetoed || vetoed.Decision != "DENY" {
		t.Fatalf("vetoed ticket changed: %+v", vetoed)
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".rail", "escrow-receipts", secondID+".receipt")); statErr == nil {
		t.Fatal("vetoed ticket produced a receipt")
	}
}

func TestPhase3ServeVelocityTripResetAndDelegateIPC(t *testing.T) {
	sink := &webhookSink{}
	srv := httptest.NewServer(sink.handler())
	defer srv.Close()
	dir, cfg := serveTestWorkspace(t, "127.0.0.1:0")
	policy := strings.Replace(initStarterTOML, "rate_limit = 100", "rate_limit = 100\nmax_calls_per_window = 2\nwindow_ms = 1000", 1)
	if err := os.WriteFile(filepath.Join(dir, "rail.toml"), []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := []byte("serve-webhook-secret-0123456789abcdef")
	if err := os.WriteFile(filepath.Join(dir, "webhook.secret"), []byte(hex.EncodeToString(secret)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.WebhookURL = srv.URL + "/events"
	cfg.WebhookSecretFile = "webhook.secret"
	rt, _, _ := serveTestRuntime(t, cfg, dir)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:0"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()
	for i := 0; i < 2; i++ {
		_, decoded, rawText := serveMCPRequest(t, client, ts.URL, fmt.Sprintf(`%q`, fmt.Sprintf("v%d", i)), "echo", `{"query":"ok"}`, fmt.Sprintf("idem-velocity-%04d", i))
		if decoded == nil || decoded["error"] != nil {
			t.Fatalf("call %d denied unexpectedly: %s", i, rawText)
		}
	}
	_, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"v2"`, "echo", `{"query":"trip"}`, "idem-velocity-0002")
	if decoded == nil || decoded["error"] == nil {
		t.Fatalf("third call not tripped: %s", rawText)
	}
	if decoded["error"].(map[string]any)["data"] != core.ErrVelocityTripped {
		t.Fatalf("third call error: %s", rawText)
	}
	ev := sink.waitFor(t, WebhookEventVelocityTripped, 3*time.Second)
	if verr := core.VerifyWebhookSignature(secret, nil, ev.timestamp, ev.body, ev.signature); verr != nil {
		t.Fatalf("VELOCITY_TRIPPED signature: %v", verr)
	}
	// CLI circuit status reads persisted state (persisted on trip).
	entries, serr := core.ReadAuthorityCircuitStatus(filepath.Join(dir, ".rail", "receipts", "serve-auth.state"))
	if serr != nil || len(entries) == 0 {
		t.Fatalf("persisted circuit status: %v %+v", serr, entries)
	}
	// Reset via CLI control file; worker applies reset.
	if code := runCircuit([]string{"reset", "--lease", hex.EncodeToString(rt.workloadID[:]), "--workspace", dir}); code != exitOK {
		t.Fatalf("circuit reset exit %d", code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(rt.auth.CircuitStatus()) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(rt.auth.CircuitStatus()) != 0 {
		t.Fatalf("circuit not reset: %+v", rt.auth.CircuitStatus())
	}
	_, decoded, rawText = serveMCPRequest(t, client, ts.URL, `"v3"`, "echo", `{"query":"after"}`, "idem-velocity-0003")
	if decoded == nil || decoded["error"] != nil {
		t.Fatalf("post-reset call denied: %s", rawText)
	}

	// Local custodian IPC delegation endpoint.
	body := bytes.NewBufferString(`{"parent_lease_id":"root","spend_limit_micros":1000,"ttl_ms":30000,"scopes":["/v1/*"],"methods":["POST"]}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/rail/ipc/delegate", body)
	req.Header.Set("Content-Type", "application/json")
	resp, derr := client.Do(req)
	if derr != nil {
		t.Fatal(derr)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delegate IPC status %d: %s", resp.StatusCode, raw)
	}
	var lease core.DelegationLease
	if jerr := json.Unmarshal(raw, &lease); jerr != nil || len(lease.LeaseID) != 32 {
		t.Fatalf("delegate IPC response: %v %s", jerr, raw)
	}
	if lease.DelegationDepth != 0 || lease.SpendLimitMicros != 1000 {
		t.Fatalf("delegate IPC lease: %+v", lease)
	}
	lev := sink.waitFor(t, WebhookEventLeaseDelegated, 3*time.Second)
	if verr := core.VerifyWebhookSignature(secret, nil, lev.timestamp, lev.body, lev.signature); verr != nil {
		t.Fatalf("LEASE_DELEGATED signature: %v", verr)
	}
	// Non-loopback caller is rejected.
	nreq := httptest.NewRequest(http.MethodPost, "/rail/ipc/delegate", strings.NewReader(`{}`))
	nreq.RemoteAddr = "192.0.2.10:1234"
	nrec := httptest.NewRecorder()
	handler.ServeHTTP(nrec, nreq)
	if nrec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback delegate IPC status %d", nrec.Code)
	}
}

func TestPhase3ReceiptExtensionDelegationMetadata(t *testing.T) {
	// Clearing receipt statement extension carries lease delegation metadata.
	stmt := &core.ClearingStatement{
		Version: core.ClearingStatementVersion, ResourceID: 1, Method: core.EgressMethodPOST, Scheme: 1,
		Host: "api.example.com", Port: 443, Path: "/v1/x",
		HeadersDigest: sha256.Sum256([]byte("h")), ContentDigest: sha256.Sum256([]byte("b")),
		BodyLen: 1, ActionDigest: sha256.Sum256([]byte("a")), PolicyHash: sha256.Sum256([]byte("p")),
		WorkloadID: [16]byte{1}, IdempotencyKey: [16]byte{2}, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		AttestationMeasurement: sha256.Sum256([]byte("m")), AttestationResultDigest: sha256.Sum256([]byte("r")),
		CredentialHeader: "authorization", RequestDigest: sha256.Sum256([]byte("q")),
		RequestBindingDigest: sha256.Sum256([]byte("rb")), IssuedAtMs: 1000, ExpMs: 2000,
		ExtParentLeaseID: strings.Repeat("a", 32), ExtDelegationDepth: 2,
	}
	raw, err := core.EncodeClearingStatementAlloc(stmt)
	if err != nil {
		t.Fatal(err)
	}
	dec, derr := core.DecodeClearingStatement(raw)
	if derr != nil {
		t.Fatal(derr)
	}
	if dec.ExtParentLeaseID != strings.Repeat("a", 32) || dec.ExtDelegationDepth != 2 {
		t.Fatalf("delegation metadata: %+v", dec)
	}
}
