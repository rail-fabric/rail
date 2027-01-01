// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rail/core/policyfile"
)

func TestDesktopNotifyCommandsAcrossOSes(t *testing.T) {
	darwinCmd, darwinArgs, ok := buildNotifyCommand("darwin", "Rail", "escrow 123")
	if !ok || darwinCmd != "osascript" || len(darwinArgs) != 2 || !strings.Contains(darwinArgs[1], "display notification") {
		t.Fatalf("darwin command: %q %v", darwinCmd, darwinArgs)
	}
	linuxCmd, linuxArgs, ok := buildNotifyCommand("linux", "Rail", "escrow 123")
	if !ok || linuxCmd != "notify-send" || len(linuxArgs) != 2 || linuxArgs[1] != "escrow 123" {
		t.Fatalf("linux command: %q %v", linuxCmd, linuxArgs)
	}
	winCmd, winArgs, ok := buildNotifyCommand("windows", "Rail", "escrow '123'")
	if !ok || winCmd != "powershell" || len(winArgs) < 2 || !strings.Contains(strings.Join(winArgs, " "), "NotifyIcon") || !strings.Contains(strings.Join(winArgs, " "), "''123''") {
		t.Fatalf("windows command: %q %v", winCmd, winArgs)
	}
	if _, _, ok := buildNotifyCommand("plan9", "Rail", "x"); ok {
		t.Fatal("unknown OS accepted")
	}

	oldRunner, oldLook, oldEnv := notifyRunner, notifyLookPath, notifyGetenv
	defer func() { notifyRunner, notifyLookPath, notifyGetenv = oldRunner, oldLook, oldEnv }()
	var mu sync.Mutex
	var calls [][]string
	notifyRunner = func(name string, args ...string) error {
		mu.Lock()
		calls = append(calls, append([]string{name}, args...))
		mu.Unlock()
		return nil
	}
	notifyLookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	notifyGetenv = func(k string) string {
		switch k {
		case "DISPLAY":
			return ":0"
		case "WAYLAND_DISPLAY":
			return ""
		}
		return ""
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if !runDesktopNotify(goos, "Rail", "escrow") {
			t.Fatalf("runDesktopNotify(%s) returned false", goos)
		}
	}
	mu.Lock()
	if len(calls) != 3 {
		t.Fatalf("runner calls = %d, want 3", len(calls))
	}
	if calls[0][0] != "osascript" || calls[1][0] != "notify-send" || calls[2][0] != "powershell" {
		t.Fatalf("unexpected runner commands: %v", calls)
	}
	mu.Unlock()
	// Headless CI must be a graceful no-op.
	notifyGetenv = func(k string) string {
		if k == "CI" {
			return "true"
		}
		return ""
	}
	if runDesktopNotify("darwin", "Rail", "escrow") {
		t.Fatal("CI notification was not a no-op")
	}
	// Linux without display server is a graceful no-op.
	notifyGetenv = func(string) string { return "" }
	if runDesktopNotify("linux", "Rail", "escrow") {
		t.Fatal("headless linux notification was not a no-op")
	}
	// Missing notify-send binary is a graceful no-op.
	notifyGetenv = func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	notifyLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	if runDesktopNotify("linux", "Rail", "escrow") {
		t.Fatal("missing notify-send was not a no-op")
	}
}

func setupApprovalWorkspace(t *testing.T) (string, *workspaceConfig, ed25519.PublicKey) {
	t.Helper()
	isolateOperatorApprovalKey(t)
	ws := t.TempDir()
	code, stdout, stderr := captureRun(t, "init", "--dir", ws, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	cfg, cerr := loadWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"))
	if cerr != nil {
		t.Fatal(cerr)
	}
	priv, _, kerr := ensureHexKey(filepath.Join(ws, ".rail", "attest.key"))
	if kerr != nil {
		t.Fatal(kerr)
	}
	return ws, cfg, priv.Public().(ed25519.PublicKey)
}

func TestApprovalWebhookFormatsSignatureAndSSRF(t *testing.T) {
	ws, cfg, attestPub := setupApprovalWorkspace(t)
	var mu sync.Mutex
	type delivery struct {
		body []byte
		hdr  http.Header
	}
	var got []delivery
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, delivery{body: body, hdr: r.Header.Clone()})
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()
	ev := approvalWebhookEvent{
		Event: WebhookEventEscrowRequired, WorkspaceID: cfg.WorkspaceID, EscrowID: strings.Repeat("ab", 16),
		RequestHash: strings.Repeat("cd", 32), ResourceID: 1, AmountMinor: 600,
		ExpiresAt: time.Now().Unix() + 600, ApproveURI: "rail://approve?v=1&ws=" + cfg.WorkspaceID,
		Timestamp: time.Now().Unix(),
	}
	srvURL, uerr := url.Parse(srv.URL)
	if uerr != nil {
		t.Fatal(uerr)
	}
	// Trust the httptest server certificate explicitly via RootCAs; TLS
	// verification is never disabled.
	srvRoots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if srvRoots == nil {
		t.Fatal("httptest server client has no RootCAs")
	}
	trustedClient := newApprovalWebhookClient(srvURL, true, srvRoots)
	for _, format := range []string{"generic", "slack", "discord", "ntfy"} {
		ap := policyfile.ApprovalsConfig{WebhookURL: srv.URL, WebhookFormat: format}
		// Default (no --allow-local-webhook) must refuse loopback before any dial.
		before := len(got)
		if werr := sendApprovalWebhook(ws, cfg, ap, ev, false, nil); werr == nil {
			t.Fatalf("format %s: loopback webhook allowed without opt-in", format)
		}
		mu.Lock()
		if len(got) != before {
			mu.Unlock()
			t.Fatalf("format %s: blocked webhook still reached server", format)
		}
		mu.Unlock()
		// Local opt-in without an explicit CA must still reject the
		// self-signed certificate instead of skipping verification.
		if werr := sendApprovalWebhook(ws, cfg, ap, ev, true, nil); werr == nil {
			t.Fatalf("format %s: self-signed webhook accepted without explicit CA", format)
		}
		if werr := sendApprovalWebhook(ws, cfg, ap, ev, true, trustedClient); werr != nil {
			t.Fatalf("format %s local delivery: %v", format, werr)
		}
		mu.Lock()
		if len(got) != before+1 {
			mu.Unlock()
			t.Fatalf("format %s: expected delivery", format)
		}
		d := got[len(got)-1]
		mu.Unlock()
		sigHex := d.hdr.Get(approvalWebhookHeaderSig)
		if !verifyApprovalWebhookSignature(attestPub, d.body, sigHex) {
			t.Fatalf("format %s: X-Rail-Signature-Ed25519 invalid: %q", format, sigHex)
		}
		if d.hdr.Get(approvalWebhookHeaderEvent) != WebhookEventEscrowRequired || d.hdr.Get(approvalWebhookHeaderTimestamp) == "" {
			t.Fatalf("format %s: missing event/timestamp headers: %v", format, d.hdr)
		}
		bodyStr := string(d.body)
		switch format {
		case "generic":
			var parsed approvalWebhookEvent
			if err := json.Unmarshal(d.body, &parsed); err != nil || parsed.Event != WebhookEventEscrowRequired || parsed.EscrowID != ev.EscrowID {
				t.Fatalf("generic payload invalid: %v %s", err, bodyStr)
			}
		case "slack":
			if !strings.Contains(bodyStr, `"text"`) || !strings.Contains(bodyStr, "Rail escrow approval required") {
				t.Fatalf("slack payload invalid: %s", bodyStr)
			}
		case "discord":
			if !strings.Contains(bodyStr, `"content"`) || !strings.Contains(bodyStr, "Rail escrow approval required") {
				t.Fatalf("discord payload invalid: %s", bodyStr)
			}
		case "ntfy":
			if !strings.HasPrefix(d.hdr.Get("Content-Type"), "text/plain") || !strings.Contains(bodyStr, ev.ApproveURI) {
				t.Fatalf("ntfy payload invalid: %s %q", d.hdr.Get("Content-Type"), bodyStr)
			}
		}
	}
	// Plain HTTP remote/loopback must require the local opt-in.
	if _, err := validateApprovalWebhookURL("http://127.0.0.1:8080/hook", false); err == nil {
		t.Fatal("plain http loopback accepted without opt-in")
	}
	if _, err := validateApprovalWebhookURL("http://127.0.0.1:8080/hook", true); err != nil {
		t.Fatalf("plain http loopback rejected with opt-in: %v", err)
	}
	// TLS 1.2-only server must fail against the TLS 1.3 sender.
	srv12 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv12.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv12.StartTLS()
	defer srv12.Close()
	ap12 := policyfile.ApprovalsConfig{WebhookURL: srv12.URL, WebhookFormat: "generic"}
	if werr := sendApprovalWebhook(ws, cfg, ap12, ev, true, nil); werr == nil {
		t.Fatal("TLS 1.2-only webhook accepted")
	}
}

func TestApprovalsTOMLConfigAndExecWebhookIntegration(t *testing.T) {
	ws, cfg, _ := setupApprovalWorkspace(t)
	compileHash := func() string {
		code, stdout, stderr := captureRun(t, "policy", "compile", "--file", filepath.Join(ws, "rail.toml"), "--json")
		if code != exitOK {
			t.Fatalf("policy compile exit %d: %s %s", code, stdout, stderr)
		}
		var out struct {
			PolicyHash string `json:"policy_hash"`
		}
		_ = json.Unmarshal([]byte(stdout), &out)
		return out.PolicyHash
	}
	beforeHash := compileHash()
	var mu sync.Mutex
	hits := 0
	var lastSig string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		lastSig = r.Header.Get(approvalWebhookHeaderSig)
		mu.Unlock()
		_ = body
		w.WriteHeader(200)
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(ws, "webhook-ca.pem"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	extra := "\n[approvals]\nqr = true\ndesktop_notify = false\n\n[approvals.webhook]\nurl = \"" + srv.URL + "\"\nformat = \"generic\"\nca_cert = \"webhook-ca.pem\"\n"
	rawToml, err := os.ReadFile(filepath.Join(ws, "rail.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "rail.toml"), append(rawToml, []byte(extra)...), 0o644); err != nil {
		t.Fatal(err)
	}
	// Approvals metadata must not change the compiled policy hash.
	if afterHash := compileHash(); afterHash != beforeHash || len(afterHash) != 64 {
		t.Fatalf("policy hash changed after approvals metadata: %s vs %s", beforeHash, afterHash)
	}
	// Verify parser rejects unknown approvals keys.
	if res := policyfile.CompileTOML(append(rawToml, []byte("\n[approvals]\nunknown = true\n")...)); len(res.Diagnostics) == 0 {
		t.Fatal("unknown approvals key accepted")
	}
	// Exec hitting ESCROW_REQUIRED dispatches the signed webhook and prints QR.
	code, stdout, stderr := captureRun(t, "exec", "--workspace", ws, "--allow-local-webhook", "--amount", "600", "--", "echo", "held")
	if code != exitVerify {
		t.Fatalf("exec escrow exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "rail://approve?v=1&ws=") || !strings.Contains(stderr, "▀") {
		t.Fatalf("exec escrow stderr missing QR/URI: %q", stderr)
	}
	mu.Lock()
	if hits != 1 {
		mu.Unlock()
		t.Fatalf("webhook hits = %d, want 1", hits)
	}
	if lastSig == "" {
		mu.Unlock()
		t.Fatal("webhook signature header missing")
	}
	mu.Unlock()
	// Without --allow-local-webhook the loopback webhook is blocked.
	hits = 0
	code, _, stderr = captureRun(t, "exec", "--workspace", ws, "--amount", "600", "--", "echo", "held2")
	if code != exitVerify {
		t.Fatalf("exec escrow2 exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "APPROVAL_WEBHOOK_BLOCKED") {
		t.Fatalf("expected blocked webhook warning: %q", stderr)
	}
	mu.Lock()
	if hits != 0 {
		mu.Unlock()
		t.Fatalf("blocked webhook reached server: %d", hits)
	}
	mu.Unlock()
	_ = cfg
}

func TestWebhookSignerAndBodyHelpers(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = priv
	ev := approvalWebhookEvent{Event: WebhookEventEscrowRequired, EscrowID: strings.Repeat("aa", 16), ApproveURI: "rail://approve?v=1"}
	for _, f := range []string{"", "generic", "slack", "discord", "ntfy"} {
		body, ct, berr := buildApprovalWebhookBody(f, &ev)
		if berr != nil || len(body) == 0 || ct == "" {
			t.Fatalf("format %q: %v %q %q", f, berr, body, ct)
		}
	}
	if _, _, berr := buildApprovalWebhookBody("pagerduty", &ev); berr == nil {
		t.Fatal("unsupported format accepted")
	}
	pub, _, gerr := ed25519.GenerateKey(rand.Reader)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if verifyApprovalWebhookSignature(pub, []byte("x"), hex.EncodeToString(make([]byte, 64))) {
		t.Fatal("invalid signature verified")
	}
	if verifyApprovalWebhookSignature(pub, []byte("x"), "not-hex") {
		t.Fatal("malformed signature verified")
	}
}
