// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"rail/core"
	"rail/core/policyfile"
)

const (
	approvalWebhookHeaderSig       = "X-Rail-Signature-Ed25519"
	approvalWebhookHeaderTimestamp = "X-Rail-Timestamp"
	approvalWebhookHeaderEvent     = "X-Rail-Event"
	approvalWebhookTimeout         = 3 * time.Second
)

type approvalWebhookEvent struct {
	Event       string `json:"event"`
	WorkspaceID string `json:"workspace_id"`
	EscrowID    string `json:"escrow_id"`
	RequestHash string `json:"request_hash"`
	ResourceID  uint64 `json:"resource_id"`
	AmountMinor int64  `json:"amount_minor"`
	ExpiresAt   int64  `json:"expires_at"`
	ApproveURI  string `json:"approve_uri"`
	Message     string `json:"message"`
	Timestamp   int64  `json:"timestamp"`
}

// loadApprovalsConfig is defined in workspace.go via loadPolicyMeta.

func approvalWebhookMessage(ev *approvalWebhookEvent) string {
	return fmt.Sprintf("Rail escrow approval required: escrow=%s resource=%d amount=%d approve=%s",
		ev.EscrowID, ev.ResourceID, ev.AmountMinor, ev.ApproveURI)
}

func buildApprovalWebhookBody(format string, ev *approvalWebhookEvent) ([]byte, string, *core.Error) {
	ev.Message = approvalWebhookMessage(ev)
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "generic":
		raw, err := json.Marshal(ev)
		if err != nil {
			return nil, "", errOf(core.ErrWebhookInvalid, "webhook payload encode failed")
		}
		return raw, "application/json", nil
	case "slack":
		raw, err := json.Marshal(map[string]any{"text": ev.Message, "rail": ev})
		if err != nil {
			return nil, "", errOf(core.ErrWebhookInvalid, "webhook payload encode failed")
		}
		return raw, "application/json", nil
	case "discord":
		raw, err := json.Marshal(map[string]any{"content": ev.Message, "rail": ev})
		if err != nil {
			return nil, "", errOf(core.ErrWebhookInvalid, "webhook payload encode failed")
		}
		return raw, "application/json", nil
	case "ntfy":
		return []byte(ev.Message), "text/plain; charset=utf-8", nil
	default:
		return nil, "", errOf(core.ErrWebhookInvalid, "webhook format unsupported")
	}
}

func approvalWebhookAddrAllowed(addr netip.Addr, allowLocal bool) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return allowLocal
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return allowLocal
	}
	return addr.IsGlobalUnicast()
}

func validateApprovalWebhookURL(raw string, allowLocal bool) (*url.URL, *core.Error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || u.User != nil {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook url invalid")
	}
	if len(raw) > 2048 || u.Fragment != "" {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook url invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook host denied")
	}
	switch scheme {
	case "https":
	case "http":
		if !allowLocal || !isLoopbackHost(host) {
			return nil, errOf(core.ErrWebhookInvalid, "approval webhook requires https")
		}
	default:
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook scheme invalid")
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		if !approvalWebhookAddrAllowed(ip, allowLocal) {
			return nil, errOf(core.ErrWebhookInvalid, "approval webhook host denied")
		}
	}
	return u, nil
}

// approvalWebhookCACertPath resolves an optional explicit CA bundle for
// outbound approval webhooks. Order: [approvals.webhook] ca_cert, workspace
// webhook_ca_cert, workspace tls_ca_file. An empty path means the system trust
// store is used with full certificate verification.
func approvalWebhookCACertPath(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig) string {
	if p := strings.TrimSpace(ap.WebhookCACert); p != "" {
		return resolvePath(baseDir, p)
	}
	if cfg != nil {
		if p := strings.TrimSpace(cfg.WebhookCACert); p != "" {
			return resolvePath(baseDir, p)
		}
		if p := strings.TrimSpace(cfg.TLSCAFile); p != "" {
			return resolvePath(baseDir, p)
		}
	}
	return ""
}

// approvalWebhookRootCAs loads the optional explicit CA bundle. TLS
// verification is never disabled; an unreadable or malformed bundle fails
// closed instead of falling back to the system roots.
func approvalWebhookRootCAs(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig) (*x509.CertPool, *core.Error) {
	p := approvalWebhookCACertPath(baseDir, cfg, ap)
	if p == "" {
		return nil, nil
	}
	pemBytes, rerr := readLimited(p, 1<<20)
	if rerr != nil {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook CA certificate unreadable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook CA certificate invalid")
	}
	return pool, nil
}

func newApprovalWebhookClient(_ *url.URL, allowLocal bool, roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	transport := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 2 * time.Second,
		TLSClientConfig:     tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			hostOnly, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			if ip, perr := netip.ParseAddr(hostOnly); perr == nil {
				if !approvalWebhookAddrAllowed(ip, allowLocal) {
					return nil, fmt.Errorf("approval webhook address denied")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, lerr := net.DefaultResolver.LookupIPAddr(ctx, hostOnly)
			if lerr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("approval webhook resolve failed")
			}
			var chosen netip.Addr
			for _, ip := range ips {
				a, ok := netip.AddrFromSlice(ip.IP)
				if !ok || !approvalWebhookAddrAllowed(a, allowLocal) {
					return nil, fmt.Errorf("approval webhook address denied")
				}
				if !chosen.IsValid() {
					chosen = a.Unmap()
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   approvalWebhookTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func loadApprovalWebhookSigner(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig) (ed25519.PrivateKey, *core.Error) {
	keyFile := strings.TrimSpace(ap.WebhookSigningKeyFile)
	if keyFile == "" && cfg != nil {
		keyFile = strings.TrimSpace(cfg.WebhookSigningKeyFile)
	}
	if keyFile != "" {
		return loadWebhookSigner(resolvePath(baseDir, keyFile))
	}
	attestPath := ".rail/attest.key"
	if cfg != nil && strings.TrimSpace(cfg.AttestKeyFile) != "" {
		attestPath = cfg.AttestKeyFile
	}
	priv, _, kerr := ensureHexKey(resolvePath(baseDir, attestPath))
	if kerr != nil {
		return nil, errOf(core.ErrWebhookInvalid, "approval webhook signing key unavailable")
	}
	return priv, nil
}

// sendApprovalWebhook performs one signed HTTPS POST (TLS 1.3, public-IP SSRF
// filter) for an ESCROW_REQUIRED event. It is bounded by approvalWebhookTimeout
// and returns an error without leaking secrets.
func sendApprovalWebhook(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig, ev approvalWebhookEvent, allowLocal bool, clientOverride *http.Client) *core.Error {
	rawURL := strings.TrimSpace(ap.WebhookURL)
	if rawURL == "" {
		return nil
	}
	u, uerr := validateApprovalWebhookURL(rawURL, allowLocal)
	if uerr != nil {
		return uerr
	}
	priv, kerr := loadApprovalWebhookSigner(baseDir, cfg, ap)
	if kerr != nil {
		return kerr
	}
	body, contentType, berr := buildApprovalWebhookBody(ap.WebhookFormat, &ev)
	if berr != nil {
		return berr
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalWebhookTimeout)
	defer cancel()
	req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if rerr != nil {
		return errOf(core.ErrWebhookInvalid, "approval webhook request invalid")
	}
	sig := ed25519.Sign(priv, body)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(approvalWebhookHeaderSig, hex.EncodeToString(sig))
	req.Header.Set(approvalWebhookHeaderTimestamp, strconv.FormatInt(ev.Timestamp, 10))
	req.Header.Set(approvalWebhookHeaderEvent, ev.Event)
	if strings.EqualFold(ap.WebhookFormat, "ntfy") {
		req.Header.Set("Title", "Rail escrow approval required")
		req.Header.Set("Priority", "high")
	}
	client := clientOverride
	if client == nil {
		roots, rerr := approvalWebhookRootCAs(baseDir, cfg, ap)
		if rerr != nil {
			return rerr
		}
		client = newApprovalWebhookClient(u, allowLocal, roots)
	}
	resp, derr := client.Do(req)
	if derr != nil {
		return errOf(core.ErrWebhookInvalid, "approval webhook delivery failed")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errOf(core.ErrWebhookInvalid, "approval webhook rejected")
	}
	return nil
}

// verifyApprovalWebhookSignature verifies X-Rail-Signature-Ed25519 over body.
func verifyApprovalWebhookSignature(pub ed25519.PublicKey, body []byte, sigHex string) bool {
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, body, sig)
}

// emitEscrowNotifications builds the challenge, prints QR when enabled, sends
// the signed approval webhook, and dispatches a native desktop notification.
func emitEscrowNotifications(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig, escrowID string, requestHash [32]byte, resourceID uint64, amountMinor int64, allowLocalWebhook, notifyFlag bool, jsonOut bool) {
	ch, cerr := newApprovalChallenge(cfg.WorkspaceID, escrowID, requestHash, time.Now())
	if cerr != nil {
		return
	}
	ev := approvalWebhookEvent{
		Event: WebhookEventEscrowRequired, WorkspaceID: cfg.WorkspaceID, EscrowID: escrowID,
		RequestHash: ch.RequestHash, ResourceID: resourceID, AmountMinor: amountMinor,
		ExpiresAt: ch.ExpiresAt, ApproveURI: ch.URI(), Timestamp: time.Now().Unix(),
	}
	notify := notifyFlag || ap.DesktopNotify
	webhookEnabled := strings.TrimSpace(ap.WebhookURL) != ""
	if !jsonOut {
		if ap.QR {
			if terminal, _, qerr := approvalChallengeQR(ch.URI()); qerr == nil {
				fmt.Fprintln(os.Stderr, terminal)
				fmt.Fprintln(os.Stderr, ch.URI())
			}
		}
	}
	if webhookEnabled {
		if werr := sendApprovalWebhook(baseDir, cfg, ap, ev, allowLocalWebhook, nil); werr != nil {
			if !jsonOut {
				fmt.Fprintln(os.Stderr, "APPROVAL_WEBHOOK_BLOCKED: "+sanitizeTerminal(werr.Detail))
			}
		}
	}
	if notify {
		dispatchDesktopNotify(notifyGOOS, "Rail escrow approval required", approvalWebhookMessage(&ev))
	}
}

// asyncApprovalWebhook is used by long-running rail serve.
func asyncApprovalWebhook(baseDir string, cfg *workspaceConfig, ap policyfile.ApprovalsConfig, ev approvalWebhookEvent, allowLocal bool) {
	if strings.TrimSpace(ap.WebhookURL) == "" {
		return
	}
	go func() { _ = sendApprovalWebhook(baseDir, cfg, ap, ev, allowLocal, nil) }()
}
