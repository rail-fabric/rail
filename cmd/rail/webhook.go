// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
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
	"sync"
	"sync/atomic"
	"time"

	"rail/core"
)

// SPEC-026 signed outbound webhook dispatcher.
const (
	WebhookEventEscrowRequired      = "ESCROW_REQUIRED"
	WebhookEventEscrowAutoReleased  = "ESCROW_AUTO_RELEASED"
	WebhookEventEscrowVetoed        = "ESCROW_VETOED"
	WebhookEventVelocityTripped     = "VELOCITY_TRIPPED"
	WebhookEventLeaseDelegated      = "LEASE_DELEGATED"
	WebhookEventWitnessEquivocation = "WITNESS_EQUIVOCATION"
	WebhookEventDeny                = "DENY"
	WebhookEventEgressGuardBlocked  = "EGRESS_GUARD_BLOCKED"

	webhookQueueSize   = 256
	webhookMaxAttempts = 3
	webhookMaxBody     = 16384
)

type webhookJob struct {
	id        string
	eventType string
	timestamp string
	body      []byte
}

type webhookDispatcher struct {
	endpoint  *url.URL
	secret    []byte
	signer    ed25519.PrivateKey
	client    *http.Client
	queue     chan webhookJob
	stop      chan struct{}
	done      chan struct{}
	seq       atomic.Uint64
	dropped   atomic.Uint64
	delivered atomic.Uint64
	mu        sync.Mutex
	closed    bool
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

func validateWebhookURL(raw string) (*url.URL, *core.Error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || u.User != nil {
		return nil, errOf(core.ErrWebhookInvalid, "webhook url invalid")
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return nil, errOf(core.ErrWebhookInvalid, "webhook url must not carry query or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return nil, errOf(core.ErrWebhookInvalid, "webhook host denied")
	}
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackHost(host) {
			return nil, errOf(core.ErrWebhookInvalid, "webhook https required")
		}
	default:
		return nil, errOf(core.ErrWebhookInvalid, "webhook scheme invalid")
	}
	if len(raw) > 2048 {
		return nil, errOf(core.ErrWebhookInvalid, "webhook url too long")
	}
	return u, nil
}

func webhookAddrAllowed(addr netip.Addr, loopbackHost bool) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return loopbackHost
	}
	if loopbackHost {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

func newWebhookDispatcher(rawURL string, secret []byte, signer ed25519.PrivateKey) (*webhookDispatcher, *core.Error) {
	u, uerr := validateWebhookURL(rawURL)
	if uerr != nil {
		return nil, uerr
	}
	if len(secret) == 0 && len(signer) != ed25519.PrivateKeySize {
		return nil, errOf(core.ErrWebhookInvalid, "webhook requires secret or ed25519 signer")
	}
	if len(signer) > 0 && len(signer) != ed25519.PrivateKeySize {
		return nil, errOf(core.ErrWebhookInvalid, "webhook ed25519 signer")
	}
	host := strings.ToLower(u.Hostname())
	loopbackHost := isLoopbackHost(host)
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			hostOnly, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			if ip, perr := netip.ParseAddr(hostOnly); perr == nil {
				if !webhookAddrAllowed(ip, loopbackHost) {
					return nil, fmt.Errorf("webhook address denied")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, lerr := net.DefaultResolver.LookupIPAddr(ctx, hostOnly)
			if lerr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("webhook resolve failed")
			}
			// Every resolved address must be allowed before dialing.
			var chosen netip.Addr
			for _, ip := range ips {
				a, ok := netip.AddrFromSlice(ip.IP)
				if !ok {
					return nil, fmt.Errorf("webhook address invalid")
				}
				if !webhookAddrAllowed(a, loopbackHost) {
					return nil, fmt.Errorf("webhook address denied")
				}
				if !chosen.IsValid() {
					chosen = a.Unmap()
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
	}
	w := &webhookDispatcher{
		endpoint: u, secret: append([]byte(nil), secret...), signer: signer,
		client: &http.Client{
			Transport: transport,
			Timeout:   5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queue: make(chan webhookJob, webhookQueueSize),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	go w.run()
	return w, nil
}

// Depth returns the current bounded queue depth for telemetry.
func (w *webhookDispatcher) Depth() int {
	if w == nil {
		return 0
	}
	return len(w.queue)
}

func (w *webhookDispatcher) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.stop)
	}
	w.mu.Unlock()
	<-w.done
}

func (w *webhookDispatcher) run() {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			// Drain nothing; bounded queue never blocks shutdown.
			return
		case job := <-w.queue:
			w.deliver(job)
		}
	}
}

func (w *webhookDispatcher) deliver(job webhookJob) {
	for attempt := 0; attempt < webhookMaxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-w.stop:
				return
			case <-time.After(time.Duration(50<<uint(attempt-1)) * time.Millisecond):
			}
		}
		req, err := http.NewRequest(http.MethodPost, w.endpoint.String(), bytes.NewReader(job.body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(core.WebhookHeaderID, job.id)
		req.Header.Set(core.WebhookHeaderTimestamp, job.timestamp)
		req.Header.Set(core.WebhookHeaderSignature, core.BuildWebhookSignatureHeader(w.secret, w.signer, job.timestamp, job.body))
		resp, derr := w.client.Do(req)
		if derr != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			w.delivered.Add(1)
			return
		}
	}
}

// Enqueue never blocks the clearing hot path. When the bounded ring queue is
// full the event is dropped and counted.
func (w *webhookDispatcher) Enqueue(eventType string, data any) {
	if w == nil || w.endpoint == nil {
		return
	}
	if !validWebhookEventType(eventType) {
		return
	}
	ts := time.Now().UnixMilli()
	tsStr := strconv.FormatInt(ts, 10)
	seq := w.seq.Add(1)
	payload := map[string]any{
		"id":        "",
		"type":      eventType,
		"timestamp": ts,
		"data":      data,
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > webhookMaxBody {
		w.dropped.Add(1)
		return
	}
	h := sha256.New()
	h.Write([]byte("RAIL-WEBHOOK-ID-V1"))
	h.Write([]byte(eventType))
	h.Write([]byte(tsStr))
	var sb [8]byte
	for i := 0; i < 8; i++ {
		sb[i] = byte(seq >> (8 * (7 - i)))
	}
	h.Write(sb[:])
	var sum [32]byte
	h.Sum(sum[:0])
	id := hex.EncodeToString(sum[:16])
	payload["id"] = id
	body, err = json.Marshal(payload)
	if err != nil || len(body) > webhookMaxBody {
		w.dropped.Add(1)
		return
	}
	job := webhookJob{id: id, eventType: eventType, timestamp: tsStr, body: body}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	select {
	case w.queue <- job:
	default:
		w.dropped.Add(1)
	}
	w.mu.Unlock()
}

func validWebhookEventType(t string) bool {
	switch t {
	case WebhookEventEscrowRequired, WebhookEventEscrowAutoReleased, WebhookEventEscrowVetoed,
		WebhookEventVelocityTripped, WebhookEventLeaseDelegated, WebhookEventWitnessEquivocation, WebhookEventDeny,
		WebhookEventEgressGuardBlocked:
		return true
	}
	return false
}

func loadWebhookSecret(path string) ([]byte, *core.Error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errOf("IO_ERROR", "cannot read webhook secret file")
	}
	if len(data) > 4096 {
		return nil, errOf(core.ErrWebhookInvalid, "webhook secret too large")
	}
	trimmed := strings.TrimSpace(string(data))
	if decoded, derr := hex.DecodeString(trimmed); derr == nil && len(decoded) >= 16 {
		return decoded, nil
	}
	secret := []byte(trimmed)
	if len(secret) < 16 {
		return nil, errOf(core.ErrWebhookInvalid, "webhook secret too short")
	}
	return secret, nil
}

func loadWebhookSigner(path string) (ed25519.PrivateKey, *core.Error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errOf("IO_ERROR", "cannot read webhook signing key")
	}
	raw, derr := hex.DecodeString(strings.TrimSpace(string(data)))
	if derr != nil || len(raw) != ed25519.SeedSize {
		return nil, errOf(core.ErrWebhookInvalid, "webhook signing key invalid")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}
