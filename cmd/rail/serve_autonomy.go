// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"rail/core"
)

// SPEC-025/SPEC-026 background autonomy worker: escrow auto-release, veto
// notification, circuit control reset, lease delegation events, and webhook
// dispatch.
func (rt *serveRuntime) startBackgroundWorker() {
	if rt == nil || rt.stopWorker != nil {
		return
	}
	rt.stopWorker = make(chan struct{})
	rt.workerWG.Add(1)
	go func() {
		defer rt.workerWG.Done()
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		rt.workerTick()
		for {
			select {
			case <-rt.stopWorker:
				return
			case <-ticker.C:
				rt.workerTick()
			}
		}
	}()
}

func (rt *serveRuntime) onCircuitTripped(scope [16]byte, resourceID uint64, calls, spend uint64) {
	if rt == nil {
		return
	}
	scopeHex := hex.EncodeToString(scope[:])
	nowMs := uint64(time.Now().UnixMilli())
	if rt.ticketPath != "" {
		_, _ = core.FreezeEscrowTicketsByScope(rt.ticketPath, scopeHex, core.ErrVelocityTripped, nowMs)
	}
	if rt.metrics != nil {
		rt.metrics.observeVelocityTrip()
	}
	rt.webhook.Enqueue(WebhookEventVelocityTripped, map[string]any{
		"scope": scopeHex, "resource_id": resourceID, "calls": calls,
		"spend_micros": spend, "reason": core.ErrVelocityTripped,
	})
}

func (rt *serveRuntime) workerTick() {
	if rt == nil || rt.auth == nil {
		return
	}
	// Circuit reset control request written by `rail circuit reset`.
	if rt.controlPath != "" {
		if raw, err := os.ReadFile(rt.controlPath); err == nil {
			_ = os.Remove(rt.controlPath)
			var req circuitControlRequest
			if json.Unmarshal(raw, &req) == nil && req.Lease != "" {
				_, _ = rt.auth.ResetCircuit(req.Lease)
			}
		}
	}
	nowMs := uint64(time.Now().UnixMilli())
	// Escrow tickets.
	if list, err := core.ListEscrowTickets(rt.ticketPath); err == nil {
		for _, t := range list {
			if t.Status == core.EscrowStatusVetoed {
				rt.seenMu.Lock()
				seen := rt.seenVetoes[t.EscrowID]
				if !seen {
					rt.seenVetoes[t.EscrowID] = true
				}
				rt.seenMu.Unlock()
				if !seen {
					rt.webhook.Enqueue(WebhookEventEscrowVetoed, map[string]any{
						"escrow_id": t.EscrowID, "reason": t.Reason, "decision": "DENY",
					})
				}
				continue
			}
			due := t.Status == core.EscrowStatusApproved ||
				(t.Status == core.EscrowStatusPending && nowMs >= t.ReleaseAtUnixMs)
			if !due {
				continue
			}
			if rt.scopeTripped(t.Scope) {
				_, _ = core.FreezeEscrowTicketsByScope(rt.ticketPath, t.Scope, core.ErrVelocityTripped, nowMs)
				continue
			}
			rt.autoReleaseTicket(t, nowMs)
		}
	}
	// Delegation leases created by CLI or other processes.
	if leases, err := core.ListDelegationLeases(rt.delegationPath); err == nil {
		for i := range leases {
			if leases[i].Status == core.DelegationStatusActive {
				rt.emitLeaseDelegated(&leases[i])
			}
		}
	}
}

func (rt *serveRuntime) scopeTripped(scopeHex string) bool {
	for _, e := range rt.auth.CircuitStatus() {
		if e.Status == "TRIPPED" && e.Scope == scopeHex {
			return true
		}
	}
	return false
}

func (rt *serveRuntime) autoReleaseTicket(t core.EscrowTicket, nowMs uint64) {
	rt.seenMu.Lock()
	if rt.seenReleased[t.EscrowID] {
		rt.seenMu.Unlock()
		return
	}
	rt.seenReleased[t.EscrowID] = true
	rt.seenMu.Unlock()
	release := func() bool {
		raw, err := hex.DecodeString(t.IdempotencyKey)
		if err != nil || len(raw) != 16 {
			return false
		}
		var idem [16]byte
		copy(idem[:], raw)
		nowTick := rt.clock.NowTick()
		resp, aerr := rt.auth.AutoReleaseEscrow(idem, nowTick)
		if aerr != nil {
			if aerr.Code == core.ErrEscrowExpired {
				_, _ = core.ResolveEscrowTicket(rt.ticketPath, t.EscrowID, core.EscrowStatusExpired, "DENY", "EXPIRED", 0, "", nowMs)
				return true
			}
			return false
		}
		resolution := "AUTO_RELEASED"
		if t.Status == core.EscrowStatusApproved {
			resolution = "APPROVED"
		}
		stmt, serr := core.EscrowTicketStatement(&t, nowMs, nowMs+core.ClearingReceiptTTLMs, resolution)
		if serr != nil {
			return true
		}
		stmtRaw, eerr := core.EncodeClearingStatementAllocWithMode(stmt, rt.cfg.AllowPrivateHosts)
		if eerr != nil {
			return true
		}
		receipt, berr := core.BuildClearingReceiptWithMode(stmtRaw, rt.logPriv, rt.mldsaSigner, rt.cfg.AllowPrivateHosts)
		if berr != nil {
			return true
		}
		dir := filepath.Join(rt.baseDir, ".rail", "escrow-receipts")
		receiptPath := filepath.Join(dir, t.EscrowID+".receipt")
		_ = writeFileAtomic(receiptPath, receipt, 0o600)
		meta := map[string]any{
			"escrow_id": t.EscrowID, "decision": "ALLOW", "escrow_resolution": resolution,
			"receipt_seq": resp.ReceiptSeq(), "request_digest": t.RequestDigest,
			"escrow_approval_digest": hex.EncodeToString(make([]byte, 32)),
		}
		if mb, jerr := json.MarshalIndent(meta, "", "  "); jerr == nil {
			_ = writeFileAtomic(filepath.Join(dir, t.EscrowID+".json"), append(mb, '\n'), 0o644)
		}
		_, _ = core.ResolveEscrowTicket(rt.ticketPath, t.EscrowID, core.EscrowStatusAutoReleased, "ALLOW", resolution, resp.ReceiptSeq(), receiptPath, nowMs)
		rt.webhook.Enqueue(WebhookEventEscrowAutoReleased, map[string]any{
			"escrow_id": t.EscrowID, "decision": "ALLOW", "escrow_resolution": resolution,
			"receipt_seq": resp.ReceiptSeq(), "receipt_file": receiptPath,
		})
		return true
	}
	if !release() {
		rt.seenMu.Lock()
		delete(rt.seenReleased, t.EscrowID)
		rt.seenMu.Unlock()
	}
}

func (rt *serveRuntime) emitLeaseDelegated(l *core.DelegationLease) {
	if rt == nil || l == nil {
		return
	}
	rt.seenMu.Lock()
	if rt.seenLeases[l.LeaseID] {
		rt.seenMu.Unlock()
		return
	}
	rt.seenLeases[l.LeaseID] = true
	rt.seenMu.Unlock()
	rt.webhook.Enqueue(WebhookEventLeaseDelegated, map[string]any{
		"lease_id": l.LeaseID, "parent_lease_id": l.ParentLeaseID,
		"delegation_depth": l.DelegationDepth, "spend_limit_micros": l.SpendLimitMicros,
		"expires_at_unix_ms": l.ExpiresAtUnixMs,
	})
}

// handleDelegateIPC is the local custodian IPC endpoint for programmatic
// in-process lease delegation (SPEC-026). Only loopback callers are accepted.
func (rt *serveRuntime) handleDelegateIPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		writeServeError(w, http.StatusForbidden, core.ErrCustodianDenied)
		return
	}
	if rt == nil || rt.delegationPath == "" {
		writeServeError(w, http.StatusServiceUnavailable, core.ErrPolicyUnavailable)
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, 8193))
	if rerr != nil || len(body) > 8192 {
		writeServeError(w, http.StatusBadRequest, core.ErrInvalidArgument)
		return
	}
	var req struct {
		ParentLeaseID    string   `json:"parent_lease_id"`
		SpendLimitMicros uint64   `json:"spend_limit_micros"`
		TTLMs            uint64   `json:"ttl_ms"`
		Scopes           []string `json:"scopes"`
		Methods          []string `json:"methods"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeServeError(w, http.StatusBadRequest, core.ErrInvalidArgument)
		return
	}
	lease, derr := core.DelegateLease(rt.delegationPath, req.ParentLeaseID, req.SpendLimitMicros, req.TTLMs,
		req.Scopes, req.Methods, uint64(time.Now().UnixMilli()), core.MaxDelegationDepth)
	if derr != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": derr.Code, "detail": derr.Detail})
		return
	}
	rt.emitLeaseDelegated(lease)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(lease)
}
