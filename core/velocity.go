// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/hex"
	"sync"
	"sync/atomic"
)

// SPEC-025 sliding-window velocity circuit breaker.
//
// The hot-path evaluator uses a fixed number of slots and fixed-size ring
// buckets; Evaluate performs no heap allocation and no map lookup.
const (
	VelocityMaxSlots    = 64
	VelocityMaxScopes   = 64
	VelocityRingBuckets = 64
)

type velocityBucket struct {
	idx   uint64
	calls uint64
	spend uint64
}

type velocitySlot struct {
	mu         sync.Mutex
	used       bool
	resourceID uint64
	windowMs   uint64
	maxCalls   uint64
	maxSpend   uint64
	tripped    bool
	trippedAt  uint64
	// scope records the lease/workload scope that tripped this slot so
	// persisted status and `rail circuit reset --lease` can attribute it.
	scope    [16]byte
	hasScope bool
	// epoch mirrors VelocityCircuit.resetEpoch so a reset discards any
	// pre-reset sliding-window buckets even if Evaluate raced with Reset.
	epoch uint64
	ring  [VelocityRingBuckets]velocityBucket
}

type scopeCircuit struct {
	used      bool
	scope     [16]byte
	tripped   bool
	trippedAt uint64
	reason    ReasonCode
}

// VelocityCircuit is a deterministic sliding-window rate/spend circuit
// breaker. It is safe for concurrent use.
type VelocityCircuit struct {
	slots      [VelocityMaxSlots]velocitySlot
	mu         sync.Mutex
	scopes     [VelocityMaxScopes]scopeCircuit
	resetEpoch atomic.Uint64
}

// CircuitStatusEntry is the JSON-friendly status of one tripped scope or rule.
type CircuitStatusEntry struct {
	Scope       string `json:"scope,omitempty"`
	ResourceID  uint64 `json:"resource_id,omitempty"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Calls       uint64 `json:"calls"`
	SpendMicros uint64 `json:"spend_micros"`
	TrippedAtMs uint64 `json:"tripped_at_ms,omitempty"`
}

// NewVelocityCircuit builds a circuit breaker from the policy rules that carry
// sliding-window velocity thresholds.
func NewVelocityCircuit(rules []PolicyRule2) *VelocityCircuit {
	c := &VelocityCircuit{}
	for i := range rules {
		r := &rules[i]
		if r.MaxCallsPerWindow == 0 && r.MaxSpendMicrosPerWindow == 0 {
			continue
		}
		placed := false
		for s := 0; s < VelocityMaxSlots; s++ {
			if !c.slots[s].used {
				c.slots[s] = velocitySlot{
					used:       true,
					resourceID: r.ResourceID,
					windowMs:   r.WindowMs,
					maxCalls:   r.MaxCallsPerWindow,
					maxSpend:   r.MaxSpendMicrosPerWindow,
				}
				placed = true
				break
			}
		}
		if !placed {
			break
		}
	}
	return c
}

// HasRules reports whether any velocity rule was installed.
func (c *VelocityCircuit) HasRules() bool {
	if c == nil {
		return false
	}
	for s := 0; s < VelocityMaxSlots; s++ {
		if c.slots[s].used {
			return true
		}
	}
	return false
}

func (c *VelocityCircuit) scopeTripped(scope [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i < VelocityMaxScopes; i++ {
		sc := &c.scopes[i]
		if sc.used && sc.scope == scope {
			return sc.tripped
		}
	}
	return false
}

// Evaluate records one mutating call for resourceID in the sliding window and
// trips the circuit when a configured threshold is exceeded. It is
// allocation-free and designed for the sub-microsecond hot path.
func (c *VelocityCircuit) Evaluate(scope [16]byte, resourceID uint64, nowMs uint64, amountMicros uint64) bool {
	if c == nil {
		return false
	}
	// Scope trips are terminal until an explicit reset.
	if c.scopeTripped(scope) {
		return true
	}
	for s := 0; s < VelocityMaxSlots; s++ {
		slot := &c.slots[s]
		if !slot.used || slot.resourceID != resourceID {
			continue
		}
		slot.mu.Lock()
		epoch := c.resetEpoch.Load()
		if slot.epoch != epoch {
			// A reset advanced the epoch while this Evaluate was racing; drop
			// pre-reset buckets before recording the new call.
			slot.epoch = epoch
			slot.tripped = false
			slot.trippedAt = 0
			slot.hasScope = false
			slot.scope = [16]byte{}
			for b := 0; b < VelocityRingBuckets; b++ {
				slot.ring[b] = velocityBucket{}
			}
		}
		if slot.tripped {
			slot.mu.Unlock()
			return true
		}
		width := (slot.windowMs + VelocityRingBuckets - 1) / VelocityRingBuckets
		if width == 0 {
			width = 1
		}
		cur := nowMs / width
		ringIdx := int(cur % VelocityRingBuckets)
		if slot.ring[ringIdx].idx != cur {
			slot.ring[ringIdx] = velocityBucket{idx: cur}
		}
		slot.ring[ringIdx].calls++
		if amountMicros > ^uint64(0)-slot.ring[ringIdx].spend {
			slot.ring[ringIdx].spend = ^uint64(0)
		} else {
			slot.ring[ringIdx].spend += amountMicros
		}
		var calls, spend uint64
		for b := 0; b < VelocityRingBuckets; b++ {
			be := &slot.ring[b]
			if be.calls == 0 && be.spend == 0 {
				continue
			}
			if be.idx > cur || cur-be.idx >= VelocityRingBuckets {
				be.idx = 0
				be.calls = 0
				be.spend = 0
				continue
			}
			calls += be.calls
			spend += be.spend
		}
		tripped := (slot.maxCalls > 0 && calls > slot.maxCalls) ||
			(slot.maxSpend > 0 && spend > slot.maxSpend)
		if tripped {
			slot.tripped = true
			slot.trippedAt = nowMs
			slot.scope = scope
			slot.hasScope = true
		}
		slot.mu.Unlock()
		if tripped {
			c.TripScope(scope, nowMs)
		}
		return tripped
	}
	return false
}

// TripScope marks a lease/workload scope as tripped.
func (c *VelocityCircuit) TripScope(scope [16]byte, nowMs uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i < VelocityMaxScopes; i++ {
		sc := &c.scopes[i]
		if sc.used && sc.scope == scope {
			if !sc.tripped {
				sc.tripped = true
				sc.trippedAt = nowMs
				sc.reason = ReasonVelocityTripped
			}
			return
		}
	}
	for i := 0; i < VelocityMaxScopes; i++ {
		sc := &c.scopes[i]
		if !sc.used {
			sc.used = true
			sc.scope = scope
			sc.tripped = true
			sc.trippedAt = nowMs
			sc.reason = ReasonVelocityTripped
			return
		}
	}
}

// ResetScope clears the trip state for a scope, advances the reset epoch,
// and zeroes every sliding-window bucket so calls/spend recorded before the
// reset cannot trip a new burst and a single call immediately after reset
// succeeds even within the same window_ms.
func (c *VelocityCircuit) ResetScope(scope [16]byte) bool {
	if c == nil {
		return false
	}
	found := false
	epoch := c.resetEpoch.Add(1)
	c.mu.Lock()
	for i := 0; i < VelocityMaxScopes; i++ {
		sc := &c.scopes[i]
		if sc.used && sc.scope == scope {
			*sc = scopeCircuit{}
			found = true
		}
	}
	c.mu.Unlock()
	for s := 0; s < VelocityMaxSlots; s++ {
		slot := &c.slots[s]
		if !slot.used {
			continue
		}
		slot.mu.Lock()
		if slot.tripped || slot.hasScope || slot.ringNonEmpty() {
			found = true
		}
		slot.tripped = false
		slot.trippedAt = 0
		slot.hasScope = false
		slot.scope = [16]byte{}
		for b := 0; b < VelocityRingBuckets; b++ {
			slot.ring[b] = velocityBucket{}
		}
		slot.epoch = epoch
		slot.mu.Unlock()
	}
	return found
}

// ResetAll clears every scope and rule trip, advances the reset epoch, and
// zeroes every sliding-window bucket.
func (c *VelocityCircuit) ResetAll() {
	if c == nil {
		return
	}
	epoch := c.resetEpoch.Add(1)
	c.mu.Lock()
	for i := 0; i < VelocityMaxScopes; i++ {
		c.scopes[i] = scopeCircuit{}
	}
	c.mu.Unlock()
	for s := 0; s < VelocityMaxSlots; s++ {
		slot := &c.slots[s]
		slot.mu.Lock()
		slot.tripped = false
		slot.trippedAt = 0
		slot.hasScope = false
		slot.scope = [16]byte{}
		for b := 0; b < VelocityRingBuckets; b++ {
			slot.ring[b] = velocityBucket{}
		}
		slot.epoch = epoch
		slot.mu.Unlock()
	}
}

func (s *velocitySlot) ringNonEmpty() bool {
	for b := 0; b < VelocityRingBuckets; b++ {
		if s.ring[b].calls != 0 || s.ring[b].spend != 0 {
			return true
		}
	}
	return false
}

// RestoreStatus re-installs persisted trip entries (used at startup).
func (c *VelocityCircuit) RestoreStatus(entries []CircuitStatusEntry) {
	if c == nil {
		return
	}
	for _, e := range entries {
		if e.Status != "TRIPPED" {
			continue
		}
		var scope [16]byte
		hasScope := false
		if e.Scope != "" {
			raw, err := hex.DecodeString(e.Scope)
			if err == nil && len(raw) == 16 {
				copy(scope[:], raw)
				hasScope = true
				c.TripScope(scope, e.TrippedAtMs)
			}
		}
		if e.ResourceID != 0 {
			for s := 0; s < VelocityMaxSlots; s++ {
				slot := &c.slots[s]
				if slot.used && slot.resourceID == e.ResourceID {
					slot.mu.Lock()
					slot.tripped = true
					slot.trippedAt = e.TrippedAtMs
					if hasScope {
						slot.scope = scope
						slot.hasScope = true
					}
					slot.mu.Unlock()
				}
			}
		}
	}
}

// Status returns a deterministic snapshot of tripped scopes and rule slots.
func (c *VelocityCircuit) Status() []CircuitStatusEntry {
	if c == nil {
		return nil
	}
	out := make([]CircuitStatusEntry, 0, 4)
	c.mu.Lock()
	for i := 0; i < VelocityMaxScopes; i++ {
		sc := &c.scopes[i]
		if sc.used && sc.tripped {
			out = append(out, CircuitStatusEntry{
				Scope: hex.EncodeToString(sc.scope[:]), Status: "TRIPPED",
				Reason: ReasonName(sc.reason), TrippedAtMs: sc.trippedAt,
			})
		}
	}
	c.mu.Unlock()
	for s := 0; s < VelocityMaxSlots; s++ {
		slot := &c.slots[s]
		slot.mu.Lock()
		if slot.used && slot.tripped {
			var calls, spend uint64
			for b := 0; b < VelocityRingBuckets; b++ {
				calls += slot.ring[b].calls
				spend += slot.ring[b].spend
			}
			entry := CircuitStatusEntry{
				ResourceID: slot.resourceID, Status: "TRIPPED", Reason: "VELOCITY_TRIPPED",
				Calls: calls, SpendMicros: spend, TrippedAtMs: slot.trippedAt,
			}
			if slot.hasScope {
				entry.Scope = hex.EncodeToString(slot.scope[:])
			}
			out = append(out, entry)
		}
		slot.mu.Unlock()
	}
	return out
}
