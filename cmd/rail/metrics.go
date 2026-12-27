// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"rail/core"
)

// SPEC-027 bounded-cardinality OpenMetrics telemetry.
//
// Only static decision/reason labels are permitted. Labels such as
// workload_id, receipt_id, or url are never emitted.

type decisionLabel struct {
	decision string
	reason   string
}

type metricsRegistry struct {
	mu         sync.Mutex
	decisions  map[decisionLabel]uint64
	latency    [10]uint64
	latencySum float64
	latencyCnt uint64
	trips      uint64
}

var latencyBuckets = [10]float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5}

func newMetricsRegistry() *metricsRegistry {
	return &metricsRegistry{decisions: map[decisionLabel]uint64{}}
}

func staticDecisionName(d uint8) string {
	switch d {
	case core.DecisionAllow:
		return "ALLOW"
	case core.DecisionDeny:
		return "DENY"
	case core.DecisionEscrow:
		return "ESCROW"
	}
	return "DENY"
}

func staticReasonName(r core.ReasonCode) string {
	name := core.ReasonName(r)
	if name == "UNKNOWN_REASON" {
		return "UNKNOWN"
	}
	return name
}

func (m *metricsRegistry) observeDecision(decision uint8, reason core.ReasonCode, latency time.Duration) {
	if m == nil {
		return
	}
	key := decisionLabel{decision: staticDecisionName(decision), reason: staticReasonName(reason)}
	sec := latency.Seconds()
	if sec < 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		sec = 0
	}
	m.mu.Lock()
	m.decisions[key]++
	for i, b := range latencyBuckets {
		if sec <= b {
			m.latency[i]++
		}
	}
	m.latencySum += sec
	m.latencyCnt++
	m.mu.Unlock()
}

func (m *metricsRegistry) observeVelocityTrip() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.trips++
	m.mu.Unlock()
}

func (m *metricsRegistry) render(rt *serveRuntime) string {
	m.mu.Lock()
	decisions := make([]decisionLabel, 0, len(m.decisions))
	for k := range m.decisions {
		decisions = append(decisions, k)
	}
	sort.Slice(decisions, func(i, j int) bool {
		if decisions[i].decision != decisions[j].decision {
			return decisions[i].decision < decisions[j].decision
		}
		return decisions[i].reason < decisions[j].reason
	})
	counts := make(map[decisionLabel]uint64, len(decisions))
	for _, k := range decisions {
		counts[k] = m.decisions[k]
	}
	lat := m.latency
	sum := m.latencySum
	cnt := m.latencyCnt
	trips := m.trips
	m.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP rail_clearing_decisions_total Clearing decisions by static decision and reason.\n")
	b.WriteString("# TYPE rail_clearing_decisions_total counter\n")
	for _, k := range decisions {
		fmt.Fprintf(&b, "rail_clearing_decisions_total{decision=%q,reason=%q} %d\n", k.decision, k.reason, counts[k])
	}
	b.WriteString("# HELP rail_clearing_latency_seconds Clearing decision latency.\n")
	b.WriteString("# TYPE rail_clearing_latency_seconds histogram\n")
	for i, bucket := range latencyBuckets {
		fmt.Fprintf(&b, "rail_clearing_latency_seconds_bucket{le=%q} %d\n", formatBucket(bucket), lat[i])
	}
	fmt.Fprintf(&b, "rail_clearing_latency_seconds_bucket{le=\"+Inf\"} %d\n", cnt)
	fmt.Fprintf(&b, "rail_clearing_latency_seconds_sum %g\n", sum)
	fmt.Fprintf(&b, "rail_clearing_latency_seconds_count %d\n", cnt)
	b.WriteString("# HELP rail_velocity_trips_total Velocity circuit breaker trips.\n")
	b.WriteString("# TYPE rail_velocity_trips_total counter\n")
	fmt.Fprintf(&b, "rail_velocity_trips_total %d\n", trips)
	pending := 0
	activeLeases := 0
	queueDepth := 0
	if rt != nil {
		if tickets, err := core.ListEscrowTickets(rt.ticketPath); err == nil {
			for _, t := range tickets {
				if t.Status == core.EscrowStatusPending {
					pending++
				}
			}
		}
		if leases, err := core.ListDelegationLeases(rt.delegationPath); err == nil {
			for _, l := range leases {
				if l.Status == core.DelegationStatusActive {
					activeLeases++
				}
			}
		}
		if rt.webhook != nil {
			queueDepth = rt.webhook.Depth()
		}
	}
	b.WriteString("# HELP rail_escrow_pending Pending autonomous escrow tickets.\n")
	b.WriteString("# TYPE rail_escrow_pending gauge\n")
	fmt.Fprintf(&b, "rail_escrow_pending %d\n", pending)
	b.WriteString("# HELP rail_webhook_queue_depth Outbound webhook queue depth.\n")
	b.WriteString("# TYPE rail_webhook_queue_depth gauge\n")
	fmt.Fprintf(&b, "rail_webhook_queue_depth %d\n", queueDepth)
	b.WriteString("# HELP rail_active_leases Active delegated leases.\n")
	b.WriteString("# TYPE rail_active_leases gauge\n")
	fmt.Fprintf(&b, "rail_active_leases %d\n", activeLeases)
	b.WriteString("# EOF\n")
	return b.String()
}

func formatBucket(v float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.4f", v), "0"), ".")
}

func (rt *serveRuntime) observeDecision(decision uint8, reason core.ReasonCode, latency time.Duration) {
	if rt == nil || rt.metrics == nil {
		return
	}
	rt.metrics.observeDecision(decision, reason, latency)
}

func (rt *serveRuntime) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet && rt != nil && rt.metrics != nil {
		_, _ = w.Write([]byte(rt.metrics.render(rt)))
	}
}

func (rt *serveRuntime) readyError() *core.Error {
	if rt == nil {
		return serveErr(core.ErrPolicyUnavailable, "runtime unavailable")
	}
	if rt.custodian == nil || rt.custodian.SecretCount() == 0 {
		return serveErr(core.ErrCustodianDenied, "custodian not ready")
	}
	if rt.auth == nil || rt.auth.Snapshot() == nil {
		return serveErr(core.ErrPolicyUnavailable, "policy not ready")
	}
	if rt.log == nil || len(rt.log.Epochs()) == 0 {
		return serveErr(core.ErrWitnessTimeout, "witness set not ready")
	}
	if herr := rt.authorityHealthy(); herr != nil {
		return herr
	}
	return nil
}
