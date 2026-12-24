// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

type stringList []string

type metricVerdict struct {
	Baseline  int64 `json:"baseline"`
	Candidate int64 `json:"candidate"`
	Allowed   int64 `json:"allowed"`
	Pass      bool  `json:"pass"`
}

type runsVerdict struct {
	Baseline  int `json:"baseline"`
	Candidate int `json:"candidate"`
}

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

type decisionReport struct {
	Host              *string  `json:"host"`
	GoVersion         *string  `json:"go_version"`
	CPUs              *int     `json:"cpus"`
	AllocsPerDecision *float64 `json:"allocs_per_decision"`
	AllocsTotal       *uint64  `json:"allocs_total"`
	AllocOps          *int     `json:"alloc_ops"`
	TightOps          *int     `json:"tight_ops"`
	TightNS           *float64 `json:"tight_ns_per_op"`
	TightOpsPerSec    *float64 `json:"tight_ops_per_sec"`
	BatchP50NS        *int64   `json:"batch_p50_ns"`
	BatchP99NS        *int64   `json:"batch_p99_ns"`
	BatchP999NS       *int64   `json:"batch_p999_ns"`
	Rate              *int     `json:"rate"`
	DurationSec       *int     `json:"duration_sec"`
	P50NS             *int64   `json:"p50_ns"`
	P99NS             *int64   `json:"p99_ns"`
	P999NS            *int64   `json:"p999_ns"`
	BurstRate         *int     `json:"burst_rate"`
	BurstDurationSec  *int     `json:"burst_duration_sec"`
	BurstP50NS        *int64   `json:"burst_p50_ns"`
	BurstP99NS        *int64   `json:"burst_p99_ns"`
	BurstP999NS       *int64   `json:"burst_p999_ns"`
	CPUPercent        *float64 `json:"cpu_percent"`
	BudgetB1          *bool    `json:"budget_b1"`
	BudgetB2          *bool    `json:"budget_b2"`
	BudgetB12         *bool    `json:"budget_b12"`
}

func loadDecision(path string) (*decisionReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseDecision(data)
}

func parseDecision(data []byte) (*decisionReport, error) {
	var r decisionReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	missing := []string{}
	if r.Host == nil {
		missing = append(missing, "host")
	}
	if r.GoVersion == nil {
		missing = append(missing, "go_version")
	}
	if r.CPUs == nil {
		missing = append(missing, "cpus")
	}
	if r.AllocsPerDecision == nil {
		missing = append(missing, "allocs_per_decision")
	}
	if r.AllocsTotal == nil {
		missing = append(missing, "allocs_total")
	}
	if r.AllocOps == nil {
		missing = append(missing, "alloc_ops")
	}
	if r.TightOps == nil {
		missing = append(missing, "tight_ops")
	}
	if r.TightNS == nil {
		missing = append(missing, "tight_ns_per_op")
	}
	if r.TightOpsPerSec == nil {
		missing = append(missing, "tight_ops_per_sec")
	}
	for name, v := range map[string]*int64{
		"batch_p50_ns": r.BatchP50NS, "batch_p99_ns": r.BatchP99NS, "batch_p999_ns": r.BatchP999NS,
		"p50_ns": r.P50NS, "p99_ns": r.P99NS, "p999_ns": r.P999NS,
		"burst_p50_ns": r.BurstP50NS, "burst_p99_ns": r.BurstP99NS, "burst_p999_ns": r.BurstP999NS,
	} {
		if v == nil {
			missing = append(missing, name)
		}
	}
	for name, v := range map[string]*int{"rate": r.Rate, "duration_sec": r.DurationSec, "burst_rate": r.BurstRate, "burst_duration_sec": r.BurstDurationSec} {
		if v == nil {
			missing = append(missing, name)
		}
	}
	if r.CPUPercent == nil {
		missing = append(missing, "cpu_percent")
	}
	for name, v := range map[string]*bool{"budget_b1": r.BudgetB1, "budget_b2": r.BudgetB2, "budget_b12": r.BudgetB12} {
		if v == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("missing fields: %s", strings.Join(missing, ","))
	}
	return &r, nil
}

func medianInt64(vals []int64) int64 {
	cp := append([]int64(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func medianFloat(vals []float64) float64 {
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func medianBool(vals []bool) bool {
	for _, v := range vals {
		if !v {
			return false
		}
	}
	return len(vals) > 0
}

func medianInt(vals []int) int {
	cp := append([]int(nil), vals...)
	sort.Ints(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

type latencyMetric struct {
	name  string
	rel   float64
	floor int64
	base  func(*decisionReport) int64
	cand  func(*decisionReport) int64
}

var latencyMetrics = []latencyMetric{
	{"p50_ns", 0.25, 2000, func(r *decisionReport) int64 { return *r.P50NS }, func(r *decisionReport) int64 { return *r.P50NS }},
	{"p99_ns", 0.30, 5000, func(r *decisionReport) int64 { return *r.P99NS }, func(r *decisionReport) int64 { return *r.P99NS }},
	{"p999_ns", 0.40, 10000, func(r *decisionReport) int64 { return *r.P999NS }, func(r *decisionReport) int64 { return *r.P999NS }},
	{"batch_p50_ns", 0.25, 2000, func(r *decisionReport) int64 { return *r.BatchP50NS }, func(r *decisionReport) int64 { return *r.BatchP50NS }},
	{"batch_p99_ns", 0.30, 5000, func(r *decisionReport) int64 { return *r.BatchP99NS }, func(r *decisionReport) int64 { return *r.BatchP99NS }},
	{"batch_p999_ns", 0.40, 10000, func(r *decisionReport) int64 { return *r.BatchP999NS }, func(r *decisionReport) int64 { return *r.BatchP999NS }},
	{"burst_p50_ns", 0.25, 2000, func(r *decisionReport) int64 { return *r.BurstP50NS }, func(r *decisionReport) int64 { return *r.BurstP50NS }},
	{"burst_p99_ns", 0.30, 5000, func(r *decisionReport) int64 { return *r.BurstP99NS }, func(r *decisionReport) int64 { return *r.BurstP99NS }},
	{"burst_p999_ns", 0.40, 10000, func(r *decisionReport) int64 { return *r.BurstP999NS }, func(r *decisionReport) int64 { return *r.BurstP999NS }},
	{"tight_ns_per_op", 0.25, 50, func(r *decisionReport) int64 { return int64(*r.TightNS) }, func(r *decisionReport) int64 { return int64(*r.TightNS) }},
}

func compareDecision(baseline, candidate []*decisionReport) *result {
	res := newResult("benchdiff")
	if len(baseline) == 0 || len(candidate) == 0 {
		res.reject("RUNS_MISSING")
		return res
	}
	// Environment and parameters must match across all runs.
	host := *baseline[0].Host
	cpus := *baseline[0].CPUs
	goVer := *baseline[0].GoVersion
	rate := *baseline[0].Rate
	duration := *baseline[0].DurationSec
	burstRate := *baseline[0].BurstRate
	burstDuration := *baseline[0].BurstDurationSec
	tightOps := *baseline[0].TightOps
	allocOps := *baseline[0].AllocOps
	for _, r := range append(append([]*decisionReport{}, baseline...), candidate...) {
		if *r.Host != host || *r.CPUs != cpus {
			res.reject("ENVIRONMENT_MISMATCH")
		}
		if *r.GoVersion == "" {
			res.reject("ENVIRONMENT_EMPTY go_version")
		}
		if *r.Rate != rate || *r.DurationSec != duration || *r.BurstRate != burstRate || *r.BurstDurationSec != burstDuration || *r.TightOps != tightOps || *r.AllocOps != allocOps || allocOps <= 0 {
			res.reject("PARAMETER_MISMATCH")
		}
	}
	_ = goVer

	// Budget flags and deterministic allocation counters are hard gates on
	// every run; wall-clock jitter can never mask a nonzero allocation.
	for i, r := range baseline {
		if !*r.BudgetB1 || !*r.BudgetB2 || !*r.BudgetB12 {
			res.reject(fmt.Sprintf("BASELINE_BUDGET_FALSE run=%d", i))
		}
		if *r.AllocsTotal != 0 {
			res.reject(fmt.Sprintf("DETERMINISTIC_ALLOC_BASELINE run=%d total=%d", i, *r.AllocsTotal))
		}
	}
	for i, r := range candidate {
		if !*r.BudgetB1 || !*r.BudgetB2 || !*r.BudgetB12 {
			res.reject(fmt.Sprintf("CANDIDATE_BUDGET_FALSE run=%d", i))
		}
		if *r.AllocsTotal != 0 {
			res.reject(fmt.Sprintf("DETERMINISTIC_ALLOC_CANDIDATE run=%d total=%d", i, *r.AllocsTotal))
		}
	}

	baseAlloc := medianFloat(func() []float64 {
		v := make([]float64, len(baseline))
		for i, r := range baseline {
			v[i] = *r.AllocsPerDecision
		}
		return v
	}())
	candAlloc := medianFloat(func() []float64 {
		v := make([]float64, len(candidate))
		for i, r := range candidate {
			v[i] = *r.AllocsPerDecision
		}
		return v
	}())
	if candAlloc != 0 {
		res.reject(fmt.Sprintf("ALLOCATION_REGRESSION candidate=%g", candAlloc))
	}
	if candAlloc > baseAlloc {
		res.reject(fmt.Sprintf("ALLOCATION_INCREASE baseline=%g candidate=%g", baseAlloc, candAlloc))
	}

	baseOps := medianFloat(func() []float64 {
		v := make([]float64, len(baseline))
		for i, r := range baseline {
			v[i] = *r.TightOpsPerSec
		}
		return v
	}())
	candOps := medianFloat(func() []float64 {
		v := make([]float64, len(candidate))
		for i, r := range candidate {
			v[i] = *r.TightOpsPerSec
		}
		return v
	}())
	if candOps < baseOps*0.80 {
		res.reject(fmt.Sprintf("THROUGHPUT_REGRESSION baseline=%.1f candidate=%.1f", baseOps, candOps))
	}
	if candOps < 5000 {
		res.reject(fmt.Sprintf("BUDGET_B12_THROUGHPUT candidate=%.1f", candOps))
	}

	baseCPU := medianFloat(func() []float64 {
		v := make([]float64, len(baseline))
		for i, r := range baseline {
			v[i] = *r.CPUPercent
		}
		return v
	}())
	candCPU := medianFloat(func() []float64 {
		v := make([]float64, len(candidate))
		for i, r := range candidate {
			v[i] = *r.CPUPercent
		}
		return v
	}())
	cpuAllowed := baseCPU * 1.25
	if baseCPU+2.0 > cpuAllowed {
		cpuAllowed = baseCPU + 2.0
	}
	if candCPU > cpuAllowed {
		res.reject(fmt.Sprintf("CPU_REGRESSION baseline=%.2f candidate=%.2f allowed=%.2f", baseCPU, candCPU, cpuAllowed))
	}
	if candCPU > 25.0 {
		res.reject(fmt.Sprintf("BUDGET_B12_CPU candidate=%.2f", candCPU))
	}

	metricsOut := map[string]metricVerdict{}
	for _, m := range latencyMetrics {
		bv := make([]int64, len(baseline))
		cv := make([]int64, len(candidate))
		for i, r := range baseline {
			bv[i] = m.base(r)
		}
		for i, r := range candidate {
			cv[i] = m.cand(r)
		}
		base := medianInt64(bv)
		cand := medianInt64(cv)
		allowance := int64(float64(base) * m.rel)
		if allowance < m.floor {
			allowance = m.floor
		}
		allowed := base + allowance
		pass := cand <= allowed
		if !pass {
			res.reject(fmt.Sprintf("LATENCY_REGRESSION %s baseline=%d candidate=%d allowed=%d", m.name, base, cand, allowed))
		}
		metricsOut[m.name] = metricVerdict{Baseline: base, Candidate: cand, Allowed: allowed, Pass: pass}
	}
	res.Metrics = metricsOut
	res.Runs = &runsVerdict{Baseline: len(baseline), Candidate: len(candidate)}
	sort.Strings(res.Reasons)
	return res
}

func runBenchDiff(args []string) int {
	fs := flag.NewFlagSet("benchdiff", flag.ContinueOnError)
	var baselineFiles, candidateFiles stringList
	fs.Var(&baselineFiles, "baseline", "baseline decision JSON file (repeatable or comma-separated)")
	fs.Var(&candidateFiles, "candidate", "candidate decision JSON file (repeatable or comma-separated)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	res := newResult("benchdiff")
	if len(baselineFiles) == 0 || len(candidateFiles) == 0 {
		res.reject("BASELINE_OR_CANDIDATE_MISSING")
		res.emit(*jsonOut)
		return 2
	}
	var baseline, candidate []*decisionReport
	for _, p := range baselineFiles {
		r, err := loadDecision(p)
		if err != nil {
			res.reject("BASELINE_INVALID " + p + ": " + err.Error())
		} else {
			baseline = append(baseline, r)
		}
	}
	for _, p := range candidateFiles {
		r, err := loadDecision(p)
		if err != nil {
			res.reject("CANDIDATE_INVALID " + p + ": " + err.Error())
		} else {
			candidate = append(candidate, r)
		}
	}
	if len(res.Reasons) > 0 {
		res.emit(*jsonOut)
		return 1
	}
	res = compareDecision(baseline, candidate)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	return 1
}
