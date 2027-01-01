// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"rail/core"
)

func percentile(sorted []int64, p float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func summarize(samples []int64) (p50, p99, p999, max int64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	cp := make([]int64, len(samples))
	copy(cp, samples)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return percentile(cp, 0.50), percentile(cp, 0.99), percentile(cp, 0.999), cp[len(cp)-1]
}

// finiteFloat guarantees JSON-encodable float64 values; encoding/json rejects
// NaN and +/-Inf with "unsupported value".
func finiteFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func benchPolicy() (*core.CompiledPolicy, *core.Snapshot, error) {
	rules := []core.PolicyRule{{
		ResourceID:           7,
		AllowedOps:           0x0007,
		Flags:                0,
		MaxAmountMinor:       1 << 40,
		SpendLimitMinor:      1 << 50,
		RateLimit:            0,
		EscrowThresholdMinor: 0,
	}}
	raw, err := core.BuildPolicy(1, 1, 1, 5000, 900000, 0x0007, rules)
	if err != nil {
		return nil, nil, err
	}
	p, err := core.ParsePolicy(raw)
	if err != nil {
		return nil, nil, err
	}
	snap := core.NewSnapshot(p, 0)
	snap.LeaseExpiresTick = 1 << 62
	snap.Workloads[0] = core.WorkloadState{WorkloadID: [16]byte{1}, LastSequence: 0}
	snap.WorkloadCount = 1
	return p, snap, nil
}

func benchEnvelopes() [][]byte {
	envs := make([][]byte, 1024)
	workload := [16]byte{1}
	payload := []byte("rail-bench")
	for i := range envs {
		var idem [16]byte
		binary.LittleEndian.PutUint64(idem[0:8], uint64(i+1))
		e, err := core.BuildEnvelope(core.OpcodeAuthorizeMutation, 0, 1, 0, uint64(i+1), 100, workload, 7, idem, payload)
		if err != nil {
			panic(err)
		}
		envs[i] = e
	}
	return envs
}

type decisionReport struct {
	Host              string  `json:"host"`
	GoVersion         string  `json:"go_version"`
	CPUs              int     `json:"cpus"`
	AllocsPerDecision float64 `json:"allocs_per_decision"`
	AllocsTotal       uint64  `json:"allocs_total"`
	AllocOps          int     `json:"alloc_ops"`
	TightOps          int     `json:"tight_ops"`
	TightNS           float64 `json:"tight_ns_per_op"`
	TightOpsPerSec    float64 `json:"tight_ops_per_sec"`
	BatchP50NS        int64   `json:"batch_p50_ns"`
	BatchP99NS        int64   `json:"batch_p99_ns"`
	BatchP999NS       int64   `json:"batch_p999_ns"`
	BatchMaxNS        int64   `json:"batch_max_ns"`
	Rate              int     `json:"rate"`
	DurationSec       int     `json:"duration_sec"`
	Decisions         int     `json:"decisions"`
	P50NS             int64   `json:"p50_ns"`
	P99NS             int64   `json:"p99_ns"`
	P999NS            int64   `json:"p999_ns"`
	MaxNS             int64   `json:"max_ns"`
	BurstRate         int     `json:"burst_rate"`
	BurstDurationSec  int     `json:"burst_duration_sec"`
	BurstDecisions    int     `json:"burst_decisions"`
	BurstP50NS        int64   `json:"burst_p50_ns"`
	BurstP99NS        int64   `json:"burst_p99_ns"`
	BurstP999NS       int64   `json:"burst_p999_ns"`
	BurstMaxNS        int64   `json:"burst_max_ns"`
	CPUSeconds        float64 `json:"cpu_seconds"`
	CPUPercent        float64 `json:"cpu_percent"`
	WallSeconds       float64 `json:"wall_seconds"`
	BudgetB1          bool    `json:"budget_b1"`
	BudgetB2          bool    `json:"budget_b2"`
	BudgetB12         bool    `json:"budget_b12"`
}

func (r *decisionReport) sanitize() {
	r.AllocsPerDecision = finiteFloat(r.AllocsPerDecision)
	r.TightNS = finiteFloat(r.TightNS)
	r.TightOpsPerSec = finiteFloat(r.TightOpsPerSec)
	r.CPUSeconds = finiteFloat(r.CPUSeconds)
	r.CPUPercent = finiteFloat(r.CPUPercent)
	r.WallSeconds = finiteFloat(r.WallSeconds)
}

func runDecision(args []string) int {
	fs := flag.NewFlagSet("decision", flag.ContinueOnError)
	rate := fs.Int("rate", 5000, "sustained decisions per second")
	duration := fs.Int("duration", 60, "sustained duration seconds")
	burstRate := fs.Int("burst-rate", 10000, "burst decisions per second")
	burstDuration := fs.Int("burst-duration", 10, "burst duration seconds")
	tightOps := fs.Int("tight-ops", 2000000, "tight throughput loop iterations")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, snap, err := benchPolicy()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	envs := benchEnvelopes()
	var out core.DecisionResponse
	// Warm-up.
	for i := 0; i < 10000; i++ {
		core.Decide(envs[i&1023], snap, &out)
	}
	// Allocation measurement over 200,000 decisions.
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	for i := 0; i < 200000; i++ {
		core.Decide(envs[i&1023], snap, &out)
	}
	runtime.ReadMemStats(&m2)
	allocsTotal := m2.Mallocs - m1.Mallocs
	allocsPerDecision := float64(allocsTotal) / 200000.0

	// Tight throughput.
	startTight := time.Now()
	for i := 0; i < *tightOps; i++ {
		core.Decide(envs[i&1023], snap, &out)
	}
	tightDur := time.Since(startTight)
	runtime.KeepAlive(&out)
	tightNS, tightOpsSec := 0.0, 0.0
	if *tightOps > 0 {
		elapsedNS := tightDur.Nanoseconds()
		if elapsedNS <= 0 {
			elapsedNS = 1
		}
		tightNS = float64(elapsedNS) / float64(*tightOps)
		tightOpsSec = float64(*tightOps) * 1e9 / float64(elapsedNS)
	}

	// Batch-of-64 tail sample (100,000 batches = 6.4M decisions? use 10,000 batches = 640k).
	const batchSize = 64
	const batchCount = 10000
	batchSamples := make([]int64, batchCount)
	for b := 0; b < batchCount; b++ {
		t0 := time.Now()
		for k := 0; k < batchSize; k++ {
			core.Decide(envs[(b*batchSize+k)&1023], snap, &out)
		}
		batchSamples[b] = time.Since(t0).Nanoseconds() / batchSize
	}
	bp50, bp99, bp999, bmax := summarize(batchSamples)

	runPaced := func(r, sec int) (int64, int64, int64, int64, int, float64) {
		if r <= 0 || sec <= 0 {
			return 0, 0, 0, 0, 0, 0
		}
		total := r * sec
		if total <= 0 {
			return 0, 0, 0, 0, 0, 0
		}
		samples := make([]int64, total)
		interval := time.Duration(int64(time.Second) / int64(r))
		wallStart := time.Now()
		for i := 0; i < total; i++ {
			target := wallStart.Add(time.Duration(i) * interval)
			if d := time.Until(target); d > 0 {
				time.Sleep(d)
			}
			t0 := time.Now()
			core.Decide(envs[i&1023], snap, &out)
			samples[i] = time.Since(t0).Nanoseconds()
		}
		wall := time.Since(wallStart).Seconds()
		p50, p99, p999, mx := summarize(samples)
		return p50, p99, p999, mx, total, wall
	}

	cpuBefore := core.ProcessCPUSeconds()
	p50, p99, p999, mx, decisions, wall := runPaced(*rate, *duration)
	bp50p, bp99p, bp999p, bmaxp, bdecisions, bwall := runPaced(*burstRate, *burstDuration)
	cpuAfter := core.ProcessCPUSeconds()
	cpuSeconds := cpuAfter - cpuBefore
	totalWall := wall + bwall
	cpuPercent := 0.0
	if totalWall > 0 {
		cpuPercent = 100.0 * cpuSeconds / totalWall
	}
	rep := decisionReport{
		Host: runtime.GOOS + "/" + runtime.GOARCH, GoVersion: runtime.Version(), CPUs: runtime.NumCPU(),
		AllocsPerDecision: allocsPerDecision, AllocsTotal: allocsTotal, AllocOps: 200000, TightOps: *tightOps, TightNS: tightNS, TightOpsPerSec: tightOpsSec,
		BatchP50NS: bp50, BatchP99NS: bp99, BatchP999NS: bp999, BatchMaxNS: bmax,
		Rate: *rate, DurationSec: *duration, Decisions: decisions,
		P50NS: p50, P99NS: p99, P999NS: p999, MaxNS: mx,
		BurstRate: *burstRate, BurstDurationSec: *burstDuration, BurstDecisions: bdecisions,
		BurstP50NS: bp50p, BurstP99NS: bp99p, BurstP999NS: bp999p, BurstMaxNS: bmaxp,
		CPUSeconds: cpuSeconds, CPUPercent: cpuPercent, WallSeconds: totalWall,
		BudgetB1:  p50 <= 50000 && p99 <= 200000 && p999 <= 750000 && bp50p <= 50000 && bp99p <= 200000 && bp999p <= 950000,
		BudgetB2:  allocsPerDecision == 0,
		BudgetB12: tightOpsSec >= 5000 && bdecisions > 0 && cpuPercent <= 25.0,
	}
	rep.sanitize()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.BudgetB1 || !rep.BudgetB2 || !rep.BudgetB12 {
		return 1
	}
	return 0
}

func benchEntry(i uint64) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b[0:8], i)
	binary.LittleEndian.PutUint64(b[8:16], ^i)
	return b
}

func benchKey() (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub
}

type merkleReport struct {
	Host                 string  `json:"host"`
	Leaves               uint64  `json:"leaves"`
	OldSize              uint64  `json:"old_size"`
	LeafIndex            uint64  `json:"leaf_index"`
	BuildMS              float64 `json:"build_ms"`
	RootHex              string  `json:"root_hex"`
	OldRootHex           string  `json:"old_root_hex"`
	InclusionHashes      int     `json:"inclusion_hashes"`
	InclusionReceipt     int     `json:"inclusion_receipt_bytes"`
	ConsistencyHashes    int     `json:"consistency_hashes"`
	ConsistencyReceipt   int     `json:"consistency_receipt_bytes"`
	Iterations           int     `json:"iterations"`
	InclusionP50NS       int64   `json:"inclusion_p50_ns"`
	InclusionP99NS       int64   `json:"inclusion_p99_ns"`
	InclusionP999NS      int64   `json:"inclusion_p999_ns"`
	InclusionMaxNS       int64   `json:"inclusion_max_ns"`
	ConsistencyP50NS     int64   `json:"consistency_p50_ns"`
	ConsistencyP99NS     int64   `json:"consistency_p99_ns"`
	ConsistencyP999NS    int64   `json:"consistency_p999_ns"`
	ConsistencyMaxNS     int64   `json:"consistency_max_ns"`
	ReceiptWithinTypical bool    `json:"receipt_within_typical_4k"`
	BudgetB7             bool    `json:"budget_b7"`
}

func (r *merkleReport) sanitize() {
	r.BuildMS = finiteFloat(r.BuildMS)
}

func runMerkle(args []string) int {
	fs := flag.NewFlagSet("merkle", flag.ContinueOnError)
	leaves := fs.Uint64("leaves", 1000000, "number of leaves")
	oldSize := fs.Uint64("old-size", 500000, "old tree size for consistency proof")
	leafIndex := fs.Uint64("leaf-index", 123456, "leaf index for inclusion proof")
	iterations := fs.Int("iterations", 2000, "verification iterations")
	emit := fs.String("emit", "", "directory to write offline verification artifacts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *leaves == 0 || *leafIndex >= *leaves || *oldSize == 0 || *oldSize >= *leaves {
		fmt.Fprintln(os.Stderr, "invalid merkle benchmark parameters")
		return 2
	}
	t0 := time.Now()
	tree := core.NewMerkleTreeCap(*leaves)
	for i := uint64(0); i < *leaves; i++ {
		tree.AppendLeaf(core.LeafHash(benchEntry(i)))
	}
	root := tree.Root()
	oldRoot, err := tree.RootAt(*oldSize)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	buildMS := float64(time.Since(t0).Nanoseconds()) / 1e6

	var path [core.MaxProofHashes][32]byte
	pn, err := tree.InclusionPath(*leafIndex, &path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	incPath := make([][32]byte, pn)
	copy(incPath, path[:pn])
	priv, pub := benchKey()
	entry := benchEntry(*leafIndex)
	incReceipt, err := core.BuildInclusionReceipt(entry, *leaves, *leafIndex, incPath, core.EmitAlg, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var cpath [core.MaxProofHashes][32]byte
	cn, err := tree.ConsistencyPath(*oldSize, &cpath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	conPath := make([][32]byte, cn)
	copy(conPath, cpath[:cn])
	conReceipt, err := core.BuildConsistencyReceipt(*oldSize, *leaves, oldRoot, root, conPath, core.EmitAlg, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Verify once before timing.
	gotRoot, verr := core.VerifyInclusionReceipt(incReceipt, entry, pub, core.DefaultSuitePolicy())
	if verr != nil || gotRoot != root {
		fmt.Fprintln(os.Stderr, "inclusion receipt self-check failed:", verr)
		return 1
	}
	if verr := core.VerifyConsistencyReceipt(conReceipt, oldRoot, root, pub, core.DefaultSuitePolicy()); verr != nil {
		fmt.Fprintln(os.Stderr, "consistency receipt self-check failed:", verr)
		return 1
	}
	incSamples := make([]int64, *iterations)
	for i := 0; i < *iterations; i++ {
		s := time.Now()
		_, _ = core.VerifyInclusionReceipt(incReceipt, entry, pub, core.DefaultSuitePolicy())
		incSamples[i] = time.Since(s).Nanoseconds()
	}
	conSamples := make([]int64, *iterations)
	for i := 0; i < *iterations; i++ {
		s := time.Now()
		_ = core.VerifyConsistencyReceipt(conReceipt, oldRoot, root, pub, core.DefaultSuitePolicy())
		conSamples[i] = time.Since(s).Nanoseconds()
	}
	ip50, ip99, ip999, imax := summarize(incSamples)
	cp50, cp99, cp999, cmax := summarize(conSamples)
	withinTypical := len(incReceipt) <= core.ReceiptTypicalBytes && len(conReceipt) <= core.ReceiptTypicalBytes
	rep := merkleReport{
		Host: runtime.GOOS + "/" + runtime.GOARCH, Leaves: *leaves, OldSize: *oldSize, LeafIndex: *leafIndex,
		BuildMS: buildMS, RootHex: hex.EncodeToString(root[:]), OldRootHex: hex.EncodeToString(oldRoot[:]),
		InclusionHashes: pn, InclusionReceipt: len(incReceipt),
		ConsistencyHashes: cn, ConsistencyReceipt: len(conReceipt), Iterations: *iterations,
		InclusionP50NS: ip50, InclusionP99NS: ip99, InclusionP999NS: ip999, InclusionMaxNS: imax,
		ConsistencyP50NS: cp50, ConsistencyP99NS: cp99, ConsistencyP999NS: cp999, ConsistencyMaxNS: cmax,
		ReceiptWithinTypical: withinTypical,
		BudgetB7:             ip99 <= 10000000 && cp99 <= 10000000 && withinTypical,
	}
	if *emit != "" {
		if err := emitArtifacts(*emit, entry, incReceipt, conReceipt, oldRoot, root, pub, rep); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	rep.sanitize()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.BudgetB7 {
		return 1
	}
	return 0
}

type metaArtifact struct {
	Leaves      uint64 `json:"leaves"`
	OldSize     uint64 `json:"old_size"`
	LeafIndex   uint64 `json:"leaf_index"`
	Alg         int64  `json:"alg"`
	Suite       string `json:"suite"`
	ReceiptIncl int    `json:"receipt_inclusion_bytes"`
	ReceiptCons int    `json:"receipt_consistency_bytes"`
}

func emitArtifacts(dir string, entry, incReceipt, conReceipt []byte, oldRoot, root [32]byte, pub ed25519.PublicKey, rep merkleReport) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{
		"entry.bin":                entry,
		"pubkey.bin":               pub,
		"receipt_inclusion.cbor":   incReceipt,
		"receipt_consistency.cbor": conReceipt,
		"old_root.bin":             oldRoot[:],
		"new_root.bin":             root[:],
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	meta := metaArtifact{
		Leaves: rep.Leaves, OldSize: rep.OldSize, LeafIndex: rep.LeafIndex, Alg: core.EmitAlg,
		Suite: "ed25519-rfc9162-sha256", ReceiptIncl: len(incReceipt), ReceiptCons: len(conReceipt),
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	return os.WriteFile(filepath.Join(dir, "meta.json"), mb, 0o644)
}

type verifyReport struct {
	Iterations        int   `json:"iterations"`
	InclusionP50NS    int64 `json:"inclusion_p50_ns"`
	InclusionP99NS    int64 `json:"inclusion_p99_ns"`
	InclusionP999NS   int64 `json:"inclusion_p999_ns"`
	InclusionMaxNS    int64 `json:"inclusion_max_ns"`
	ConsistencyP50NS  int64 `json:"consistency_p50_ns"`
	ConsistencyP99NS  int64 `json:"consistency_p99_ns"`
	ConsistencyP999NS int64 `json:"consistency_p999_ns"`
	ConsistencyMaxNS  int64 `json:"consistency_max_ns"`
	ReceiptInclBytes  int   `json:"receipt_inclusion_bytes"`
	ReceiptConsBytes  int   `json:"receipt_consistency_bytes"`
	Verified          bool  `json:"verified"`
	BudgetB7          bool  `json:"budget_b7"`
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "artifact directory emitted by rail-bench merkle --emit")
	iterations := fs.Int("iterations", 5000, "verification iterations")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "--dir is required")
		return 2
	}
	read := func(name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(*dir, name))
	}
	entry, err := read("entry.bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	pub, err := read("pubkey.bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	incReceipt, err := read("receipt_inclusion.cbor")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	conReceipt, err := read("receipt_consistency.cbor")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	oldRootB, err := read("old_root.bin")
	if err != nil || len(oldRootB) != 32 {
		fmt.Fprintln(os.Stderr, "old_root.bin missing or invalid")
		return 1
	}
	newRootB, err := read("new_root.bin")
	if err != nil || len(newRootB) != 32 {
		fmt.Fprintln(os.Stderr, "new_root.bin missing or invalid")
		return 1
	}
	var oldRoot, newRoot [32]byte
	copy(oldRoot[:], oldRootB)
	copy(newRoot[:], newRootB)
	policy := core.DefaultSuitePolicy()
	incSamples := make([]int64, *iterations)
	incOK := true
	for i := 0; i < *iterations; i++ {
		s := time.Now()
		root, verr := core.VerifyInclusionReceipt(incReceipt, entry, ed25519.PublicKey(pub), policy)
		incSamples[i] = time.Since(s).Nanoseconds()
		if verr != nil || root != newRoot {
			incOK = false
		}
	}
	conSamples := make([]int64, *iterations)
	conOK := true
	for i := 0; i < *iterations; i++ {
		s := time.Now()
		verr := core.VerifyConsistencyReceipt(conReceipt, oldRoot, newRoot, ed25519.PublicKey(pub), policy)
		conSamples[i] = time.Since(s).Nanoseconds()
		if verr != nil {
			conOK = false
		}
	}
	ip50, ip99, ip999, imax := summarize(incSamples)
	cp50, cp99, cp999, cmax := summarize(conSamples)
	rep := verifyReport{
		Iterations:     *iterations,
		InclusionP50NS: ip50, InclusionP99NS: ip99, InclusionP999NS: ip999, InclusionMaxNS: imax,
		ConsistencyP50NS: cp50, ConsistencyP99NS: cp99, ConsistencyP999NS: cp999, ConsistencyMaxNS: cmax,
		ReceiptInclBytes: len(incReceipt), ReceiptConsBytes: len(conReceipt),
		Verified: incOK && conOK,
		BudgetB7: incOK && conOK && ip99 <= 10000000 && cp99 <= 10000000 &&
			len(incReceipt) <= core.ReceiptTypicalBytes && len(conReceipt) <= core.ReceiptTypicalBytes,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.Verified || !rep.BudgetB7 {
		return 1
	}
	return 0
}

func benchKeyN(base byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = base + byte(i*7)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func benchReceiptPayloads(n int) [][]byte {
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		var idem [16]byte
		binary.LittleEndian.PutUint64(idem[0:8], uint64(i+1))
		idem[15] = 0x5a
		e := &core.ReceiptEntry{
			Sequence:       uint64(i + 1),
			FencingToken:   uint64(i + 1),
			IdempotencyKey: idem,
			AuthorityEpoch: 1,
			OutcomeCode:    core.OutcomeCommitted,
		}
		for j := range e.ActionDigest {
			e.ActionDigest[j] = byte(j + i)
			e.DecisionDigest[j] = byte(j + 3)
			e.PolicyHash[j] = byte(j + 7)
		}
		raw, err := core.EncodeReceiptEntryAlloc(e)
		if err != nil {
			panic(err)
		}
		out = append(out, raw)
	}
	return out
}

type walWindowReport struct {
	Window       int   `json:"window"`
	Requests     int   `json:"requests"`
	P50NS        int64 `json:"p50_ns"`
	P99NS        int64 `json:"p99_ns"`
	P999NS       int64 `json:"p999_ns"`
	MaxNS        int64 `json:"max_ns"`
	WithinBudget bool  `json:"within_budget"`
}

type walReport struct {
	Host            string            `json:"host"`
	GoVersion       string            `json:"go_version"`
	CPUs            int               `json:"cpus"`
	Rate            int               `json:"rate"`
	WindowSec       int               `json:"window_sec"`
	Windows         int               `json:"windows"`
	Producers       int               `json:"producers"`
	PayloadBytes    int               `json:"payload_bytes"`
	LingerTicks     uint64            `json:"linger_ticks"`
	WindowResults   []walWindowReport `json:"windows_results"`
	MaxBatch        int               `json:"max_batch"`
	GroupCommitted  uint64            `json:"group_committed"`
	GroupBatches    uint64            `json:"group_batches"`
	GroupDeniedFull uint64            `json:"group_denied_full"`
	WALEntries      uint64            `json:"wal_entries"`
	WALBytes        int64             `json:"wal_bytes"`
	StopAdmission   bool              `json:"stop_admission"`
	BudgetB3        bool              `json:"budget_b3"`

	SatProducers       int    `json:"sat_producers"`
	SatCommitted       uint64 `json:"sat_committed"`
	SatDenied          uint64 `json:"sat_denied"`
	SatOtherErrors     uint64 `json:"sat_other_errors"`
	SatQueueMaxEntries int    `json:"sat_queue_max_entries"`
	SatQueueMaxBytes   int    `json:"sat_queue_max_bytes"`
	SatMaxBatch        int    `json:"sat_max_batch"`
	SatWALEntries      uint64 `json:"sat_wal_entries"`
	SatQueueBounded    bool   `json:"sat_queue_bounded"`
	SatDeniedPositive  bool   `json:"sat_denied_positive"`

	PipelineProducers            int    `json:"pipeline_producers"`
	PipelineCommitted            uint64 `json:"pipeline_committed"`
	PipelineDenied               uint64 `json:"pipeline_denied"`
	PipelineOtherErrors          uint64 `json:"pipeline_other_errors"`
	PipelineEffects              int    `json:"pipeline_effects"`
	PipelineDurable              uint64 `json:"pipeline_durable"`
	PipelineLogSize              uint64 `json:"pipeline_log_size"`
	PipelineAdmissionPeakEntries int    `json:"pipeline_admission_peak_entries"`
	PipelineAdmissionPeakBytes   int    `json:"pipeline_admission_peak_bytes"`
	PipelineAdmissionDenied      uint64 `json:"pipeline_admission_denied"`
	EffectEqualsDurable          bool   `json:"effect_equals_durable"`
	BudgetB4                     bool   `json:"budget_b4"`
}

func runWAL(args []string) int {
	fs := flag.NewFlagSet("wal", flag.ContinueOnError)
	rate := fs.Int("rate", 1000, "aggregate durable commits per second")
	windowSec := fs.Int("window-sec", 10, "seconds per B3 window")
	windows := fs.Int("windows", 3, "number of B3 windows")
	producers := fs.Int("producers", 4, "concurrent group-commit producers")
	satProducers := fs.Int("sat-producers", 6000, "concurrent producers for B4 queue saturation")
	satDelayMS := fs.Uint64("sat-delay-ms", 2, "WAL sync delay instrumentation for saturation phase")
	pipeProducers := fs.Int("pipeline-producers", 2048, "concurrent pipeline submissions for B4 admission saturation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *rate < 1 || *windowSec < 1 || *windows < 1 || *producers < 1 || *satProducers < 1 || *pipeProducers < 1 {
		fmt.Fprintln(os.Stderr, "invalid wal benchmark parameters")
		return 2
	}
	dir, err := os.MkdirTemp("", "rail-bench-wal-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)

	payloads := benchReceiptPayloads(256)
	rep := walReport{
		Host: runtime.GOOS + "/" + runtime.GOARCH, GoVersion: runtime.Version(), CPUs: runtime.NumCPU(),
		Rate: *rate, WindowSec: *windowSec, Windows: *windows, Producers: *producers,
		PayloadBytes: len(payloads[0]), LingerTicks: 0, SatProducers: *satProducers,
		PipelineProducers: *pipeProducers,
	}

	// ---- B3: real-file group-commit durable receipt latency windows ----
	b3Path := filepath.Join(dir, "b3.wal")
	wal3, _, werr := core.OpenWAL(b3Path, core.WALOptions{})
	if werr != nil {
		fmt.Fprintln(os.Stderr, werr)
		return 1
	}
	sink3, serr := core.NewGroupCommitSink(core.GroupCommitConfig{WAL: wal3})
	if serr != nil {
		fmt.Fprintln(os.Stderr, serr)
		return 1
	}
	perProducer := (*rate * *windowSec) / *producers
	if perProducer < 1 {
		perProducer = 1
	}
	total := perProducer * *producers
	rep.WindowResults = make([]walWindowReport, 0, *windows)
	allWithin := true
	consecutiveOver := 0
	stopAdmission := false
	interval := time.Duration(int64(time.Second) * int64(*producers) / int64(*rate))
	for w := 0; w < *windows; w++ {
		samples := make([][]int64, *producers)
		var wg sync.WaitGroup
		start := time.Now()
		for p := 0; p < *producers; p++ {
			wg.Add(1)
			go func(pid int) {
				defer wg.Done()
				local := make([]int64, 0, perProducer)
				for i := 0; i < perProducer; i++ {
					target := start.Add(time.Duration(i) * interval)
					if d := time.Until(target); d > 0 {
						time.Sleep(d)
					}
					payload := payloads[(pid*perProducer+i)&255]
					t0 := time.Now()
					aerr := sink3.Append(payload)
					el := time.Since(t0).Nanoseconds()
					if aerr == nil {
						local = append(local, el)
					}
				}
				samples[pid] = local
			}(p)
		}
		wg.Wait()
		merged := make([]int64, 0, total)
		for _, s := range samples {
			merged = append(merged, s...)
		}
		p50, p99, p999, mx := summarize(merged)
		within := len(merged) == total && p50 <= 2000000 && p99 <= 10000000 && p999 <= 50000000
		if !within {
			allWithin = false
		}
		if p999 > 50000000 {
			consecutiveOver++
			if consecutiveOver >= 3 {
				stopAdmission = true
			}
		} else {
			consecutiveOver = 0
		}
		rep.WindowResults = append(rep.WindowResults, walWindowReport{
			Window: w, Requests: len(merged), P50NS: p50, P99NS: p99, P999NS: p999, MaxNS: mx, WithinBudget: within,
		})
	}
	gcStats := sink3.Stats()
	if cerr := sink3.Close(); cerr != nil {
		fmt.Fprintln(os.Stderr, cerr)
		return 1
	}
	wal3Stats := wal3.Stats()
	if cerr := wal3.Close(); cerr != nil {
		fmt.Fprintln(os.Stderr, cerr)
		return 1
	}
	rep.MaxBatch = gcStats.MaxBatch
	rep.GroupCommitted = gcStats.Committed
	rep.GroupBatches = gcStats.Batches
	rep.GroupDeniedFull = gcStats.DeniedFull
	rep.WALEntries = wal3Stats.Entries
	rep.WALBytes = wal3Stats.Bytes
	rep.StopAdmission = stopAdmission
	rep.BudgetB3 = allWithin && !stopAdmission && rep.MaxBatch <= 64 && rep.MaxBatch >= 1 && rep.WALEntries == gcStats.Committed && gcStats.DeniedFull == 0

	// ---- B4a: group-commit queue saturation with bounded queue ----
	satPath := filepath.Join(dir, "sat.wal")
	walSat, _, werr := core.OpenWAL(satPath, core.WALOptions{SyncDelayTicks: *satDelayMS})
	if werr != nil {
		fmt.Fprintln(os.Stderr, werr)
		return 1
	}
	sinkSat, serr := core.NewGroupCommitSink(core.GroupCommitConfig{WAL: walSat})
	if serr != nil {
		fmt.Fprintln(os.Stderr, serr)
		return 1
	}
	var satCommitted, satDenied, satOther atomic.Uint64
	var satWG sync.WaitGroup
	satStart := make(chan struct{})
	for i := 0; i < *satProducers; i++ {
		satWG.Add(1)
		go func(idx int) {
			defer satWG.Done()
			<-satStart
			aerr := sinkSat.Append(payloads[idx&255])
			if aerr == nil {
				satCommitted.Add(1)
				return
			}
			if ce, ok := aerr.(*core.Error); ok && ce.Code == core.ErrResourceExhausted {
				satDenied.Add(1)
				return
			}
			satOther.Add(1)
		}(i)
	}
	close(satStart)
	satWG.Wait()
	satStats := sinkSat.Stats()
	if cerr := sinkSat.Close(); cerr != nil {
		fmt.Fprintln(os.Stderr, cerr)
		return 1
	}
	satWALStats := walSat.Stats()
	if cerr := walSat.Close(); cerr != nil {
		fmt.Fprintln(os.Stderr, cerr)
		return 1
	}
	rep.SatCommitted = satCommitted.Load()
	rep.SatDenied = satDenied.Load()
	rep.SatOtherErrors = satOther.Load()
	rep.SatQueueMaxEntries = satStats.QueueMaxEntries
	rep.SatQueueMaxBytes = satStats.QueueMaxBytes
	rep.SatMaxBatch = satStats.MaxBatch
	rep.SatWALEntries = satWALStats.Entries
	rep.SatQueueBounded = satStats.QueueMaxEntries <= 4096 && satStats.QueueMaxBytes <= 8<<20 && satStats.MaxBatch <= 64
	rep.SatDeniedPositive = rep.SatDenied > 0
	satOK := rep.SatQueueBounded && rep.SatDeniedPositive && rep.SatOtherErrors == 0 &&
		rep.SatCommitted == rep.SatWALEntries && rep.SatCommitted == satStats.Committed

	// ---- B4b: pipeline admission saturation and effect==durable ----
	pipeOK := false
	{
		pipePath := filepath.Join(dir, "pipeline.wal")
		walP, _, oerr := core.OpenWAL(pipePath, core.WALOptions{})
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr)
			return 1
		}
		attPub, attPriv := benchKeyN(0x11)
		logPub, logPriv := benchKeyN(0x22)
		var workload, secretID [16]byte
		var measurement [32]byte
		for i := 0; i < 16; i++ {
			workload[i] = byte(0x30 + i)
			secretID[i] = byte(0x50 + i)
		}
		for i := 0; i < 32; i++ {
			measurement[i] = byte(0x70 + i)
		}
		const baseTick uint64 = 1000
		verifier, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
			TrustedKeys: []ed25519.PublicKey{attPub}, ReferenceMeasurements: [][32]byte{measurement},
		})
		if verr != nil {
			fmt.Fprintln(os.Stderr, verr)
			return 1
		}
		cust, cerr := core.NewCustodian(core.CustodianConfig{})
		if cerr != nil {
			fmt.Fprintln(os.Stderr, cerr)
			return 1
		}
		if rerr := cust.RegisterSecret(secretID, []byte("rail-bench-secret-value-0123456789"), "Authorization", "Bearer ", []string{"api.example.test"}, baseTick); rerr != nil {
			fmt.Fprintln(os.Stderr, rerr)
			return 1
		}
		reqs := make([]*core.PipelineRequest, 0, *pipeProducers)
		buildFailed := false
		for i := 0; i < *pipeProducers; i++ {
			nonce, _, cerr := verifier.Challenge(workload, baseTick)
			if cerr != nil {
				buildFailed = true
				break
			}
			ev, serr := core.SignAttestationEvidence(&core.AttestationEvidence{
				WorkloadID: workload, Measurement: measurement, Nonce: nonce,
				IssuedTick: baseTick, ExpiresTick: baseTick + 300000,
			}, attPriv)
			if serr != nil {
				buildFailed = true
				break
			}
			result, verr := verifier.Verify(ev, baseTick)
			if verr != nil {
				buildFailed = true
				break
			}
			var idem [16]byte
			var rd [32]byte
			binary.LittleEndian.PutUint64(idem[0:8], uint64(i+1))
			idem[15] = 0xab
			binary.LittleEndian.PutUint64(rd[0:8], uint64(i+1))
			rd[31] = 0xcd
			egress := &core.EgressRequest{
				Method: core.EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/bench",
				Headers: []core.EgressHeader{{Name: "x-client", Value: "bench"}}, Body: []byte("bench-body"),
				WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: rd,
			}
			lease, lerr := cust.IssueLease(result, core.LeaseRequest{
				WorkloadID: workload, SecretID: secretID, RequestDigest: rd, IdempotencyKey: idem,
				FencingToken: uint64(i + 1), PolicyEpoch: 1, AuthorityEpoch: 1,
			}, baseTick)
			if lerr != nil {
				buildFailed = true
				break
			}
			reqs = append(reqs, &core.PipelineRequest{
				WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: rd,
				ActionDigest: rd, DecisionDigest: rd, PolicyHash: rd,
				FencingToken: uint64(i + 1), PolicyEpoch: 1, AuthorityEpoch: 1, LeaseToken: lease, Egress: egress,
			})
		}
		var witnesses []core.CheckpointWitness
		var wPubs []ed25519.PublicKey
		for i := 0; i < 3; i++ {
			wPub, wPriv := benchKeyN(byte(0x51 + i*16))
			lw, werr := core.NewLocalWitness(wPriv, nil)
			if werr != nil {
				buildFailed = true
				break
			}
			wPubs = append(wPubs, wPub)
			witnesses = append(witnesses, lw)
		}
		if !buildFailed {
			log, lerr := core.NewReceiptLog(core.ReceiptLogConfig{
				Sink: &core.MemorySink{}, LogSigner: logPriv, LogPub: logPub,
				WitnessPubs: wPubs, Suite: core.DefaultSuitePolicy(), CheckpointEntries: core.CheckpointMaxEntries,
			})
			if lerr != nil {
				buildFailed = true
			} else if coord, cerr := core.NewCheckpointCoordinator(core.CheckpointCoordinatorConfig{
				Log: log, LogSigner: logPriv, Witnesses: witnesses, WitnessPubs: wPubs,
			}); cerr != nil {
				buildFailed = true
			} else {
				adm, aerr := core.NewAdmissionController(core.AdmissionConfig{})
				if aerr != nil {
					buildFailed = true
				} else {
					sender := core.NewMemorySender(nil)
					pipe, _, perr := core.OpenEgressPipeline(core.EgressPipelineConfig{
						Log: log, WAL: walP, Admission: adm, Injector: cust, Sender: sender, Coordinator: coord,
						Tick: core.FuncTick(func() uint64 { return baseTick }),
					})
					if perr != nil {
						buildFailed = true
					} else {
						var pCommitted, pDenied, pOther atomic.Uint64
						var pwg sync.WaitGroup
						pstart := make(chan struct{})
						for _, r := range reqs {
							pwg.Add(1)
							go func(req *core.PipelineRequest) {
								defer pwg.Done()
								<-pstart
								_, err := pipe.Submit(req)
								if err == nil {
									pCommitted.Add(1)
									return
								}
								if err.Code == core.ErrResourceExhausted {
									pDenied.Add(1)
									return
								}
								pOther.Add(1)
							}(r)
						}
						close(pstart)
						pwg.Wait()
						pStats := pipe.Stats()
						admStats := adm.Stats()
						walStats := walP.Stats()
						rep.PipelineCommitted = pCommitted.Load()
						rep.PipelineDenied = pDenied.Load()
						rep.PipelineOtherErrors = pOther.Load()
						rep.PipelineEffects = sender.Applied()
						rep.PipelineDurable = walStats.Entries
						rep.PipelineLogSize = log.Size()
						rep.PipelineAdmissionPeakEntries = admStats.PeakEntries
						rep.PipelineAdmissionPeakBytes = admStats.PeakBytes
						rep.PipelineAdmissionDenied = admStats.DeniedFull
						rep.EffectEqualsDurable = uint64(sender.Applied()) == walStats.Entries &&
							walStats.Entries == log.Size() && rep.PipelineCommitted == walStats.Entries &&
							pStats.Committed == walStats.Entries
						pipeOK = rep.EffectEqualsDurable && rep.PipelineDenied > 0 && rep.PipelineOtherErrors == 0 &&
							rep.PipelineCommitted > 0 &&
							admStats.PeakEntries <= 4096 && admStats.PeakBytes <= 1<<20 &&
							admStats.DeniedFull == rep.PipelineDenied
						pipe.Close()
					}
				}
			}
		}
		cust.Close()
		walP.Close()
	}
	rep.BudgetB4 = satOK && pipeOK
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.BudgetB3 || !rep.BudgetB4 {
		return 1
	}
	return 0
}

type checkpointReport struct {
	Host                  string `json:"host"`
	Iterations            int    `json:"iterations"`
	Checkpoints           uint64 `json:"checkpoints"`
	MaxEntriesBetween     uint64 `json:"max_entries_between_checkpoints"`
	MaxIntervalTicks      uint64 `json:"max_interval_ticks"`
	WitnessTimeoutTicks   uint64 `json:"witness_timeout_ticks"`
	Quorum                int    `json:"quorum"`
	P50NS                 int64  `json:"quorum_p50_ns"`
	P99NS                 int64  `json:"quorum_p99_ns"`
	P999NS                int64  `json:"quorum_p999_ns"`
	MaxNS                 int64  `json:"quorum_max_ns"`
	ScheduleEntriesOK     bool   `json:"schedule_entries_ok"`
	WindowDueOK           bool   `json:"window_due_ok"`
	MissingQuorumDenied   bool   `json:"missing_quorum_denied"`
	BlockedMutationDenied bool   `json:"blocked_mutation_denied"`
	BudgetB8              bool   `json:"budget_b8"`
}

func runCheckpoint(args []string) int {
	fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	iterations := fs.Int("iterations", 50, "number of 64-entry checkpoint rounds")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *iterations < 1 {
		fmt.Fprintln(os.Stderr, "invalid checkpoint iterations")
		return 2
	}
	logPub, logPriv := benchKeyN(0x41)
	wPubs := make([]ed25519.PublicKey, 3)
	wPrivs := make([]ed25519.PrivateKey, 3)
	wits := make([]core.CheckpointWitness, 3)
	for i := 0; i < 3; i++ {
		pu, pr := benchKeyN(byte(0x61 + i*16))
		wPubs[i] = pu
		wPrivs[i] = pr
		lw, err := core.NewLocalWitness(pr, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		wits[i] = lw
	}
	log, err := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: &core.MemorySink{}, LogSigner: logPriv, LogPub: logPub, WitnessPubs: wPubs, CheckpointEntries: 64,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	coord, err := core.NewCheckpointCoordinator(core.CheckpointCoordinatorConfig{
		Log: log, LogSigner: logPriv, Witnesses: wits, WitnessPubs: wPubs,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	samples := make([]int64, 0, *iterations)
	maxBetween := uint64(0)
	scheduleOK := true
	var tick uint64 = 1000
	for it := 0; it < *iterations; it++ {
		for j := 0; j < 64; j++ {
			seq := log.NextSequence()
			entry := &core.ReceiptEntry{
				PrevEntryHash: log.LastLeafHash(), Sequence: seq,
				FencingToken: seq, AuthorityEpoch: 1, OutcomeCode: core.OutcomeCommitted,
			}
			var idem [16]byte
			binary.LittleEndian.PutUint64(idem[0:8], seq)
			entry.IdempotencyKey = idem
			for k := range entry.ActionDigest {
				entry.ActionDigest[k] = byte(k) + byte(seq)
				entry.DecisionDigest[k] = byte(k) + 1
				entry.PolicyHash[k] = byte(k) + 2
			}
			if _, aerr := log.AppendDurable(entry); aerr != nil {
				fmt.Fprintln(os.Stderr, aerr)
				return 1
			}
			tick++
			coord.NotifyAppend(tick)
		}
		if !coord.Due(tick) {
			scheduleOK = false
		}
		if e := coord.EntriesSince(); e > maxBetween {
			maxBetween = e
		}
		t0 := time.Now()
		bundle, merr := coord.MaybeCheckpoint(tick)
		elapsed := time.Since(t0).Nanoseconds()
		if merr != nil || len(bundle) == 0 {
			fmt.Fprintln(os.Stderr, "checkpoint failed:", merr)
			return 1
		}
		samples = append(samples, elapsed)
	}
	st := coord.Stats()
	if st.Checkpoints != uint64(*iterations) || coord.EntriesSince() != 0 {
		scheduleOK = false
	}
	p50, p99, p999, mx := summarize(samples)

	// Tick-window schedule: 1 entry, due at 1000 ticks.
	windowOK := false
	{
		wlog, lerr := core.NewReceiptLog(core.ReceiptLogConfig{
			Sink: &core.MemorySink{}, LogSigner: logPriv, LogPub: logPub, WitnessPubs: wPubs, CheckpointEntries: 64,
		})
		if lerr == nil {
			wc, cerr := core.NewCheckpointCoordinator(core.CheckpointCoordinatorConfig{
				Log: wlog, LogSigner: logPriv, Witnesses: wits, WitnessPubs: wPubs,
			})
			if cerr == nil {
				entry := &core.ReceiptEntry{Sequence: 1, FencingToken: 1, AuthorityEpoch: 1, OutcomeCode: core.OutcomeCommitted}
				entry.IdempotencyKey[0] = 9
				if _, aerr := wlog.AppendDurable(entry); aerr == nil {
					wc.NotifyAppend(5000)
					notBefore := !wc.Due(5999)
					dueAt := wc.Due(6000)
					b, merr := wc.MaybeCheckpoint(6000)
					windowOK = notBefore && dueAt && merr == nil && len(b) > 0
				}
			}
		}
	}

	// Missing quorum and blocked mutation denial.
	missingDenied := false
	blockedDenied := false
	{
		mlog, lerr := core.NewReceiptLog(core.ReceiptLogConfig{
			Sink: &core.MemorySink{}, LogSigner: logPriv, LogPub: logPub, WitnessPubs: wPubs, CheckpointEntries: 64,
		})
		if lerr == nil {
			good, _ := core.NewLocalWitness(wPrivs[0], nil)
			mwits := []core.CheckpointWitness{good, benchFailWitness{core.ErrWitnessTimeout}, benchFailWitness{core.ErrCustodianDenied}}
			mc, cerr := core.NewCheckpointCoordinator(core.CheckpointCoordinatorConfig{
				Log: mlog, LogSigner: logPriv, Witnesses: mwits, WitnessPubs: wPubs, MaxEntries: 1,
			})
			if cerr == nil {
				entry := &core.ReceiptEntry{Sequence: 1, FencingToken: 1, AuthorityEpoch: 1, OutcomeCode: core.OutcomeCommitted}
				entry.IdempotencyKey[0] = 10
				if _, aerr := mlog.AppendDurable(entry); aerr == nil {
					mc.NotifyAppend(7000)
					_, merr := mc.MaybeCheckpoint(7000)
					missingDenied = merr != nil
					berr := mc.BeforeMutation(7001)
					blockedDenied = berr != nil && berr.Code == core.ErrCheckpointNoQuorum
				}
			}
		}
	}
	rep := checkpointReport{
		Host: runtime.GOOS + "/" + runtime.GOARCH, Iterations: *iterations,
		Checkpoints: st.Checkpoints, MaxEntriesBetween: maxBetween,
		MaxIntervalTicks: core.CheckpointMaxIntervalTicks, WitnessTimeoutTicks: core.CheckpointWitnessTimeout, Quorum: 2,
		P50NS: p50, P99NS: p99, P999NS: p999, MaxNS: mx,
		ScheduleEntriesOK: scheduleOK, WindowDueOK: windowOK,
		MissingQuorumDenied: missingDenied, BlockedMutationDenied: blockedDenied,
		BudgetB8: scheduleOK && windowOK && missingDenied && blockedDenied &&
			maxBetween <= 64 && p99 <= int64(10*time.Second) && st.Checkpoints == uint64(*iterations),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.BudgetB8 {
		return 1
	}
	return 0
}

type benchFailWitness struct {
	code string
}

func (f benchFailWitness) Cosign(body []byte, deadlineTick uint64) ([]byte, *core.Error) {
	return nil, &core.Error{Code: f.code, Detail: "bench witness failure"}
}

type custodianReport struct {
	Host                string `json:"host"`
	Iterations          int    `json:"iterations"`
	LeaseP50NS          int64  `json:"lease_p50_ns"`
	LeaseP99NS          int64  `json:"lease_p99_ns"`
	LeaseP999NS         int64  `json:"lease_p999_ns"`
	LeaseMaxNS          int64  `json:"lease_max_ns"`
	JITP50NS            int64  `json:"jit_p50_ns"`
	JITP99NS            int64  `json:"jit_p99_ns"`
	JITP999NS           int64  `json:"jit_p999_ns"`
	JITMaxNS            int64  `json:"jit_max_ns"`
	MemoryLockedSecrets int    `json:"memory_locked_secrets"`
	SecretCount         int    `json:"secret_count"`
	LeakFindings        int    `json:"leak_findings"`
	RedactedResponses   int    `json:"redacted_responses"`
	MaxAttestationTicks uint64 `json:"max_attestation_freshness_ticks"`
	MaxLeaseTTLTicks    uint64 `json:"max_secret_lease_ttl_ticks"`
	MaxRotationAgeTicks uint64 `json:"max_secret_rotation_age_ticks"`
	ExpiredAttestation  bool   `json:"expired_attestation_denied"`
	MismatchMeasurement bool   `json:"mismatched_measurement_denied"`
	UnknownSecret       bool   `json:"unknown_secret_denied"`
	ExpiredLease        bool   `json:"expired_lease_denied"`
	ReplayedLease       bool   `json:"replayed_lease_denied"`
	RotationOverdue     bool   `json:"rotation_overdue_denied"`
	ErrorsLeakFree      bool   `json:"errors_leak_free"`
	BudgetB9            bool   `json:"budget_b9"`
}

func runCustodian(args []string) int {
	fs := flag.NewFlagSet("custodian", flag.ContinueOnError)
	iterations := fs.Int("iterations", 2000, "attestation+lease+JIT iterations")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *iterations < 1 {
		fmt.Fprintln(os.Stderr, "invalid custodian iterations")
		return 2
	}
	attPub, attPriv := benchKeyN(0x13)
	var workload, secretID, unknownSecret [16]byte
	var measurement, otherMeasurement [32]byte
	for i := 0; i < 16; i++ {
		workload[i] = byte(0x21 + i)
		secretID[i] = byte(0x31 + i)
		unknownSecret[i] = byte(0x91 + i)
	}
	for i := 0; i < 32; i++ {
		measurement[i] = byte(0x41 + i)
		otherMeasurement[i] = byte(0x81 + i)
	}
	secretMaterial := []byte("rail-bench-secret-value-0123456789")
	verifier, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{attPub}, ReferenceMeasurements: [][32]byte{measurement},
	})
	if verr != nil {
		fmt.Fprintln(os.Stderr, verr)
		return 1
	}
	cust, cerr := core.NewCustodian(core.CustodianConfig{})
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr)
		return 1
	}
	defer cust.Close()
	const baseTick uint64 = 1000
	if rerr := cust.RegisterSecret(secretID, secretMaterial, "Authorization", "Bearer ", []string{"api.example.test"}, baseTick); rerr != nil {
		fmt.Fprintln(os.Stderr, rerr)
		return 1
	}
	echoSender := core.NewMemorySender(func(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
		var val []byte
		for _, h := range req.Headers {
			if h.Name == "Authorization" {
				val = h.Value
			}
		}
		return core.UpstreamResponse{
			Status: 200,
			Headers: []core.EgressHeader{
				{Name: "x-echo", Value: string(val)},
				{Name: "www-authenticate", Value: "Bearer " + string(val)},
			},
			Body: append([]byte("echo:"), val...),
		}, nil
	})
	leaseSamples := make([]int64, 0, *iterations)
	jitSamples := make([]int64, 0, *iterations)
	leaks := 0
	redacted := 0
	for i := 0; i < *iterations; i++ {
		tick := baseTick + uint64(i)
		nonce, _, nerr := verifier.Challenge(workload, tick)
		if nerr != nil {
			fmt.Fprintln(os.Stderr, nerr)
			return 1
		}
		ev, serr := core.SignAttestationEvidence(&core.AttestationEvidence{
			WorkloadID: workload, Measurement: measurement, Nonce: nonce,
			IssuedTick: tick, ExpiresTick: tick + 300000,
		}, attPriv)
		if serr != nil {
			fmt.Fprintln(os.Stderr, serr)
			return 1
		}
		result, verr := verifier.Verify(ev, tick)
		if verr != nil {
			fmt.Fprintln(os.Stderr, verr)
			return 1
		}
		var idem [16]byte
		var rd [32]byte
		binary.LittleEndian.PutUint64(idem[0:8], uint64(i+1))
		idem[15] = 0xee
		binary.LittleEndian.PutUint64(rd[0:8], uint64(i+1))
		rd[31] = 0xdd
		egress := &core.EgressRequest{
			Method: core.EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/echo",
			Headers: []core.EgressHeader{{Name: "x-client", Value: "bench"}}, Body: []byte("ping"),
			WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: rd,
		}
		t0 := time.Now()
		lease, lerr := cust.IssueLease(result, core.LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: rd, IdempotencyKey: idem,
			FencingToken: uint64(i + 1), PolicyEpoch: 1, AuthorityEpoch: 1,
		}, tick)
		leaseSamples = append(leaseSamples, time.Since(t0).Nanoseconds())
		if lerr != nil {
			fmt.Fprintln(os.Stderr, lerr)
			return 1
		}
		t1 := time.Now()
		res, uerr := cust.UseLease(lease, egress, echoSender, tick)
		jitSamples = append(jitSamples, time.Since(t1).Nanoseconds())
		if uerr != nil {
			fmt.Fprintln(os.Stderr, uerr)
			return 1
		}
		if string(res.Body) == "echo:[REDACTED]" {
			redacted++
		}
		if core.ContainsSecretBytes(lease, secretMaterial) || core.ContainsSecretBytes(res.Body, secretMaterial) ||
			core.ContainsSecretBytes(res.Encoded, secretMaterial) {
			leaks++
		}
		for _, h := range res.Headers {
			if core.ContainsSecretBytes([]byte(h.Value), secretMaterial) {
				leaks++
			}
		}
		if leaks > 0 {
			break
		}
	}
	lp50, lp99, lp999, lmax := summarize(leaseSamples)
	jp50, jp99, jp999, jmax := summarize(jitSamples)

	// Negative checks.
	expiredAtt := false
	mismatchAtt := false
	unknownSec := false
	expiredLease := false
	replayedLease := false
	rotationOverdue := false
	errorsLeakFree := true
	checkErr := func(err *core.Error, code string) bool {
		if err == nil {
			return false
		}
		if core.ContainsSecretBytes([]byte(err.Error()), secretMaterial) {
			errorsLeakFree = false
		}
		return err.Code == code
	}
	// expired attestation
	{
		nonce, _, _ := verifier.Challenge(workload, baseTick)
		ev, _ := core.SignAttestationEvidence(&core.AttestationEvidence{
			WorkloadID: workload, Measurement: measurement, Nonce: nonce, IssuedTick: baseTick, ExpiresTick: baseTick + 1000,
		}, attPriv)
		_, err := verifier.Verify(ev, baseTick+2000)
		expiredAtt = checkErr(err, core.ErrAttestationExpired)
	}
	// mismatched measurement
	{
		nonce, _, _ := verifier.Challenge(workload, baseTick)
		ev, _ := core.SignAttestationEvidence(&core.AttestationEvidence{
			WorkloadID: workload, Measurement: otherMeasurement, Nonce: nonce, IssuedTick: baseTick, ExpiresTick: baseTick + 10000,
		}, attPriv)
		_, err := verifier.Verify(ev, baseTick)
		mismatchAtt = checkErr(err, core.ErrAttestationInvalid)
	}
	// helper for fresh attestation
	freshResult := func(tick uint64) *core.AttestationResult {
		nonce, _, _ := verifier.Challenge(workload, tick)
		ev, _ := core.SignAttestationEvidence(&core.AttestationEvidence{
			WorkloadID: workload, Measurement: measurement, Nonce: nonce, IssuedTick: tick, ExpiresTick: tick + 300000,
		}, attPriv)
		r, _ := verifier.Verify(ev, tick)
		return r
	}
	// unknown secret
	{
		res := freshResult(baseTick)
		var idem [16]byte
		var rd [32]byte
		idem[0] = 0xa1
		rd[0] = 0xa2
		_, err := cust.IssueLease(res, core.LeaseRequest{
			WorkloadID: workload, SecretID: unknownSecret, RequestDigest: rd, IdempotencyKey: idem,
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}, baseTick)
		unknownSec = checkErr(err, core.ErrSecretNotFound)
	}
	// expired lease and replayed lease
	{
		var idem [16]byte
		var rd [32]byte
		idem[0] = 0xb1
		rd[0] = 0xb2
		egress := &core.EgressRequest{
			Method: core.EgressMethodGET, Scheme: 1, Host: "api.example.test", Port: 443, Path: "/v1/x",
			WorkloadID: workload, SecretID: secretID, IdempotencyKey: idem, RequestDigest: rd,
		}
		res := freshResult(baseTick)
		lease, lerr := cust.IssueLease(res, core.LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: rd, IdempotencyKey: idem,
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}, baseTick)
		if lerr == nil {
			_, err := cust.UseLease(lease, egress, echoSender, baseTick+core.DefaultSecretLeaseTTL)
			expiredLease = checkErr(err, core.ErrSecretLeaseExpired)
		}
		var idem2 [16]byte
		var rd2 [32]byte
		idem2[0] = 0xb3
		rd2[0] = 0xb4
		eg2 := *egress
		eg2.IdempotencyKey = idem2
		eg2.RequestDigest = rd2
		res2 := freshResult(baseTick)
		l2, e2 := cust.IssueLease(res2, core.LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: rd2, IdempotencyKey: idem2,
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}, baseTick)
		if e2 == nil {
			if _, u2 := cust.UseLease(l2, &eg2, echoSender, baseTick); u2 == nil {
				_, u3 := cust.UseLease(l2, &eg2, echoSender, baseTick)
				replayedLease = checkErr(u3, core.ErrSecretLeaseReplayed)
			}
		}
	}
	// rotation overdue
	{
		late := baseTick + core.MaxSecretRotationAge + 1
		var idem [16]byte
		var rd [32]byte
		idem[0] = 0xc1
		rd[0] = 0xc2
		res := freshResult(late)
		_, err := cust.IssueLease(res, core.LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: rd, IdempotencyKey: idem,
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}, late)
		rotationOverdue = checkErr(err, core.ErrSecretRotationOverdue)
	}
	locked := cust.MemoryLockedCount()
	secrets := cust.SecretCount()
	rep := custodianReport{
		Host: runtime.GOOS + "/" + runtime.GOARCH, Iterations: *iterations,
		LeaseP50NS: lp50, LeaseP99NS: lp99, LeaseP999NS: lp999, LeaseMaxNS: lmax,
		JITP50NS: jp50, JITP99NS: jp99, JITP999NS: jp999, JITMaxNS: jmax,
		MemoryLockedSecrets: locked, SecretCount: secrets, LeakFindings: leaks, RedactedResponses: redacted,
		MaxAttestationTicks: core.MaxAttestationFreshness, MaxLeaseTTLTicks: core.MaxSecretLeaseTTL,
		MaxRotationAgeTicks: core.MaxSecretRotationAge,
		ExpiredAttestation:  expiredAtt, MismatchMeasurement: mismatchAtt, UnknownSecret: unknownSec,
		ExpiredLease: expiredLease, ReplayedLease: replayedLease, RotationOverdue: rotationOverdue,
		ErrorsLeakFree: errorsLeakFree,
	}
	rep.BudgetB9 = expiredAtt && mismatchAtt && unknownSec && expiredLease && replayedLease && rotationOverdue &&
		errorsLeakFree && leaks == 0 && redacted == *iterations && locked == secrets && secrets == 1 &&
		rep.MaxAttestationTicks <= 300000 && rep.MaxLeaseTTLTicks <= 900000 && rep.MaxRotationAgeTicks <= 86400000
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !rep.BudgetB9 {
		return 1
	}
	return 0
}

type selftestReportJSON struct {
	Host               string               `json:"host"`
	Passed             bool                 `json:"passed"`
	DurationTicks      uint64               `json:"duration_ticks"`
	WallMS             int64                `json:"wall_ms"`
	MemoryLocked       bool                 `json:"memory_locked"`
	I1BoundaryVerified bool                 `json:"i1_boundary_verified"`
	I4Verified         bool                 `json:"i4_verified"`
	ExternalIsolation  bool                 `json:"external_isolation"`
	Checks             []core.SelfTestCheck `json:"checks"`
	EnforceI1External  bool                 `json:"enforce_i1_external_ok"`
	EnforceI1NoIso     string               `json:"enforce_i1_no_isolation_code"`
	ForcedFailureCode  string               `json:"forced_failure_code"`
	BudgetB10          bool                 `json:"budget_b10"`
}

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	t0 := time.Now()
	rep := core.RunSubstrateSelfTest(core.SelfTestConfig{ExternalIsolation: true})
	wall := time.Since(t0).Milliseconds()
	e1 := core.EnforceI1(&rep, true)
	e2 := core.EnforceI1(&rep, false)
	forced := core.RunSubstrateSelfTest(core.SelfTestConfig{ExternalIsolation: true, ForceMemoryLockFailure: true})
	ef := core.EnforceI1(&forced, true)
	out := selftestReportJSON{
		Host: runtime.GOOS + "/" + runtime.GOARCH, Passed: rep.Passed, DurationTicks: rep.DurationTicks, WallMS: wall,
		MemoryLocked: rep.MemoryLocked, I1BoundaryVerified: rep.I1BoundaryVerified, I4Verified: rep.I4Verified,
		ExternalIsolation: rep.ExternalIsolation, Checks: rep.Checks,
		EnforceI1External: e1 == nil,
	}
	if e2 != nil {
		out.EnforceI1NoIso = e2.Code
	}
	if ef != nil {
		out.ForcedFailureCode = ef.Code
	}
	out.BudgetB10 = rep.Passed && rep.MemoryLocked && rep.I1BoundaryVerified && rep.I4Verified &&
		rep.DurationTicks <= 5000 && e1 == nil && e2 != nil && e2.Code == core.ErrUnsupportedSubstrate &&
		!forced.Passed && ef != nil && ef.Code == core.ErrSelfTestFailed
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !out.BudgetB10 {
		return 1
	}
	return 0
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rail-bench <decision|merkle|verify|wal|checkpoint|custodian|selftest> [flags]")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "decision":
		code = runDecision(os.Args[2:])
	case "merkle":
		code = runMerkle(os.Args[2:])
	case "verify":
		code = runVerify(os.Args[2:])
	case "wal":
		code = runWAL(os.Args[2:])
	case "checkpoint":
		code = runCheckpoint(os.Args[2:])
	case "custodian":
		code = runCustodian(os.Args[2:])
	case "selftest":
		code = runSelftest(os.Args[2:])
	default:
		usage()
		code = 2
	}
	os.Exit(code)
}
