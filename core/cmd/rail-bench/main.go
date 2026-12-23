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
	allocsPerDecision := float64(m2.Mallocs-m1.Mallocs) / 200000.0

	// Tight throughput.
	startTight := time.Now()
	for i := 0; i < *tightOps; i++ {
		core.Decide(envs[i&1023], snap, &out)
	}
	tightDur := time.Since(startTight)
	runtime.KeepAlive(&out)
	tightNS := float64(tightDur.Nanoseconds()) / float64(*tightOps)
	tightOpsSec := float64(*tightOps) / tightDur.Seconds()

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
		AllocsPerDecision: allocsPerDecision, TightOps: *tightOps, TightNS: tightNS, TightOpsPerSec: tightOpsSec,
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

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rail-bench <decision|merkle|verify> [flags]")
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
	default:
		usage()
		code = 2
	}
	os.Exit(code)
}
