// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Command rail is the unified Rail CLI (SPEC-005 §3.4): offline receipt and
// policy verification, substrate self-test, and isolated workload execution.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"rail/core"
	"rail/core/hostiso"
)

const (
	exitOK          = 0
	exitUsage       = 1
	exitVerify      = 2
	exitUnsupported = 3
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return runVerify(args[1:])
	case "policy":
		return runPolicy(args[1:])
	case "selftest":
		return runSelftest(args[1:])
	case "exec":
		return runExec(args[1:])
	case "help", "-h", "--help":
		usage()
		return exitOK
	default:
		fmt.Fprintln(os.Stderr, "USAGE: unknown command")
		usage()
		return exitUsage
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `rail — deterministic clearing fabric CLI
  rail verify receipt --receipt F --entry F --pub HEX [--alg 8|19] [--json]
  rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX [--json]
  rail verify checkpoint --body F --bundle F --log-pub HEX --witness-pubs HEX[,HEX] [--json]
  rail verify entry --entry F [--json]
  rail policy check --file F [--json]
  rail selftest [--substrate unix|vsock|namespace|ebpf] [--require-i1] [--external-isolation] [--json]
  rail exec --config F --workload-id HEX32 [--namespace] [--require-i1] [--external-isolation] -- CMD [ARGS...]`)
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

type verifyResult struct {
	Verified bool   `json:"verified"`
	Error    string `json:"error,omitempty"`
	Root     string `json:"root,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	Alg      int64  `json:"alg,omitempty"`
}

func runVerify(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: verify receipt|consistency|checkpoint|entry")
		return exitUsage
	}
	switch args[0] {
	case "receipt":
		return verifyReceipt(args[1:])
	case "consistency":
		return verifyConsistency(args[1:])
	case "checkpoint":
		return verifyCheckpoint(args[1:])
	case "entry":
		return verifyEntry(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: verify receipt|consistency|checkpoint|entry")
		return exitUsage
	}
}

func readLimited(path string, max int64) ([]byte, *core.Error) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return nil, &core.Error{Code: "IO_ERROR", Detail: "cannot read file"}
	}
	if fi.Size() > max {
		return nil, &core.Error{Code: core.ErrReceiptTooLarge, Detail: "file exceeds limit"}
	}
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return nil, &core.Error{Code: "IO_ERROR", Detail: "read failed"}
	}
	return data, nil
}

func parseHex(s string, n int) ([]byte, *core.Error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != n {
		return nil, &core.Error{Code: core.ErrInvalidArgument, Detail: "invalid hex length"}
	}
	return b, nil
}

func policyFromAlg(s string) (core.SuitePolicy, *core.Error) {
	switch strings.TrimSpace(s) {
	case "", "both", "8,19", "19,8":
		return core.DefaultSuitePolicy(), nil
	case "8", "-8":
		return core.SuitePolicy{AllowAlg8: true}, nil
	case "19", "-19":
		return core.SuitePolicy{AllowAlg19: true}, nil
	default:
		return core.SuitePolicy{}, &core.Error{Code: core.ErrAlgorithmUnsupported, Detail: "unsupported alg selection"}
	}
}

func verifyFail(jsonOut bool, code string, detail string) int {
	if jsonOut {
		emitJSON(verifyResult{Verified: false, Error: code + ": " + detail})
	}
	fmt.Fprintln(os.Stderr, code+": "+detail)
	return exitVerify
}

func verifyReceipt(args []string) int {
	fs := flag.NewFlagSet("verify receipt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	receiptPath := fs.String("receipt", "", "receipt file")
	entryPath := fs.String("entry", "", "entry CBOR file")
	pubHex := fs.String("pub", "", "Ed25519 public key hex")
	alg := fs.String("alg", "", "allowed alg: 8, 19, or both")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *receiptPath == "" || *entryPath == "" || *pubHex == "" {
		return verifyFail(*jsonOut, core.ErrInvalidArgument, "missing receipt, entry, or pub")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return verifyFail(*jsonOut, perr.Code, perr.Detail)
	}
	pub, kerr := parseHex(*pubHex, ed25519.PublicKeySize)
	if kerr != nil {
		return verifyFail(*jsonOut, kerr.Code, kerr.Detail)
	}
	receipt, rerr := readLimited(*receiptPath, core.ReceiptHardCapBytes)
	if rerr != nil {
		return verifyFail(*jsonOut, rerr.Code, rerr.Detail)
	}
	entryRaw, eerr := readLimited(*entryPath, core.ReceiptEntryMaxBytes)
	if eerr != nil {
		return verifyFail(*jsonOut, eerr.Code, eerr.Detail)
	}
	entry, derr := core.DecodeReceiptEntry(entryRaw)
	if derr != nil {
		return verifyFail(*jsonOut, derr.Code, derr.Detail)
	}
	root, verr := core.VerifyInclusionReceipt(receipt, entryRaw, ed25519.PublicKey(pub), policy)
	if verr != nil {
		return verifyFail(*jsonOut, verr.Code, verr.Detail)
	}
	if *jsonOut {
		emitJSON(verifyResult{Verified: true, Root: hex.EncodeToString(root[:]), Sequence: entry.Sequence})
	} else {
		fmt.Printf("verified root=%s sequence=%d\n", hex.EncodeToString(root[:]), entry.Sequence)
	}
	return exitOK
}

func verifyConsistency(args []string) int {
	fs := flag.NewFlagSet("verify consistency", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	receiptPath := fs.String("receipt", "", "consistency receipt file")
	oldRootHex := fs.String("old-root", "", "old root hex")
	newRootHex := fs.String("new-root", "", "new root hex")
	pubHex := fs.String("pub", "", "Ed25519 public key hex")
	alg := fs.String("alg", "", "allowed alg: 8, 19, or both")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *receiptPath == "" || *oldRootHex == "" || *newRootHex == "" || *pubHex == "" {
		return verifyFail(*jsonOut, core.ErrInvalidArgument, "missing receipt, roots, or pub")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return verifyFail(*jsonOut, perr.Code, perr.Detail)
	}
	pub, kerr := parseHex(*pubHex, ed25519.PublicKeySize)
	if kerr != nil {
		return verifyFail(*jsonOut, kerr.Code, kerr.Detail)
	}
	oldRoot, oerr := parseHex(*oldRootHex, 32)
	if oerr != nil {
		return verifyFail(*jsonOut, oerr.Code, oerr.Detail)
	}
	newRoot, nerr := parseHex(*newRootHex, 32)
	if nerr != nil {
		return verifyFail(*jsonOut, nerr.Code, nerr.Detail)
	}
	receipt, rerr := readLimited(*receiptPath, core.ReceiptHardCapBytes)
	if rerr != nil {
		return verifyFail(*jsonOut, rerr.Code, rerr.Detail)
	}
	var oldArr, newArr [32]byte
	copy(oldArr[:], oldRoot)
	copy(newArr[:], newRoot)
	if verr := core.VerifyConsistencyReceipt(receipt, oldArr, newArr, ed25519.PublicKey(pub), policy); verr != nil {
		return verifyFail(*jsonOut, verr.Code, verr.Detail)
	}
	if *jsonOut {
		emitJSON(verifyResult{Verified: true, Root: strings.ToLower(strings.TrimSpace(*newRootHex))})
	} else {
		fmt.Printf("verified consistency old=%s new=%s\n", strings.ToLower(*oldRootHex), strings.ToLower(*newRootHex))
	}
	return exitOK
}

func verifyCheckpoint(args []string) int {
	fs := flag.NewFlagSet("verify checkpoint", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bodyPath := fs.String("body", "", "checkpoint body file")
	bundlePath := fs.String("bundle", "", "checkpoint bundle file")
	logPubHex := fs.String("log-pub", "", "log public key hex")
	witnessHex := fs.String("witness-pubs", "", "comma-separated witness public key hex")
	alg := fs.String("alg", "", "allowed alg: 8, 19, or both")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *bodyPath == "" || *bundlePath == "" || *logPubHex == "" || *witnessHex == "" {
		return verifyFail(*jsonOut, core.ErrInvalidArgument, "missing checkpoint inputs")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return verifyFail(*jsonOut, perr.Code, perr.Detail)
	}
	logPub, lerr := parseHex(*logPubHex, ed25519.PublicKeySize)
	if lerr != nil {
		return verifyFail(*jsonOut, lerr.Code, lerr.Detail)
	}
	witnesses := make([]ed25519.PublicKey, 0, 3)
	for _, part := range strings.Split(*witnessHex, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, kerr := parseHex(part, ed25519.PublicKeySize)
		if kerr != nil {
			return verifyFail(*jsonOut, kerr.Code, kerr.Detail)
		}
		witnesses = append(witnesses, ed25519.PublicKey(key))
	}
	if len(witnesses) < 1 || len(witnesses) > 3 {
		return verifyFail(*jsonOut, core.ErrInvalidArgument, "witness key count")
	}
	body, berr := readLimited(*bodyPath, core.MaxCheckpointBodySize)
	if berr != nil {
		return verifyFail(*jsonOut, berr.Code, berr.Detail)
	}
	bundle, bunerr := readLimited(*bundlePath, core.ReceiptHardCapBytes)
	if bunerr != nil {
		return verifyFail(*jsonOut, bunerr.Code, bunerr.Detail)
	}
	if verr := core.VerifyCheckpointBundle(bundle, body, ed25519.PublicKey(logPub), witnesses, policy); verr != nil {
		return verifyFail(*jsonOut, verr.Code, verr.Detail)
	}
	hash := core.CheckpointHash(body)
	if *jsonOut {
		emitJSON(verifyResult{Verified: true, Root: hex.EncodeToString(hash[:])})
	} else {
		fmt.Printf("verified checkpoint hash=%s\n", hex.EncodeToString(hash[:]))
	}
	return exitOK
}

type entryResult struct {
	Verified       bool   `json:"verified"`
	Error          string `json:"error,omitempty"`
	Sequence       uint64 `json:"sequence,omitempty"`
	FencingToken   uint64 `json:"fencing_token,omitempty"`
	OutcomeCode    uint8  `json:"outcome_code"`
	AuthorityEpoch uint64 `json:"authority_epoch,omitempty"`
	PrevEntryHash  string `json:"prev_entry_hash,omitempty"`
	ActionDigest   string `json:"action_digest,omitempty"`
	DecisionDigest string `json:"decision_digest,omitempty"`
	PolicyHash     string `json:"policy_hash,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

func verifyEntry(args []string) int {
	fs := flag.NewFlagSet("verify entry", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	entryPath := fs.String("entry", "", "entry CBOR file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *entryPath == "" {
		return verifyFail(*jsonOut, core.ErrInvalidArgument, "missing entry")
	}
	raw, rerr := readLimited(*entryPath, core.ReceiptEntryMaxBytes)
	if rerr != nil {
		return verifyFail(*jsonOut, rerr.Code, rerr.Detail)
	}
	entry, derr := core.DecodeReceiptEntry(raw)
	if derr != nil {
		return verifyFail(*jsonOut, derr.Code, derr.Detail)
	}
	if *jsonOut {
		emitJSON(entryResult{
			Verified: true, Sequence: entry.Sequence, FencingToken: entry.FencingToken,
			OutcomeCode: entry.OutcomeCode, AuthorityEpoch: entry.AuthorityEpoch,
			PrevEntryHash:  hex.EncodeToString(entry.PrevEntryHash[:]),
			ActionDigest:   hex.EncodeToString(entry.ActionDigest[:]),
			DecisionDigest: hex.EncodeToString(entry.DecisionDigest[:]),
			PolicyHash:     hex.EncodeToString(entry.PolicyHash[:]),
			IdempotencyKey: hex.EncodeToString(entry.IdempotencyKey[:]),
		})
	} else {
		fmt.Printf("valid entry sequence=%d fencing_token=%d outcome=%d\n", entry.Sequence, entry.FencingToken, entry.OutcomeCode)
	}
	return exitOK
}

type policyResult struct {
	Valid          bool   `json:"valid"`
	Error          string `json:"error,omitempty"`
	PolicyEpoch    uint64 `json:"policy_epoch,omitempty"`
	AuthorityEpoch uint64 `json:"authority_epoch,omitempty"`
	RuleCount      int    `json:"rule_count,omitempty"`
	PolicyHash     string `json:"policy_hash,omitempty"`
}

func runPolicy(args []string) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, "USAGE: policy check --file F [--json]")
		return exitUsage
	}
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "compiled policy file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	if *file == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": missing file")
		return exitUsage
	}
	raw, rerr := readLimited(*file, core.PolicyHardCapBytes)
	if rerr != nil {
		if *jsonOut {
			emitJSON(policyResult{Valid: false, Error: rerr.Code + ": " + rerr.Detail})
		}
		fmt.Fprintln(os.Stderr, rerr.Error())
		return exitVerify
	}
	p, perr := core.ParsePolicy(raw)
	if perr != nil {
		if *jsonOut {
			emitJSON(policyResult{Valid: false, Error: perr.Code + ": " + perr.Detail})
		}
		fmt.Fprintln(os.Stderr, perr.Error())
		return exitVerify
	}
	hash := core.PolicyHash(raw)
	if *jsonOut {
		emitJSON(policyResult{
			Valid: true, PolicyEpoch: p.PolicyEpoch, AuthorityEpoch: p.AuthorityEpoch,
			RuleCount: p.RuleCount, PolicyHash: hex.EncodeToString(hash[:]),
		})
	} else {
		fmt.Printf("valid policy policy_epoch=%d authority_epoch=%d rules=%d hash=%s\n",
			p.PolicyEpoch, p.AuthorityEpoch, p.RuleCount, hex.EncodeToString(hash[:]))
	}
	return exitOK
}

type selftestOutput struct {
	Substrate          string               `json:"substrate"`
	Declaration        core.Declaration     `json:"declaration"`
	Passed             bool                 `json:"passed"`
	Error              string               `json:"error,omitempty"`
	DurationTicks      uint64               `json:"duration_ticks"`
	I1BoundaryVerified bool                 `json:"i1_boundary_verified"`
	I4Verified         bool                 `json:"i4_verified"`
	MemoryLocked       bool                 `json:"memory_locked"`
	ExternalIsolation  bool                 `json:"external_isolation"`
	RequireI1          bool                 `json:"require_i1"`
	I1Enforced         bool                 `json:"i1_enforced"`
	Checks             []core.SelfTestCheck `json:"checks"`
}

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	substrate := fs.String("substrate", "unix", "substrate adapter")
	requireI1 := fs.Bool("require-i1", false, "require I1 boundary and external isolation")
	external := fs.Bool("external-isolation", false, "declare external isolation boundary")
	forceMemFail := fs.Bool("force-memory-lock-failure", false, "test-only forced memory lock failure")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	adapter, aerr := hostiso.ByName(*substrate, *external)
	if aerr != nil {
		out := selftestOutput{Substrate: *substrate, Passed: false, Error: aerr.Code + ": " + aerr.Detail, ExternalIsolation: *external, RequireI1: *requireI1}
		if *jsonOut {
			emitJSON(out)
		} else {
			fmt.Fprintln(os.Stderr, out.Error)
		}
		return exitUnsupported
	}
	report, serr := adapter.SelfTest(context.Background(), core.SelfTestConfig{
		ExternalIsolation: *external, ForceMemoryLockFailure: *forceMemFail, NowTick: 1000,
	})
	out := selftestOutput{
		Substrate: adapter.Name(), Declaration: adapter.Declaration(), Passed: report.Passed,
		DurationTicks: report.DurationTicks, I1BoundaryVerified: report.I1BoundaryVerified,
		I4Verified: report.I4Verified, MemoryLocked: report.MemoryLocked,
		ExternalIsolation: *external, RequireI1: *requireI1, Checks: report.Checks,
	}
	code := exitOK
	if serr != nil {
		out.Passed = false
		out.Error = serr.Code + ": " + serr.Detail
		if serr.Code == core.ErrUnsupportedSubstrate {
			code = exitUnsupported
		} else {
			code = exitVerify
		}
	} else if *requireI1 {
		if err := core.EnforceI1(&report, *external); err != nil {
			out.Passed = false
			out.Error = err.Code + ": " + err.Detail
			code = exitUnsupported
		} else {
			out.I1Enforced = true
		}
	} else if err := core.EnforceI4(&report); err != nil {
		out.Passed = false
		out.Error = err.Code + ": " + err.Detail
		code = exitVerify
	}
	if *jsonOut {
		emitJSON(out)
	} else {
		fmt.Printf("substrate=%s passed=%v duration_ticks=%d i1_boundary_verified=%v i4_verified=%v memory_locked=%v external_isolation=%v i1_enforced=%v\n",
			out.Substrate, out.Passed, out.DurationTicks, out.I1BoundaryVerified, out.I4Verified,
			out.MemoryLocked, out.ExternalIsolation, out.I1Enforced)
		for _, c := range out.Checks {
			fmt.Printf("  %-24s passed=%v %s\n", c.Name, c.Passed, c.Detail)
		}
		if out.Error != "" {
			fmt.Fprintln(os.Stderr, out.Error)
		}
	}
	return code
}

func parse(fs *flag.FlagSet, args []string) (bool, int) {
	if err := fs.Parse(args); err != nil {
		return false, exitUsage
	}
	return true, exitOK
}
