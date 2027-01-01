// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Command rail is the unified Rail CLI (SPEC-005 §3.4, SPEC-006 §3.2):
// policy compilation and explanation, workspace initialization, isolated
// workload execution with launch receipts and escrow approval, offline
// receipt verification, substrate self-test, and platform matrix reporting.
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

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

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
	case "init":
		return runInit(args[1:])
	case "approve":
		return runApprove(args[1:])
	case "platforms":
		return runPlatforms(args[1:])
	case "serve":
		return runServe(args[1:])
	case "proof":
		return runProof(args[1:])
	case "version", "--version", "-version":
		return runVersion(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "escrow":
		return runEscrow(args[1:])
	case "circuit":
		return runCircuit(args[1:])
	case "lease":
		return runLease(args[1:])
	case "recover":
		return runRecover(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "wrap":
		return runWrap(args[1:])
	case "env":
		return runEnv(args[1:])
	case "learn":
		return runLearn(args[1:])
	case "mcp":
		return runMCP(args[1:])
	case "status":
		return runStatus(args[1:])
	case "top":
		return runTop(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "export":
		return runExport(args[1:])
	case "trust":
		return runTrust(args[1:])
	case "allow":
		return runAllow(args[1:])
	case "compact":
		return runCompact(args[1:])
	case "__sandbox-init", "--__sandbox-init":
		return runSandboxInit(args[1:])
	case "__native-isolate-init", "--__native-isolate-init":
		return runNativeIsolateInit(args[1:])
	case "__isolation-probe", "--__isolation-probe":
		return runIsolationProbe(args[1:])
	case "help", "-h", "--help":
		usage()
		return exitOK
	default:
		fmt.Fprintln(os.Stderr, "USAGE: unknown command")
		usage()
		return exitUsage
	}
}

func runVersion(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "USAGE: version")
		return exitUsage
	}
	fmt.Println(core.Version)
	return exitOK
}

func usage() {
	fmt.Fprintln(os.Stderr, `rail — deterministic clearing fabric CLI (v0.4.1)
  rail version
  rail init [--dir D | --workspace D] [--force] [--preset coding] [--json]
  rail policy compile --file F [--out F] [--json]
  rail policy check --file F [--json]
  rail policy explain --file F [--resource ID] [--op OP] [--amount N] [--json|--pretty]
  rail policy test --file F --cases F [--json]
  rail policy diff --old F --new F --cases F [--json]
  rail doctor [--workspace D] [--json]
  rail recover --workspace D [--dry-run] [--repair-tail] [--json]  rail audit query [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--workspace D] [--json]
  rail exec [--workspace D] [--config F] [--workload-id HEX32] [--amount N] [--resource N]
            [--idempotency-key HEX32] [--policy F] [--no-policy]
            [--require-i1] [--external-isolation] [--namespace] [--sandbox]
            [--allow-local-webhook] [--notify] [--json] -- CMD [ARGS...]
  rail approve [--workspace D] [--escrow-id HEX32] [--approval-key F] [--no-exec]
               [--qr] [--web-ui OUT.html] [--response TOKEN | --response-file F]
               [--allow-local-webhook] [--notify] [--json]
  rail approve <HEX32> [--workspace D] [--approval-key F] [--no-exec] [--json]
  rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT [--workspace D] [--json]
  rail circuit status|reset --lease <id> [--workspace D] [--json]
  rail lease delegate|issue --parent <lease-id|root> --spend-limit MICROS --ttl DURATION
                            [--scope PATTERN]... [--method METHOD]... [--workspace D] [--json]
  rail lease list|revoke <id> [--reason TEXT] [--workspace D] [--json]
  rail verify receipt --receipt F --entry F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json|--pretty]
  rail verify consistency --receipt F --old-root HEX --new-root HEX (--pub HEX | --pub-file F)
                          [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json|--pretty]
  rail verify checkpoint --body F --bundle F --log-pub HEX --witness-pubs HEX[,HEX] [--alg 8|19|both] [--json|--pretty]
  rail verify entry --entry F [--json|--pretty]   (structural canonical-CBOR decode only; no signature check)
  rail verify bundle --bundle F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--require-hardware]
                     [--allow-private-hosts] [--allow-embedded-keys] [--json|--pretty]
  rail verify trust-bundle --bundle F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--allow-embedded-keys] [--json]
  rail platforms [--json]
  rail serve [--workspace D] [--config F] [--listen ADDR] [--allow-private-hosts]
             [--webhook-url URL] [--webhook-secret-file F] [--webhook-signing-key-file F]
             [--allow-local-webhook] [--notify] [--metrics-addr ADDR] [--json]
  rail proof export --url URL --sequence N --out F [--json]
  rail selftest [--substrate unix|vsock|namespace|ebpf] [--require-i1] [--external-isolation]
                [--force-memory-lock-failure] [--multi-node] [--json]
  rail wrap [--workspace D] [--preset coding] [--require-i1] [--amount N] [--allow-local-webhook] [--notify] [--json] -- CMD [ARGS...]
  rail env import FILE [--workspace D] [--allow-host HOST] [--delete] [--json]
  rail learn [--workspace D] [--out PATH] [--force] [--json] -- CMD [ARGS...]
  rail mcp install [--client claude|cursor|windsurf|cline|all] [--config PATH] [--workspace D]
                   [--dry-run] [--restore] [--json]
  rail allow HOST [--method M] [--workspace D] [--json]
  rail status [--workspace D] [--json]
  rail top [--workspace D] [--once] [--json]
  rail replay [--workspace D] [--seq N | --last N] [--json]
  rail compact [--workspace D] [--json]
  rail export --html OUT.html [--workspace D] [--json]
  rail trust install [--workspace D] [--dry-run] [--json]
  rail doctor [--workspace D] [--fix] [--json]`)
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

func outputFlags(jsonOut, pretty *bool, source string) (verifyOutput, int) {
	if *jsonOut && *pretty {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --json and --pretty are mutually exclusive")
		return verifyOutput{}, exitUsage
	}
	return verifyOutput{jsonOut: *jsonOut, pretty: *pretty, source: source}, exitOK
}

func runVerify(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: verify receipt|consistency|checkpoint|entry|bundle|trust-bundle")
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
	case "bundle":
		return verifyBundle(args[1:])
	case "trust-bundle":
		return verifyTrustBundle(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: verify receipt|consistency|checkpoint|entry|bundle|trust-bundle")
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

func verifyReceipt(args []string) int {
	fs := flag.NewFlagSet("verify receipt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	receiptPath := fs.String("receipt", "", "receipt file")
	entryPath := fs.String("entry", "", "entry CBOR file")
	pubHex := fs.String("pub", "", "Ed25519 public key hex")
	pubFile := fs.String("pub-file", "", "file containing Ed25519 public key hex")
	mldsaPubHex := fs.String("mldsa-pub", "", "ML-DSA-65 public key hex for hybrid receipts")
	mldsaPubFile := fs.String("mldsa-pub-file", "", "file containing ML-DSA-65 public key hex")
	alg := fs.String("alg", "", "allowed alg: 8, 19, or both")
	jsonOut := fs.Bool("json", false, "emit JSON")
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	out, ocode := outputFlags(jsonOut, pretty, *receiptPath)
	if ocode != exitOK {
		return ocode
	}
	pubVal, keyErr, keyCode := resolveKeyFlag("pub", "pub-file", *pubHex, *pubFile)
	if keyCode != exitOK {
		return failUsageKey(keyErr)
	}
	mlVal, mlErr, mlCode := resolveKeyFlag("mldsa-pub", "mldsa-pub-file", *mldsaPubHex, *mldsaPubFile)
	if mlCode != exitOK {
		return failUsageKey(mlErr)
	}
	if *receiptPath == "" || *entryPath == "" || pubVal == "" {
		return out.fail(core.ErrInvalidArgument, "missing receipt, entry, or pub")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return out.fail(perr.Code, perr.Detail)
	}
	pub, kerr := parseHex(pubVal, ed25519.PublicKeySize)
	if kerr != nil {
		return out.fail(kerr.Code, kerr.Detail)
	}
	var mlPub *mldsa65.PublicKey
	if mlVal != "" {
		mlBytes, merr := parseHex(mlVal, 1952)
		if merr != nil {
			return out.fail(merr.Code, merr.Detail)
		}
		parsed, mperr := core.MLDSA65PublicKeyFromBytes(mlBytes)
		if mperr != nil {
			return out.fail(mperr.Code, mperr.Detail)
		}
		mlPub = parsed
		policy.AllowAlg19 = true
		policy.AllowAlg49 = true
	}
	receipt, rerr := readLimited(*receiptPath, core.ReceiptHardCapBytes)
	if rerr != nil {
		return out.fail(rerr.Code, rerr.Detail)
	}
	entryRaw, eerr := readLimited(*entryPath, core.ReceiptEntryMaxBytes)
	if eerr != nil {
		return out.fail(eerr.Code, eerr.Detail)
	}
	entry, derr := core.DecodeReceiptEntry(entryRaw)
	if derr != nil {
		return out.fail(derr.Code, derr.Detail)
	}
	var root [32]byte
	var verr *core.Error
	if mlPub != nil {
		root, verr = core.VerifyHybridInclusionReceipt(receipt, entryRaw, ed25519.PublicKey(pub), mlPub, policy)
	} else {
		root, verr = core.VerifyInclusionReceipt(receipt, entryRaw, ed25519.PublicKey(pub), policy)
	}
	if verr != nil {
		return out.fail(verr.Code, verr.Detail)
	}
	rootHex := hex.EncodeToString(root[:])
	if out.jsonOut {
		emitJSON(verifyResult{Verified: true, Root: rootHex, Sequence: entry.Sequence})
	} else if out.pretty {
		printPrettyReceipt(rootHex, entry.Sequence, *receiptPath)
	} else {
		fmt.Printf("verified root=%s sequence=%d\n", rootHex, entry.Sequence)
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
	pubFile := fs.String("pub-file", "", "file containing Ed25519 public key hex")
	mldsaPubHex := fs.String("mldsa-pub", "", "ML-DSA-65 public key hex for hybrid receipts")
	mldsaPubFile := fs.String("mldsa-pub-file", "", "file containing ML-DSA-65 public key hex")
	alg := fs.String("alg", "", "allowed alg: 8, 19, or both")
	jsonOut := fs.Bool("json", false, "emit JSON")
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	out, ocode := outputFlags(jsonOut, pretty, *receiptPath)
	if ocode != exitOK {
		return ocode
	}
	pubVal, keyErr, keyCode := resolveKeyFlag("pub", "pub-file", *pubHex, *pubFile)
	if keyCode != exitOK {
		return failUsageKey(keyErr)
	}
	mlVal, mlErr, mlCode := resolveKeyFlag("mldsa-pub", "mldsa-pub-file", *mldsaPubHex, *mldsaPubFile)
	if mlCode != exitOK {
		return failUsageKey(mlErr)
	}
	if *receiptPath == "" || *oldRootHex == "" || *newRootHex == "" || pubVal == "" {
		return out.fail(core.ErrInvalidArgument, "missing receipt, roots, or pub")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return out.fail(perr.Code, perr.Detail)
	}
	pub, kerr := parseHex(pubVal, ed25519.PublicKeySize)
	if kerr != nil {
		return out.fail(kerr.Code, kerr.Detail)
	}
	var mlPub *mldsa65.PublicKey
	if mlVal != "" {
		mlBytes, merr := parseHex(mlVal, 1952)
		if merr != nil {
			return out.fail(merr.Code, merr.Detail)
		}
		parsed, mperr := core.MLDSA65PublicKeyFromBytes(mlBytes)
		if mperr != nil {
			return out.fail(mperr.Code, mperr.Detail)
		}
		mlPub = parsed
		policy.AllowAlg19 = true
		policy.AllowAlg49 = true
	}
	oldRoot, oerr := parseHex(*oldRootHex, 32)
	if oerr != nil {
		return out.fail(oerr.Code, oerr.Detail)
	}
	newRoot, nerr := parseHex(*newRootHex, 32)
	if nerr != nil {
		return out.fail(nerr.Code, nerr.Detail)
	}
	receipt, rerr := readLimited(*receiptPath, core.ReceiptHardCapBytes)
	if rerr != nil {
		return out.fail(rerr.Code, rerr.Detail)
	}
	var oldArr, newArr [32]byte
	copy(oldArr[:], oldRoot)
	copy(newArr[:], newRoot)
	var verr *core.Error
	if mlPub != nil {
		verr = core.VerifyHybridConsistencyReceipt(receipt, oldArr, newArr, ed25519.PublicKey(pub), mlPub, policy)
	} else {
		verr = core.VerifyConsistencyReceipt(receipt, oldArr, newArr, ed25519.PublicKey(pub), policy)
	}
	if verr != nil {
		return out.fail(verr.Code, verr.Detail)
	}
	oldHex := strings.ToLower(strings.TrimSpace(*oldRootHex))
	newHex := strings.ToLower(strings.TrimSpace(*newRootHex))
	if out.jsonOut {
		emitJSON(verifyResult{Verified: true, Root: newHex})
	} else if out.pretty {
		printPrettyConsistency(oldHex, newHex, *receiptPath)
	} else {
		fmt.Printf("verified consistency old=%s new=%s\n", oldHex, newHex)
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
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	out, ocode := outputFlags(jsonOut, pretty, *bundlePath)
	if ocode != exitOK {
		return ocode
	}
	if *bodyPath == "" || *bundlePath == "" || *logPubHex == "" || *witnessHex == "" {
		return out.fail(core.ErrInvalidArgument, "missing checkpoint inputs")
	}
	policy, perr := policyFromAlg(*alg)
	if perr != nil {
		return out.fail(perr.Code, perr.Detail)
	}
	logPub, lerr := parseHex(*logPubHex, ed25519.PublicKeySize)
	if lerr != nil {
		return out.fail(lerr.Code, lerr.Detail)
	}
	witnesses := make([]ed25519.PublicKey, 0, 3)
	for _, part := range strings.Split(*witnessHex, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, kerr := parseHex(part, ed25519.PublicKeySize)
		if kerr != nil {
			return out.fail(kerr.Code, kerr.Detail)
		}
		witnesses = append(witnesses, ed25519.PublicKey(key))
	}
	if len(witnesses) < 1 || len(witnesses) > 3 {
		return out.fail(core.ErrInvalidArgument, "witness key count")
	}
	body, berr := readLimited(*bodyPath, core.MaxCheckpointBodySize)
	if berr != nil {
		return out.fail(berr.Code, berr.Detail)
	}
	bundle, bunerr := readLimited(*bundlePath, core.ReceiptHardCapBytes)
	if bunerr != nil {
		return out.fail(bunerr.Code, bunerr.Detail)
	}
	if verr := core.VerifyCheckpointBundle(bundle, body, ed25519.PublicKey(logPub), witnesses, policy); verr != nil {
		return out.fail(verr.Code, verr.Detail)
	}
	hash := core.CheckpointHash(body)
	hashHex := hex.EncodeToString(hash[:])
	if out.jsonOut {
		emitJSON(verifyResult{Verified: true, Root: hashHex})
	} else if out.pretty {
		printPrettyCheckpoint(hashHex, *bundlePath)
	} else {
		fmt.Printf("verified checkpoint hash=%s\n", hashHex)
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
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	out, ocode := outputFlags(jsonOut, pretty, *entryPath)
	if ocode != exitOK {
		return ocode
	}
	if *entryPath == "" {
		return out.fail(core.ErrInvalidArgument, "missing entry")
	}
	raw, rerr := readLimited(*entryPath, core.ReceiptEntryMaxBytes)
	if rerr != nil {
		return out.fail(rerr.Code, rerr.Detail)
	}
	entry, derr := core.DecodeReceiptEntry(raw)
	if derr != nil {
		return out.fail(derr.Code, derr.Detail)
	}
	res := entryResult{
		Verified: true, Sequence: entry.Sequence, FencingToken: entry.FencingToken,
		OutcomeCode: entry.OutcomeCode, AuthorityEpoch: entry.AuthorityEpoch,
		PrevEntryHash:  hex.EncodeToString(entry.PrevEntryHash[:]),
		ActionDigest:   hex.EncodeToString(entry.ActionDigest[:]),
		DecisionDigest: hex.EncodeToString(entry.DecisionDigest[:]),
		PolicyHash:     hex.EncodeToString(entry.PolicyHash[:]),
		IdempotencyKey: hex.EncodeToString(entry.IdempotencyKey[:]),
	}
	if out.jsonOut {
		emitJSON(res)
	} else if out.pretty {
		printPrettyEntry(res, *entryPath)
	} else {
		fmt.Printf("valid entry (structural canonical-CBOR decode only, no signature verification) sequence=%d fencing_token=%d outcome=%d\n", entry.Sequence, entry.FencingToken, entry.OutcomeCode)
	}
	return exitOK
}

type selftestOutput struct {
	Substrate                 string               `json:"substrate"`
	Declaration               core.Declaration     `json:"declaration"`
	Passed                    bool                 `json:"passed"`
	Error                     string               `json:"error,omitempty"`
	DurationTicks             uint64               `json:"duration_ticks"`
	I1BoundaryVerified        bool                 `json:"i1_boundary_verified"`
	I4Verified                bool                 `json:"i4_verified"`
	MemoryLocked              bool                 `json:"memory_locked"`
	ExternalIsolation         bool                 `json:"external_isolation"`
	ExternalIsolationVerified bool                 `json:"external_isolation_verified"`
	I1SelfDeclared            bool                 `json:"i1_self_declared"`
	RequireI1                 bool                 `json:"require_i1"`
	I1Enforced                bool                 `json:"i1_enforced"`
	NativeIsolationMechanism  string               `json:"native_isolation_mechanism,omitempty"`
	NativeIsolationVerified   bool                 `json:"native_isolation_verified"`
	MultiNodeVerified         bool                 `json:"multi_node_verified"`
	Checks                    []core.SelfTestCheck `json:"checks"`
}

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	substrate := fs.String("substrate", "unix", "substrate adapter")
	requireI1 := fs.Bool("require-i1", false, "require kernel or external I1 isolation (fail closed)")
	external := fs.Bool("external-isolation", false, "declare external isolation boundary")
	forceMemFail := fs.Bool("force-memory-lock-failure", false, "test-only forced memory lock failure")
	multiNode := fs.Bool("multi-node", false, "run in-memory multi-node replication self-test")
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
			fmt.Fprintln(os.Stderr, sanitizeTerminal(out.Error))
		}
		return exitUnsupported
	}
	report, serr := adapter.SelfTest(context.Background(), core.SelfTestConfig{
		ExternalIsolation: *external, ForceMemoryLockFailure: *forceMemFail, NowTick: 1000,
	})
	verifiedIsolation := false
	if *external {
		verifiedIsolation, _ = hostiso.ExternalIsolationEvidence(adapter.Name())
	}
	out := selftestOutput{
		Substrate: adapter.Name(), Declaration: adapter.Declaration(), Passed: report.Passed,
		DurationTicks: report.DurationTicks, I1BoundaryVerified: report.I1BoundaryVerified,
		I4Verified: report.I4Verified, MemoryLocked: report.MemoryLocked,
		ExternalIsolation: *external, ExternalIsolationVerified: verifiedIsolation,
		I1SelfDeclared: *external && !verifiedIsolation,
		RequireI1:      *requireI1, Checks: report.Checks,
	}
	if *multiNode {
		mnChecks, mnOK := runMultiNodeSelftest()
		out.Checks = append(out.Checks, mnChecks...)
		out.MultiNodeVerified = mnOK
		if !mnOK && out.Passed {
			out.Passed = false
			if out.Error == "" {
				out.Error = "MULTI_NODE_SELFTEST_FAILED: multi-node replication check failed"
			}
		}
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
		if *external && !verifiedIsolation {
			out.Passed = false
			out.Error = core.ErrUnsupportedSubstrate + ": external isolation is self-declared without verifiable substrate evidence"
			code = exitUnsupported
		} else if *external {
			if err := core.EnforceI1(&report, true); err != nil {
				out.Passed = false
				out.Error = err.Code + ": " + err.Detail
				code = exitUnsupported
			} else {
				out.I1Enforced = true
			}
		} else {
			// Native kernel isolation path (SPEC-042 R1/R3): spawn a real
			// isolated probe child and verify signed escrow approval enforcement.
			nativeOK, nativeDetail, nativeErr := runNativeIsolationSelftest()
			out.NativeIsolationMechanism = nativeIsolationMechanism()
			out.NativeIsolationVerified = nativeOK
			out.Checks = append(out.Checks, core.SelfTestCheck{Name: "native_isolation_probe", Passed: nativeOK, Detail: nativeDetail})
			signedCheck := runSignedApproveSelftest()
			out.Checks = append(out.Checks, signedCheck)
			if nativeErr != nil {
				out.Passed = false
				out.Error = nativeErr.Code + ": " + nativeErr.Detail
				code = exitVerify
			} else if !signedCheck.Passed {
				out.Passed = false
				out.Error = "SIGNED_APPROVE_SELFTEST_FAILED: " + signedCheck.Detail
				code = exitVerify
			} else if !report.Passed || !report.MemoryLocked || !report.I1BoundaryVerified {
				out.Passed = false
				out.Error = core.ErrSelfTestFailed + ": substrate I1 self-test failed"
				code = exitVerify
			} else {
				out.I1Enforced = true
			}
		}
	} else if err := core.EnforceI4(&report); err != nil {
		out.Passed = false
		out.Error = err.Code + ": " + err.Detail
		code = exitVerify
	}
	if *multiNode && !out.MultiNodeVerified && code == exitOK {
		code = exitVerify
	}
	if *jsonOut {
		emitJSON(out)
	} else {
		fmt.Printf("substrate=%s passed=%v duration_ticks=%d i1_boundary_verified=%v i4_verified=%v memory_locked=%v external_isolation=%v i1_enforced=%v multi_node_verified=%v\n",
			out.Substrate, out.Passed, out.DurationTicks, out.I1BoundaryVerified, out.I4Verified,
			out.MemoryLocked, out.ExternalIsolation, out.I1Enforced, out.MultiNodeVerified)
		for _, c := range out.Checks {
			fmt.Printf("  %-24s passed=%v %s\n", sanitizeTerminal(c.Name), c.Passed, sanitizeTerminal(c.Detail))
		}
		if out.Error != "" {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(out.Error))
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

// rejectPositionalArgs fails closed when a subcommand that takes no
// positional arguments receives trailing tokens. Go's flag package stops
// parsing at the first non-flag token, so silently ignoring extras can drop
// flags the user intended to pass.
func rejectPositionalArgs(fs *flag.FlagSet) (bool, int) {
	if fs.NArg() == 0 {
		return true, exitOK
	}
	fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected argument "+sanitizeTerminal(fs.Arg(0)))
	return false, exitUsage
}

// resolveKeyFlag resolves a public-key flag that may be supplied inline
// (hex) or via a file. Passing both forms is rejected with exit 1. Files are
// read directly in Go and whitespace/newlines trimmed so commands work in
// PowerShell, cmd.exe, Bash and Zsh without $(cat ...) substitution.
func resolveKeyFlag(flagName, fileFlag, inline, filePath string) (string, string, int) {
	inline = strings.TrimSpace(inline)
	filePath = strings.TrimSpace(filePath)
	if inline != "" && filePath != "" {
		return "", core.ErrInvalidArgument + ": --" + flagName + " and --" + fileFlag + " are mutually exclusive", exitUsage
	}
	if filePath != "" {
		fi, err := os.Stat(filePath)
		if err != nil || fi.IsDir() {
			return "", core.ErrInvalidArgument + ": cannot read --" + fileFlag + " file", exitUsage
		}
		if fi.Size() > 4096 {
			return "", core.ErrInvalidArgument + ": --" + fileFlag + " file is too large", exitUsage
		}
		data, rerr := os.ReadFile(filePath)
		if rerr != nil {
			return "", core.ErrInvalidArgument + ": cannot read --" + fileFlag + " file", exitUsage
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			return "", core.ErrInvalidArgument + ": --" + fileFlag + " file is empty", exitUsage
		}
		return val, "", exitOK
	}
	return inline, "", exitOK
}

func failUsageKey(errMsg string) int {
	fmt.Fprintln(os.Stderr, sanitizeTerminal(errMsg))
	return exitUsage
}
