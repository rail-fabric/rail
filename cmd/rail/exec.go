// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"rail/core"
	"rail/core/hostiso"
	"rail/core/localipc"
	"rail/core/transport"
)

var childEnvAllowlist = []string{
	"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "TZ",
	"LOCALAPPDATA", "APPDATA", "USERPROFILE", "PROGRAMDATA", "PROGRAMFILES",
	"COMMONPROGRAMFILES", "OS", "COMSPEC", "PATHEXT", "NUMBER_OF_PROCESSORS",
	"PROCESSOR_ARCHITECTURE",
}

// maxChildEnvEntries bounds the number of allowlisted and extra environment
// entries accepted for a child process. It keeps the allocation size below
// CodeQL's integer-overflow threshold while still covering real workloads.
const maxChildEnvEntries = 4096

// buildChildEnv constructs the workload environment from an explicit safe
// allowlist plus Rail IPC variables. No parent secret-bearing variable is
// inherited by construction.
func buildChildEnv(parent []string, extra map[string]string) ([]string, error) {
	values := map[string]string{}
	for _, kv := range parent {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		values[strings.ToLower(kv[:idx])] = kv[idx+1:]
	}
	allowCount := len(childEnvAllowlist)
	if allowCount < 0 || allowCount > maxChildEnvEntries {
		return nil, fmt.Errorf("child environment allowlist count %d out of bounds [0,%d]", allowCount, maxChildEnvEntries)
	}
	extraCount := len(extra)
	if extraCount < 0 || extraCount > maxChildEnvEntries {
		return nil, fmt.Errorf("child environment extra count %d out of bounds [0,%d]", extraCount, maxChildEnvEntries)
	}
	total := allowCount + extraCount
	if total < 0 || total > 2*maxChildEnvEntries {
		return nil, fmt.Errorf("child environment allocation size %d out of bounds [0,%d]", total, 2*maxChildEnvEntries)
	}
	out := make([]string, 0, total)
	for _, k := range childEnvAllowlist {
		if v, ok := values[strings.ToLower(k)]; ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	keys := make([]string, 0, extraCount)
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+extra[k])
	}
	return out, nil
}

func deriveLaunchIdempotency(wl [16]byte, resourceID uint64, amount int64) [16]byte {
	h := sha256.New()
	h.Write([]byte("RAIL-EXEC-LAUNCH-V1"))
	h.Write(wl[:])
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], resourceID)
	binary.LittleEndian.PutUint64(b[8:16], uint64(amount))
	h.Write(b[:])
	sum := h.Sum(nil)
	var id [16]byte
	copy(id[:], sum[:16])
	if isZero16(id) {
		id[0] = 1
	}
	return id
}

// execRunOptions carries internal, non-CLI extensions used by `rail wrap`.
type execRunOptions struct {
	extraEnv  map[string]string
	extraMeta map[string]any
}

func runExec(args []string) int {
	return runExecWithOptions(args, execRunOptions{})
}

func runExecWithOptions(args []string, opts execRunOptions) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "exec config JSON (default rail.workspace.json when present)")
	workspaceFlag := fs.String("workspace", "", "workspace directory (resolves rail.workspace.json and .rail/policy.bin)")
	workloadHex := fs.String("workload-id", "", "16-byte workload id hex (default from config)")
	amountFlag := fs.Int64("amount", -1, "override amount_minor for launch authorization")
	resourceFlag := fs.Uint64("resource", 0, "override resource_id for launch authorization")
	idemFlag := fs.String("idempotency-key", "", "override launch idempotency key (32 hex)")
	policyFlag := fs.String("policy", "", "override policy source or binary file")
	noPolicy := fs.Bool("no-policy", false, "skip launch authorization and receipt")
	requireI1 := fs.Bool("require-i1", false, "require kernel or external I1 isolation (fail closed)")
	external := fs.Bool("external-isolation", false, "declare external isolation boundary")
	namespace := fs.Bool("namespace", false, "run child in Linux user/net/mount namespaces")
	sandbox := fs.Bool("sandbox", false, "run child in Linux user/mount/PID/net namespace + seccomp sandbox")
	allowLocalWebhook := fs.Bool("allow-local-webhook", false, "allow loopback approval webhooks (local testing)")
	notifyFlag := fs.Bool("notify", false, "send native desktop notification on escrow hold")
	jsonOut := fs.Bool("json", false, "emit startup JSON (stderr diagnostics only)")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	childArgs := fs.Args()
	workspaceDir := strings.TrimSpace(*workspaceFlag)
	if workspaceDir != "" && strings.TrimSpace(*cfgPath) != "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --workspace and --config are mutually exclusive")
		return exitUsage
	}
	configPath := strings.TrimSpace(*cfgPath)
	if configPath == "" && workspaceDir != "" {
		configPath = filepath.Join(workspaceDir, "rail.workspace.json")
	}
	if configPath == "" {
		if _, err := os.Stat("rail.workspace.json"); err == nil {
			configPath = "rail.workspace.json"
		}
	}
	if configPath == "" || len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: exec [--workspace D] [--config F] -- CMD [ARGS...]")
		return exitUsage
	}
	cfg, cerr := loadWorkspaceConfig(configPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	baseDir := filepath.Dir(configPath)
	policyMeta := loadPolicyMeta(baseDir, cfg)
	approvals := policyMeta.Approvals
	if policyMeta.Autonomous.Preset != "" || policyMeta.Autonomous.Baseline {
		for _, h := range cfg.Hosts {
			_, _ = core.RecordBaselineCall(filepath.Join(baseDir, ".rail", "baseline.json"), h, "GET")
		}
	}
	wlHex := strings.ToLower(strings.TrimSpace(*workloadHex))
	if wlHex == "" {
		wlHex = strings.ToLower(strings.TrimSpace(cfg.WorkloadID))
	}
	if wlHex == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workload id required")
		return exitUsage
	}
	wlBytes, werr := hex.DecodeString(wlHex)
	if werr != nil || len(wlBytes) != 16 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workload id must be 32 hex chars")
		return exitUsage
	}
	var workload [16]byte
	copy(workload[:], wlBytes)
	if isZero16(workload) {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workload id must be non-zero")
		return exitUsage
	}
	if cfg.SecretFile == "" || cfg.HeaderName == "" || len(cfg.Hosts) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": config requires secret_file, header_name, hosts")
		return exitUsage
	}

	// Honest I1 substrate check: a bare --external-isolation flag is a
	// self-declaration without verifiable hardware or sandbox evidence, so
	// --require-i1 refuses before any durable launch authorization is written.
	// The Linux namespace+seccomp sandbox is probed and fails closed on
	// non-Linux targets before any receipt is written.
	effectiveSandbox := *sandbox || cfg.Sandbox
	sandboxVerified := false
	if effectiveSandbox {
		if serr := sandboxPreflight(); serr != nil {
			fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
			return exitUnsupported
		}
		sandboxVerified, _ = hostiso.SandboxEvidence(context.Background())
	}
	verifiedIsolation := sandboxVerified
	if *external {
		if ev, _ := hostiso.ExternalIsolationEvidence("unix-socket-custodian"); ev {
			verifiedIsolation = true
		}
	}
	if *requireI1 && *external && !effectiveSandbox && !verifiedIsolation {
		fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": external isolation is self-declared without verifiable substrate evidence")
		return exitUnsupported
	}

	// Native kernel isolation (SPEC-042 R1) is attempted automatically unless
	// the legacy --sandbox flag or an explicit external isolation declaration
	// is in use. With --require-i1 failure is fail-closed (exit 2); without it
	// the launch degrades with a structured warning.
	nativeRequested := !effectiveSandbox && !*external
	nativeVerified := false
	nativeWarning := ""
	if nativeRequested {
		_, nv, nw, nerr := resolveNativeIsolation(*requireI1)
		if nerr != nil {
			fmt.Fprintln(os.Stderr, nerr.Code+": "+sanitizeTerminal(nerr.Detail))
			return exitVerify
		}
		nativeVerified = nv
		nativeWarning = nw
		if *requireI1 && !nativeVerified {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native kernel isolation unavailable")
			return exitVerify
		}
	}

	// Launch authorization and receipt (SPEC-006 §3.2). Runs before the
	// child starts so a durable receipt always precedes the launched effect.
	var artifacts *receiptArtifacts
	policyPath := ""
	if strings.TrimSpace(*policyFlag) != "" {
		policyPath = *policyFlag
	} else if workspaceDir != "" {
		candidate := filepath.Join(workspaceDir, ".rail", "policy.bin")
		if fi, serr := os.Stat(candidate); serr == nil && !fi.IsDir() {
			policyPath = candidate
		}
	}
	if policyPath == "" && cfg.Policy != "" {
		policyPath = resolvePath(baseDir, cfg.Policy)
	}
	if !*noPolicy && policyPath != "" {
		p, pbytes, diags, perr := loadCompiledPolicy(policyPath)
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
			return exitVerify
		}
		if len(diags) > 0 {
			for _, d := range diags {
				fmt.Fprintln(os.Stderr, formatDiagnostic(policyPath, d))
			}
			return exitVerify
		}
		resourceID := cfg.ResourceID
		if resourceID == 0 {
			resourceID = 1
		}
		if *resourceFlag != 0 {
			resourceID = *resourceFlag
		}
		amount := cfg.AmountMinor
		if *amountFlag >= 0 {
			amount = *amountFlag
		}
		if amount < 0 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": amount must be non-negative")
			return exitUsage
		}
		var idem [16]byte
		if strings.TrimSpace(*idemFlag) != "" {
			idBytes, ierr := hex.DecodeString(strings.TrimSpace(*idemFlag))
			if ierr != nil || len(idBytes) != 16 || isZero16([16]byte(idBytes)) {
				fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": idempotency key must be non-zero 32 hex chars")
				return exitUsage
			}
			copy(idem[:], idBytes)
		} else {
			idem = deriveLaunchIdempotency(workload, resourceID, amount)
		}
		la, aerr := setupLaunchAuthority(baseDir, cfg, p, pbytes)
		if aerr != nil {
			fmt.Fprintln(os.Stderr, aerr.Code+": "+sanitizeTerminal(aerr.Detail))
			return exitVerify
		}
		defer la.Close()
		if dec, seen := la.seenIdem[idem]; seen {
			if dec == core.DecisionEscrow && !la.usedEscrows[idem] {
				pendingDir := resolvePath(baseDir, cfg.PendingDir)
				if pendingDir == "" {
					pendingDir = filepath.Join(baseDir, ".rail", "pending")
				}
				idHex := hex.EncodeToString(idem[:])
				pendingEnv := filepath.Join(pendingDir, idHex+".env")
				var holdView core.EnvelopeView
				if _, serr := os.Stat(pendingEnv); serr != nil {
					seq := la.holdSeq[idem]
					if seq == 0 {
						seq = la.nextSequence()
					}
					env, berr := core.BuildEnvelope(core.OpcodeAuthorizeMutation, 0, p.PolicyEpoch, 0, seq, amount, workload, resourceID, idem, []byte("rail-exec-launch"))
					if berr != nil {
						fmt.Fprintln(os.Stderr, berr.Code+": "+sanitizeTerminal(berr.Detail))
						return exitVerify
					}
					if werr := writePendingEscrow(baseDir, cfg, p, idem, env, wlHex, resourceID, amount, 0, childArgs, *namespace, effectiveSandbox); werr != nil {
						fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
						return exitVerify
					}
					holdView, _ = core.ParseEnvelope(env)
				} else if rawEnv, rerr := readLimited(pendingEnv, 20000); rerr == nil {
					if decoded, derr := hex.DecodeString(strings.TrimSpace(string(rawEnv))); derr == nil {
						holdView, _ = core.ParseEnvelope(decoded)
					}
				}
				printEscrowGuidance(baseDir, p, idHex, resourceID, amount)
				emitEscrowNotifications(baseDir, cfg, approvals, idHex, holdView.RequestDigest, resourceID, amount, *allowLocalWebhook, *notifyFlag, false)
				return exitVerify
			}
			fmt.Fprintln(os.Stderr, "REPLAY_DETECTED: launch idempotency key already used in this workspace; pass a new --idempotency-key for a new launch")
			return exitVerify
		}
		env, berr := core.BuildEnvelope(core.OpcodeAuthorizeMutation, 0, p.PolicyEpoch, 0, la.nextSequence(), amount, workload, resourceID, idem, []byte("rail-exec-launch"))
		if berr != nil {
			fmt.Fprintln(os.Stderr, berr.Code+": "+sanitizeTerminal(berr.Detail))
			return exitVerify
		}
		resp, subErr := la.submitNew(env)
		if subErr != nil {
			code := core.ReasonCodeOf(subErr)
			printGuidance(guidance{
				title: "action denied", reasonCode: uint16(code), reason: core.ReasonName(code),
				resourceID: fmt.Sprintf("%d", resourceID), policyRule: describeRule(p, resourceID),
				next: "rail policy explain --file " + shellQuote(policyPath) + " --resource " + fmt.Sprintf("%d", resourceID) + " --op authorize_mutation --amount " + fmt.Sprintf("%d", amount),
			})
			return exitVerify
		}
		switch resp.Decision() {
		case core.DecisionDeny:
			code := resp.Reason()
			printGuidance(guidance{
				title: "action denied", reasonCode: uint16(code), reason: core.ReasonName(code),
				resourceID: fmt.Sprintf("%d", resourceID), policyRule: describeRule(p, resourceID),
				next: "rail policy explain --file " + shellQuote(policyPath) + " --resource " + fmt.Sprintf("%d", resourceID) + " --op authorize_mutation --amount " + fmt.Sprintf("%d", amount),
			})
			return exitVerify
		case core.DecisionEscrow:
			if werr := writePendingEscrow(baseDir, cfg, p, idem, env, wlHex, resourceID, amount, resp.FencingToken(), childArgs, *namespace, effectiveSandbox); werr != nil {
				fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
				return exitVerify
			}
			idHex := hex.EncodeToString(idem[:])
			printEscrowGuidance(baseDir, p, idHex, resourceID, amount)
			holdView, _ := core.ParseEnvelope(env)
			emitEscrowNotifications(baseDir, cfg, approvals, idHex, holdView.RequestDigest, resourceID, amount, *allowLocalWebhook, *notifyFlag, false)
			return exitVerify
		case core.DecisionAllow:
			receiptsDir := resolvePath(baseDir, cfg.ReceiptsDir)
			if receiptsDir == "" {
				receiptsDir = filepath.Join(baseDir, ".rail", "receipts")
			}
			meta := map[string]any{
				"action": "exec_launch", "workload_id": wlHex, "resource_id": resourceID, "amount_minor": amount,
				"policy_hash": hex.EncodeToString(p.Hash[:]),
			}
			art, werr := writeReceiptArtifacts(receiptsDir, la, resp.ReceiptSeq(), meta)
			if werr != nil {
				fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
				return exitVerify
			}
			artifacts = &art
			autoCompact(baseDir, cfg)
			if !*jsonOut {
				fmt.Fprintf(os.Stderr, "rail: launch receipt written: %s\n", sanitizeTerminal(art.ReceiptFile))
				fmt.Fprintf(os.Stderr, "rail: verify: %s\n", sanitizeTerminal(art.VerifyCommand))
			}
		default:
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected decision")
			return exitVerify
		}
	}

	var childCap *childOutputCapture
	childStdout := io.Writer(os.Stdout)
	childStderr := io.Writer(os.Stderr)
	if *jsonOut {
		// Keep stdout a single JSON document; child output streams to stderr
		// and is captured (bounded, redacted) for the final JSON fields.
		childCap = newChildOutputCapture(maxChildOutputBytes)
		childStdout = childCap.StdoutWriter()
		childStderr = childCap.StderrWriter()
	}
	var resultMeta map[string]any
	started := false
	beforeRun := func(sockPath string) {
		if !*jsonOut {
			return
		}
		m := map[string]any{
			"workload_id":                 wlHex,
			"ipc_socket":                  sockPath,
			"external_isolation":          *external,
			"external_isolation_verified": verifiedIsolation,
			"sandbox":                     effectiveSandbox,
			"sandbox_verified":            effectiveSandbox && sandboxVerified,
			"i1_self_declared":            *external && !verifiedIsolation,
			"i1_enforced":                 *requireI1 && (nativeVerified || (verifiedIsolation && (*external || effectiveSandbox))),
			"i1_native":                   nativeIsolationMechanism(),
			"i1_native_verified":          nativeVerified,
		}
		if nativeWarning != "" {
			m["i1_native_warning"] = nativeWarning
		}
		if artifacts != nil {
			m["receipt"] = artifacts
			m["verify_command"] = artifacts.VerifyCommand
		}
		for k, v := range opts.extraMeta {
			if _, exists := m[k]; !exists {
				m[k] = v
			}
		}
		resultMeta = m
		started = true
	}
	code := runChildWorkload(baseDir, cfg, wlHex, childArgs, *external, *requireI1, *namespace, effectiveSandbox, "", childStdout, childStderr, childCap, opts.extraEnv, beforeRun)
	if *jsonOut && started && resultMeta != nil {
		resultMeta["child_stdout"] = childCap.Stdout()
		resultMeta["child_stderr"] = childCap.Stderr()
		emitJSON(resultMeta)
	}
	return code
}

func printEscrowGuidance(baseDir string, p *core.CompiledPolicy, idHex string, resourceID uint64, amount int64) {
	printGuidance(guidance{
		title: "action held in escrow", reasonCode: uint16(core.ReasonEscrowRequired), reason: core.ReasonName(core.ReasonEscrowRequired),
		resourceID: fmt.Sprintf("%d", resourceID), policyRule: describeRule(p, resourceID), requestID: idHex,
		next: "rail approve --workspace " + shellQuote(baseDir) + " --escrow-id " + idHex + " (or --qr / --web-ui / --response <token>)",
	})
}

func writePendingEscrow(baseDir string, cfg *workspaceConfig, p *core.CompiledPolicy, idem [16]byte, env []byte, wlHex string, resourceID uint64, amount int64, fencing uint64, childArgs []string, namespace, sandbox bool) *core.Error {
	pendingDir := resolvePath(baseDir, cfg.PendingDir)
	if pendingDir == "" {
		pendingDir = filepath.Join(baseDir, ".rail", "pending")
	}
	idHex := hex.EncodeToString(idem[:])
	if werr := writeFileAtomic(filepath.Join(pendingDir, idHex+".env"), []byte(hex.EncodeToString(env)+"\n"), 0o600); werr != nil {
		return errOf("IO_ERROR", "cannot write pending envelope")
	}
	cmdCopy := append([]string(nil), childArgs...)
	wd, wderr := os.Getwd()
	if wderr != nil {
		return errOf("IO_ERROR", "cannot resolve working directory")
	}
	wd = filepath.Clean(wd)
	meta := pendingEscrowMeta{
		EscrowID: idHex, WorkloadID: wlHex, ResourceID: resourceID, AmountMinor: amount,
		PolicyHash: hex.EncodeToString(p.Hash[:]), FencingToken: fencing,
		Command: cmdCopy, Namespace: namespace, Sandbox: sandbox,
		WorkingDir: wd, WorkingDirSHA256: pendingWorkingDirDigest(wd),
	}
	if serr := signPendingEscrow(baseDir, cfg, &meta); serr != nil {
		return serr
	}
	metaBytes, _ := json.MarshalIndent(&meta, "", "  ")
	if werr := writeFileAtomic(filepath.Join(pendingDir, idHex+".json"), append(metaBytes, '\n'), 0o600); werr != nil {
		return errOf("IO_ERROR", "cannot write pending metadata")
	}
	return nil
}

func runChildWorkload(baseDir string, cfg *workspaceConfig, wlHex string, childArgs []string, external, requireI1, namespace, sandbox bool, workingDir string, stdout, stderr io.Writer, capture *childOutputCapture, extraEnv map[string]string, beforeRun func(sockPath string)) int {
	if herr := validateWorkspaceHygiene(baseDir, cfg); herr != nil {
		fmt.Fprintln(os.Stderr, herr.Code+": "+sanitizeTerminal(herr.Detail))
		return exitUsage
	}
	secretPath := resolvePath(baseDir, cfg.SecretFile)
	secretBuf, secretLen, serr := core.ReadLockedFile(secretPath, core.MaxSecretBytes)
	if serr != nil {
		fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
		return exitUsage
	}
	defer secretBuf.Zeroize()
	// Trim a single trailing newline so secret files can be written with echo.
	secret := secretBuf.Bytes()[:secretLen]
	if len(secret) > 0 && secret[len(secret)-1] == '\n' {
		secret = secret[:len(secret)-1]
		if len(secret) > 0 && secret[len(secret)-1] == '\r' {
			secret = secret[:len(secret)-1]
		}
	}
	if len(secret) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrCustodianDenied+": empty secret")
		return exitUsage
	}
	if capture != nil {
		capture.SetSecret(secret)
	}

	ctx := context.Background()
	boundary := external
	if sandbox {
		if serr := sandboxPreflight(); serr != nil {
			fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
			return exitUnsupported
		}
		boundary = true
	}
	nativeRequested := !sandbox && !external
	nativeEnabled := false
	nativeWarning := ""
	if nativeRequested {
		var nver bool
		var nerr *core.Error
		nativeEnabled, nver, nativeWarning, nerr = resolveNativeIsolation(requireI1)
		if nerr != nil {
			fmt.Fprintln(os.Stderr, nerr.Code+": "+sanitizeTerminal(nerr.Detail))
			return exitVerify
		}
		if requireI1 && !nver {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native kernel isolation unavailable")
			return exitVerify
		}
		if nativeEnabled {
			boundary = true
		}
		if nativeWarning == "" && !nativeEnabled {
			nativeWarning = "native kernel isolation unavailable"
		}
		if nativeWarning != "" {
			printNativeIsolationWarning(nativeWarning)
		}
	}
	// The isolation self-test creates an ephemeral custodian, which hardens
	// this process with PR_SET_DUMPABLE=0. Sandbox launches MUST run this gate
	// only after cmd.Start() so the parent stays dumpable while Go writes the
	// child's /proc/<pid>/{setgroups,uid_map,gid_map} mappings; the child is
	// blocked on the readiness pipe until the gate and custodian are ready.
	startIsolationGate := func() int {
		adapter := hostiso.NewUnixSocketAdapter(boundary)
		if err := adapter.Start(ctx, hostiso.StartConfig{
			ExternalIsolation: boundary, RequireI1: requireI1, NowTick: 1000,
		}); err != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(err.Error()))
			return exitUnsupported
		}
		if namespace {
			nsAdapter := hostiso.NewNamespaceAdapter()
			if err := nsAdapter.Probe(ctx); err != nil {
				fmt.Fprintln(os.Stderr, sanitizeTerminal(err.Error()))
				return exitUnsupported
			}
		}
		return exitOK
	}
	pipeIsolated := sandbox || (nativeEnabled && nativeIsolationNeedsReadyPipe())
	if !pipeIsolated && !(nativeEnabled && platformNativeSpecialStart()) {
		if code := startIsolationGate(); code != exitOK {
			return code
		}
	}

	var roots *x509.CertPool
	if cfg.TLSCAFile != "" {
		pemBytes, perr := readLimited(resolvePath(baseDir, cfg.TLSCAFile), 1<<20)
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
			return exitUsage
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": invalid CA PEM")
			return exitUsage
		}
	}
	sender, terr := transport.New(transport.Config{RootCAs: roots})
	if terr != nil {
		fmt.Fprintln(os.Stderr, sanitizeTerminal(terr.Error()))
		return exitUsage
	}
	var verifier *core.AttestationVerifier
	if cfg.VerifierPubHex != "" || cfg.ReferenceMeasurementHex != "" {
		if cfg.VerifierPubHex == "" || cfg.ReferenceMeasurementHex == "" {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": verifier config requires both pub and measurement")
			return exitUsage
		}
		pub, kerr := parseHex(cfg.VerifierPubHex, ed25519.PublicKeySize)
		if kerr != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(kerr.Error()))
			return exitUsage
		}
		meas, merr := parseHex(cfg.ReferenceMeasurementHex, 32)
		if merr != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(merr.Error()))
			return exitUsage
		}
		var m [32]byte
		copy(m[:], meas)
		v, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
			TrustedKeys: []ed25519.PublicKey{ed25519.PublicKey(pub)}, ReferenceMeasurements: [][32]byte{m},
		})
		if verr != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(verr.Error()))
			return exitUsage
		}
		verifier = v
	}
	// Resolve the IPC socket path early: sandbox children need the socket
	// directory in their environment before launch.
	sockPath := cfg.SocketPath
	if sockPath != "" {
		sockPath = resolvePath(baseDir, sockPath)
	}
	if sockPath == "" {
		dir, derr := os.MkdirTemp("", "railexec")
		if derr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: socket temp dir")
			return exitUsage
		}
		defer os.RemoveAll(dir)
		sockPath = filepath.Join(dir, "c.sock")
	}
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": missing child command")
		return exitUsage
	}

	// setupServices creates the custodian (which hardens this process with
	// PR_SET_DUMPABLE=0) and starts the local IPC server. For sandbox launches
	// it MUST run after cmd.Start(): a non-dumpable parent cannot write the
	// child's /proc/<pid>/setgroups or uid_map/gid_map, which Go surfaces as
	// "fork/exec ...: permission denied" (EACCES).
	setupServices := func() (*core.Custodian, *localipc.Server, int) {
		cust, cerr := core.NewCustodian(core.CustodianConfig{
			RequireHardwareAttestation: cfg.RequireHardwareAttestation,
		})
		if cerr != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(cerr.Error()))
			return nil, nil, exitUnsupported
		}
		secretID := deriveSecretID()
		var cap core.SecretCapability
		cap.PathPrefix = cfg.PathPrefix
		cap.MaxBodyBytes = cfg.MaxBodyBytes
		for _, m := range cfg.AllowedMethods {
			switch strings.ToUpper(strings.TrimSpace(m)) {
			case "GET":
				cap.Methods = append(cap.Methods, core.EgressMethodGET)
			case "POST":
				cap.Methods = append(cap.Methods, core.EgressMethodPOST)
			case "PUT":
				cap.Methods = append(cap.Methods, core.EgressMethodPUT)
			case "PATCH":
				cap.Methods = append(cap.Methods, core.EgressMethodPATCH)
			case "DELETE":
				cap.Methods = append(cap.Methods, core.EgressMethodDELETE)
			default:
				cust.Close()
				fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unknown allowed_methods entry")
				return nil, nil, exitUsage
			}
		}
		if err := cust.RegisterSecretWithCapability(secretID, secret, cfg.HeaderName, cfg.Prefix, cfg.Hosts, cap, core.BootTick()); err != nil {
			cust.Close()
			fmt.Fprintln(os.Stderr, sanitizeTerminal(err.Error()))
			return nil, nil, exitUsage
		}
		custServer, cserr := core.NewCustodianServer(core.CustodianServerConfig{
			Custodian: cust, Verifier: verifier, Sender: sender,
			OnDenial: printCustodianDenial,
		})
		if cserr != nil {
			cust.Close()
			fmt.Fprintln(os.Stderr, sanitizeTerminal(cserr.Error()))
			return nil, nil, exitUsage
		}
		ipcServer, ierr := localipc.NewServer(localipc.ServerConfig{
			SocketPath: sockPath, Handler: custServer, ReplaceStale: true,
			Tick:         core.BootTick,
			FrameTimeout: 2 * time.Second,
		})
		if ierr != nil {
			cust.Close()
			fmt.Fprintln(os.Stderr, sanitizeTerminal(ierr.Error()))
			return nil, nil, exitUsage
		}
		if err := ipcServer.Start(ctx); err != nil {
			cust.Close()
			fmt.Fprintln(os.Stderr, "IO_ERROR: ipc listen")
			return nil, nil, exitUsage
		}
		return cust, ipcServer, exitOK
	}

	denyPaths := nativeDenyPaths(baseDir, secretPath)
	writePaths := []string{baseDir, filepath.Dir(sockPath), os.TempDir()}
	var cmd *exec.Cmd
	if sandbox {
		scmd, serr := newSandboxedCommand(ctx, childArgs)
		if serr != nil {
			fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
			return exitUnsupported
		}
		cmd = scmd
	} else if nativeEnabled {
		ncmd, nerr := newNativeIsolatedCommand(ctx, childArgs, denyPaths, writePaths)
		if nerr != nil {
			if requireI1 {
				fmt.Fprintln(os.Stderr, nerr.Code+": "+sanitizeTerminal(nerr.Detail))
				return exitVerify
			}
			printNativeIsolationWarning(nerr.Detail)
			nativeEnabled = false
			cmd = exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
			if workingDir != "" {
				cmd.Dir = workingDir
			}
		} else {
			cmd = ncmd
		}
	} else {
		cmd = exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
		if workingDir != "" {
			cmd.Dir = workingDir
		}
	}
	childExtra := map[string]string{
		"RAIL_IPC_SOCKET":  sockPath,
		"RAIL_WORKLOAD_ID": wlHex,
	}
	if sandbox {
		childExtra["RAIL_SANDBOX_HOST_SOCKET_DIR"] = filepath.Dir(sockPath)
		childExtra["RAIL_SANDBOX_SOCKET_NAME"] = filepath.Base(sockPath)
		childExtra["RAIL_SANDBOX_READY_FD"] = "3"
	} else if nativeEnabled {
		if nativeIsolationNeedsReadyPipe() {
			childExtra["RAIL_NATIVE_READY_FD"] = "3"
		}
		for k, v := range nativeEnvExtras(denyPaths, writePaths, requireI1) {
			childExtra[k] = v
		}
	} else if cfg.AttestKeyFile != "" {
		childExtra["RAIL_ATTEST_KEY_FILE"] = resolvePath(baseDir, cfg.AttestKeyFile)
	}
	// Internal callers (rail wrap) may add proxy environment variables. The
	// reserved RAIL_ namespace can never be overridden from outside.
	for k, v := range extraEnv {
		if strings.HasPrefix(strings.ToUpper(k), "RAIL_") {
			continue
		}
		childExtra[k] = v
	}
	childEnv, envErr := buildChildEnv(os.Environ(), childExtra)
	if envErr != nil {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": "+sanitizeTerminal(envErr.Error()))
		return exitUsage
	}
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.ExtraFiles = nil
	if namespace && !sandbox {
		if err := applyIsolation(cmd); err != nil {
			fmt.Fprintln(os.Stderr, sanitizeTerminal(err.Error()))
			return exitUnsupported
		}
	}

	var cust *core.Custodian
	var ipcServer *localipc.Server
	var err error
	handled := false
	if pipeIsolated {
		// Start the isolated child before NewCustodian hardens this process.
		// The helper blocks on the readiness pipe until the custodian and IPC
		// server are serving, so no workload request can race ahead.
		readyR, readyW, perr := os.Pipe()
		if perr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: readiness pipe")
			return exitUsage
		}
		cmd.ExtraFiles = []*os.File{readyR}
		startErr := cmd.Start()
		_ = readyR.Close()
		if startErr != nil {
			_ = readyW.Close()
			if nativeEnabled && !sandbox {
				if requireI1 {
					fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native kernel isolation launch failed: "+sanitizeTerminal(startErr.Error()))
					return exitVerify
				}
				printNativeIsolationWarning(startErr.Error())
				fb := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
				fb.Env = filterNativeEnv(cmd.Env)
				fb.Stdin = cmd.Stdin
				fb.Stdout = cmd.Stdout
				fb.Stderr = cmd.Stderr
				if workingDir != "" {
					fb.Dir = workingDir
				}
				var code int
				cust, ipcServer, code = setupServices()
				if code != exitOK {
					return code
				}
				if beforeRun != nil {
					beforeRun(sockPath)
				}
				err = fb.Run()
			} else {
				fmt.Fprintln(os.Stderr, sanitizeTerminal(sandboxLaunchError(startErr).Error()))
				return exitUnsupported
			}
		} else {
			if code := startIsolationGate(); code != exitOK {
				_ = readyW.Close()
				_ = cmd.Wait()
				return code
			}
			var code int
			cust, ipcServer, code = setupServices()
			if code != exitOK {
				_ = readyW.Close()
				_ = cmd.Wait()
				return code
			}
			if beforeRun != nil {
				beforeRun(sockPath)
			}
			readyErr := error(nil)
			if _, werr := readyW.Write([]byte{1}); werr != nil {
				readyErr = werr
			}
			_ = readyW.Close()
			if readyErr != nil && !nativeEnabled {
				_ = cmd.Wait()
				fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": sandbox launch failed: readiness signal failed")
				return exitUnsupported
			}
			err = cmd.Wait()
			if nativeEnabled && !sandbox && err != nil {
				var exitErr interface{ ExitCode() int }
				if errors.As(err, &exitErr) && exitErr.ExitCode() == sandboxSetupExitCode {
					if requireI1 {
						fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native kernel isolation setup failed")
						return exitVerify
					}
					printNativeIsolationWarning("native isolation setup failed")
					fb := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
					fb.Env = filterNativeEnv(cmd.Env)
					fb.Stdin = cmd.Stdin
					fb.Stdout = cmd.Stdout
					fb.Stderr = cmd.Stderr
					if workingDir != "" {
						fb.Dir = workingDir
					}
					err = fb.Run()
				}
			}
		}
	} else if nativeEnabled && platformNativeSpecialStart() {
		var code int
		handled, code, err = platformNativeRun(ctx, cmd, baseDir, secretPath, sockPath, workingDir,
			childArgs, requireI1, beforeRun, setupServices)
		if handled && code != exitOK {
			return code
		}
	} else {
		var code int
		cust, ipcServer, code = setupServices()
		if code != exitOK {
			return code
		}
		if beforeRun != nil {
			beforeRun(sockPath)
		}
		err = cmd.Run()
	}
	if cust != nil {
		defer cust.Close()
	}
	if ipcServer != nil {
		defer ipcServer.Close()
	}
	_ = handled
	if err == nil {
		return exitOK
	}
	var exitErr interface{ ExitCode() int }
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if sandbox && code == sandboxSetupExitCode {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": linux sandbox setup failed")
			return exitUnsupported
		}
		if code < 0 {
			return exitUsage
		}
		return code
	}
	fmt.Fprintln(os.Stderr, "EXEC_FAILED")
	return exitUsage
}

func filterNativeEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "RAIL_NATIVE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// sandboxLaunchError wraps a cmd.Start failure with the stable
// UNSUPPORTED_SUBSTRATE code while preserving the exact Go error chain
// (for example fork/exec ...: operation not permitted).
func sandboxLaunchError(err error) error {
	return fmt.Errorf("%s: sandbox launch failed: %w", core.ErrUnsupportedSubstrate, err)
}

func deriveSecretID() [16]byte {
	sum := sha256.Sum256([]byte("rail-exec-secret-v1"))
	var id [16]byte
	copy(id[:], sum[:16])
	if isZero16(id) {
		id[0] = 1
	}
	return id
}

func isZero16(v [16]byte) bool {
	var x byte
	for _, b := range v {
		x |= b
	}
	return x == 0
}
