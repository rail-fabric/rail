// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rail/core"
)

const pendingEscrowDomain = "RAIL-PENDING-ESCROW-V1"

type pendingEscrowMeta struct {
	EscrowID         string   `json:"escrow_id"`
	WorkloadID       string   `json:"workload_id"`
	ResourceID       uint64   `json:"resource_id"`
	AmountMinor      int64    `json:"amount_minor"`
	PolicyHash       string   `json:"policy_hash"`
	FencingToken     uint64   `json:"fencing_token"`
	Command          []string `json:"command"`
	Namespace        bool     `json:"namespace"`
	Sandbox          bool     `json:"sandbox,omitempty"`
	WorkingDir       string   `json:"working_dir"`
	WorkingDirSHA256 string   `json:"working_dir_sha256"`
	Signer           string   `json:"signer"`
	Signature        string   `json:"signature,omitempty"`
}

type pendingEscrowContext struct {
	id         string
	idem       [16]byte
	envBytes   []byte
	view       core.EnvelopeView
	meta       pendingEscrowMeta
	pendingDir string
}

func pendingWorkingDirDigest(dir string) string {
	sum := sha256.Sum256([]byte("RAIL-PENDING-CWD-V1" + dir))
	return hex.EncodeToString(sum[:])
}

func pendingEscrowSigningBytes(m *pendingEscrowMeta) []byte {
	cp := *m
	cp.Signature = ""
	raw, _ := json.Marshal(&cp)
	return append([]byte(pendingEscrowDomain), raw...)
}

func loadExistingKeyPub(path string) (ed25519.PublicKey, *core.Error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errOf(core.ErrEscrowInvalid, "pending signer key unavailable")
	}
	seed, derr := hex.DecodeString(strings.TrimSpace(string(data)))
	if derr != nil || len(seed) != ed25519.SeedSize {
		return nil, errOf(core.ErrEscrowInvalid, "pending signer key invalid")
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

func signPendingEscrow(baseDir string, cfg *workspaceConfig, m *pendingEscrowMeta) *core.Error {
	var priv ed25519.PrivateKey
	var signer string
	approverPriv, _, aerr := loadApprover(baseDir, cfg)
	if aerr != nil {
		return aerr
	}
	if approverPriv != nil {
		priv = approverPriv
		signer = "approver"
	} else {
		attestPath := resolvePath(baseDir, cfg.AttestKeyFile)
		if attestPath == "" {
			attestPath = filepath.Join(baseDir, ".rail", "attest.key")
		}
		attestPriv, _, kerr := ensureHexKey(attestPath)
		if kerr != nil {
			return kerr
		}
		priv = attestPriv
		signer = "attest"
	}
	m.Signer = signer
	m.Signature = ""
	sig := ed25519.Sign(priv, pendingEscrowSigningBytes(m))
	m.Signature = hex.EncodeToString(sig)
	return nil
}

func verifyPendingEscrow(baseDir string, cfg *workspaceConfig, m *pendingEscrowMeta) *core.Error {
	if m == nil || m.Signer == "" || m.Signature == "" {
		return errOf(core.ErrEscrowInvalid, "pending metadata unsigned")
	}
	sig, derr := hex.DecodeString(m.Signature)
	if derr != nil || len(sig) != ed25519.SignatureSize {
		return errOf(core.ErrEscrowInvalid, "pending metadata signature malformed")
	}
	var pub ed25519.PublicKey
	switch m.Signer {
	case "approver":
		priv, _, aerr := loadApprover(baseDir, cfg)
		if aerr != nil {
			return errOf(core.ErrEscrowInvalid, "pending approver key invalid")
		}
		if priv == nil {
			return errOf(core.ErrEscrowInvalid, "pending approver key unavailable")
		}
		pub = priv.Public().(ed25519.PublicKey)
	case "attest":
		attestPath := resolvePath(baseDir, cfg.AttestKeyFile)
		if attestPath == "" {
			attestPath = filepath.Join(baseDir, ".rail", "attest.key")
		}
		var kerr *core.Error
		pub, kerr = loadExistingKeyPub(attestPath)
		if kerr != nil {
			return errOf(core.ErrEscrowInvalid, "pending attest key unavailable")
		}
	default:
		return errOf(core.ErrEscrowInvalid, "pending signer unknown")
	}
	if !ed25519.Verify(pub, pendingEscrowSigningBytes(m), sig) {
		return errOf(core.ErrEscrowInvalid, "pending metadata signature invalid")
	}
	if m.WorkingDir == "" || m.WorkingDirSHA256 != pendingWorkingDirDigest(m.WorkingDir) {
		return errOf(core.ErrEscrowInvalid, "pending working directory digest mismatch")
	}
	return nil
}

// resolvePendingEscrow resolves and validates the pending escrow context for
// approve, --qr, --web-ui, and --response paths (shared helper).
func resolvePendingEscrow(baseDir string, cfg *workspaceConfig, idFlag string) (*pendingEscrowContext, int) {
	pendingDir := resolvePath(baseDir, cfg.PendingDir)
	if pendingDir == "" {
		pendingDir = filepath.Join(baseDir, ".rail", "pending")
	}
	id := strings.ToLower(strings.TrimSpace(idFlag))
	if id == "" {
		entries, rerr := os.ReadDir(pendingDir)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: no pending escrow")
			return nil, exitVerify
		}
		names := []string{}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".env") {
				names = append(names, strings.TrimSuffix(e.Name(), ".env"))
			}
		}
		if len(names) == 0 {
			fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: no pending escrow")
			return nil, exitVerify
		}
		if len(names) > 1 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": multiple pending escrows; specify --escrow-id")
			return nil, exitVerify
		}
		id = names[0]
	}
	idBytes, derr := hex.DecodeString(id)
	if derr != nil || len(idBytes) != 16 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": escrow id must be 32 hex chars")
		return nil, exitUsage
	}
	var idem [16]byte
	copy(idem[:], idBytes)
	envHex, rerr := readLimited(filepath.Join(pendingDir, id+".env"), 20000)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: pending escrow envelope missing")
		return nil, exitVerify
	}
	envBytes, herr := hex.DecodeString(strings.TrimSpace(string(envHex)))
	if herr != nil {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope is not hex")
		return nil, exitVerify
	}
	view, pcode := core.ParseEnvelope(envBytes)
	if pcode != core.ReasonOK {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope malformed")
		return nil, exitVerify
	}
	if hex.EncodeToString(view.IdempotencyKey[:]) != id {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope id mismatch")
		return nil, exitVerify
	}
	var pmeta pendingEscrowMeta
	metaRaw, merr := readLimited(filepath.Join(pendingDir, id+".json"), 1<<20)
	if merr != nil {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending metadata missing")
		return nil, exitVerify
	}
	if jerr := json.Unmarshal(metaRaw, &pmeta); jerr != nil {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending metadata malformed")
		return nil, exitVerify
	}
	if pmeta.EscrowID != id {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending metadata escrow id mismatch")
		return nil, exitVerify
	}
	if verr := verifyPendingEscrow(baseDir, cfg, &pmeta); verr != nil {
		fmt.Fprintln(os.Stderr, verr.Code+": "+sanitizeTerminal(verr.Detail))
		return nil, exitVerify
	}
	return &pendingEscrowContext{id: id, idem: idem, envBytes: envBytes, view: view, meta: pmeta, pendingDir: pendingDir}, exitOK
}

func runApprove(args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	escrowID := fs.String("escrow-id", "", "pending escrow id (32 hex)")
	approvalKey := fs.String("approval-key", "", "operator approval private key path (default: RAIL_APPROVAL_KEY or ~/.rail-operator/approval.key)")
	noExec := fs.Bool("no-exec", false, "write the approval receipt without executing the held workload")
	qrFlag := fs.Bool("qr", false, "print canonical approval challenge URI and terminal QR without releasing")
	webUI := fs.String("web-ui", "", "write self-contained offline approval HTML to path without releasing")
	response := fs.String("response", "", "signed rail-approve-v1 approval token")
	responseFile := fs.String("response-file", "", "file containing a signed rail-approve-v1 approval token")
	allowLocalWebhook := fs.Bool("allow-local-webhook", false, "allow loopback approval webhooks (local testing)")
	notifyFlag := fs.Bool("notify", false, "send native desktop notification on escrow hold")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = allowLocalWebhook
	_ = notifyFlag
	parseArgs := args
	leadingID := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		parseArgs = args[1:]
	}
	if ok, code := parse(fs, parseArgs); !ok {
		return code
	}
	pos := fs.Args()
	if leadingID != "" {
		if strings.TrimSpace(*escrowID) != "" || len(pos) > 0 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected positional arguments")
			return exitUsage
		}
		*escrowID = leadingID
	} else if len(pos) == 1 && strings.TrimSpace(*escrowID) == "" {
		*escrowID = pos[0]
	} else if len(pos) > 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected positional arguments")
		return exitUsage
	}
	modes := 0
	for _, set := range []bool{*qrFlag, strings.TrimSpace(*webUI) != "", strings.TrimSpace(*response) != "", strings.TrimSpace(*responseFile) != ""} {
		if set {
			modes++
		}
	}
	if modes > 1 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --qr, --web-ui, --response, and --response-file are mutually exclusive")
		return exitUsage
	}
	baseDir := *workspace
	if baseDir == "" {
		baseDir = "."
	}
	cfgPath := filepath.Join(baseDir, "rail.workspace.json")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitVerify
	}
	if herr := validateWorkspaceHygiene(baseDir, cfg); herr != nil {
		fmt.Fprintln(os.Stderr, herr.Code+": "+sanitizeTerminal(herr.Detail))
		return exitVerify
	}
	if cfg.Policy == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workspace has no policy")
		return exitUsage
	}
	policyPath := resolvePath(baseDir, cfg.Policy)
	policy, policyBytes, diags, perr := loadCompiledPolicy(policyPath)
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
	ctx, pcode := resolvePendingEscrow(baseDir, cfg, *escrowID)
	if pcode != exitOK {
		return pcode
	}
	id := ctx.id
	idem := ctx.idem
	view := ctx.view
	envBytes := ctx.envBytes
	pmeta := ctx.meta
	pendingDir := ctx.pendingDir
	requestHash := view.RequestDigest

	if *qrFlag {
		ch, cerr := newApprovalChallenge(cfg.WorkspaceID, id, requestHash, time.Now())
		if cerr != nil {
			fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
			return exitVerify
		}
		terminal, svg, qerr := approvalChallengeQR(ch.URI())
		if qerr != nil {
			fmt.Fprintln(os.Stderr, qerr.Code+": "+sanitizeTerminal(qerr.Detail))
			return exitVerify
		}
		if *jsonOut {
			emitJSON(map[string]any{
				"uri": ch.URI(), "workspace_id": ch.WorkspaceID, "escrow_id": ch.EscrowID,
				"request_hash": ch.RequestHash, "expires_at": ch.ExpiresAt, "challenge": ch.Challenge,
				"qr": terminal, "svg": svg,
			})
			return exitOK
		}
		fmt.Print(terminal)
		fmt.Print(formatChallengeBlock(ch))
		return exitOK
	}
	if strings.TrimSpace(*webUI) != "" {
		ch, cerr := newApprovalChallenge(cfg.WorkspaceID, id, requestHash, time.Now())
		if cerr != nil {
			fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
			return exitVerify
		}
		if werr := writeApprovalWebUI(*webUI, cfg, ch, requestHash, time.Now()); werr != nil {
			fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
			return exitUsage
		}
		if *jsonOut {
			emitJSON(map[string]any{
				"web_ui": filepath.ToSlash(*webUI), "uri": ch.URI(), "expires_at": ch.ExpiresAt,
				"escrow_id": ch.EscrowID, "request_hash": ch.RequestHash,
			})
			return exitOK
		}
		fmt.Printf("wrote offline approval UI: %s\napprove_uri: %s\nexpires_at: %d\n", sanitizeTerminal(*webUI), ch.URI(), ch.ExpiresAt)
		return exitOK
	}
	var verified *verifiedApproval
	token := strings.TrimSpace(*response)
	if strings.TrimSpace(*responseFile) != "" {
		raw, rerr := readLimited(*responseFile, 8192)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot read response file")
			return exitUsage
		}
		token = strings.TrimSpace(string(raw))
	}
	if token != "" {
		v, verr := verifyApprovalToken(cfg, token, cfg.WorkspaceID, id, requestHash, time.Now().Unix())
		if verr != nil {
			fmt.Fprintln(os.Stderr, verr.Code+": "+sanitizeTerminal(verr.Detail))
			return exitVerify
		}
		verified = v
	}

	la, serr := setupLaunchAuthority(baseDir, cfg, policy, policyBytes)
	if serr != nil {
		fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
		return exitVerify
	}
	defer la.Close()
	if la.usedEscrows[idem] {
		fmt.Fprintln(os.Stderr, "ESCROW_ALREADY_RELEASED: escrow has already been released in this workspace")
		return exitVerify
	}
	apprPriv, apprID, aerr := loadApprover(baseDir, cfg)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, aerr.Code+": "+sanitizeTerminal(aerr.Detail))
		return exitVerify
	}
	if apprPriv == nil {
		fmt.Fprintln(os.Stderr, core.ErrApprovalInvalid+": approver key missing")
		return exitVerify
	}
	resp, subErr := la.auth.Submit(envBytes)
	if subErr != nil {
		printGuidance(guidance{
			title: "escrow approval failed", reasonCode: uint16(core.ReasonCodeOf(subErr)), reason: core.ReasonName(core.ReasonCodeOf(subErr)),
			resourceID: fmt.Sprintf("%d", view.ResourceID), policyRule: describeRule(policy, view.ResourceID),
			requestID: id, next: "rail policy explain --file " + shellQuote(policyPath) + " --resource " + fmt.Sprintf("%d", view.ResourceID) + " --op authorize_mutation --amount " + fmt.Sprintf("%d", view.AmountMinor),
		})
		return exitVerify
	}
	if resp.Decision() != core.DecisionEscrow {
		printGuidance(guidance{
			title: "escrow approval failed", reasonCode: uint16(resp.Reason()), reason: core.ReasonName(resp.Reason()),
			resourceID: fmt.Sprintf("%d", view.ResourceID), policyRule: describeRule(policy, view.ResourceID),
			requestID: id, next: "rail policy explain --file " + shellQuote(policyPath) + " --resource " + fmt.Sprintf("%d", view.ResourceID) + " --op authorize_mutation --amount " + fmt.Sprintf("%d", view.AmountMinor),
		})
		return exitVerify
	}
	appr := &core.Approval{
		RequestDigest: view.RequestDigest, IdempotencyKey: view.IdempotencyKey, FencingToken: resp.FencingToken(),
		PolicyEpoch: policy.PolicyEpoch, AuthorityEpoch: policy.AuthorityEpoch,
		ExpiresTick: launchTick + policy.MaxEscrowTicks, ApproverID: apprID,
	}
	if err := core.SignApproval(appr, apprPriv); err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	apprRaw := core.EncodeApproval(appr)
	var approveErr *core.Error
	if verified != nil {
		switch verified.Alg {
		case "ed25519":
			approveErr = la.approveNewWithOperator(verified.OP, apprRaw[:])
		case "p256":
			approveErr = la.approveNewWithP256(verified.P256Pub, verified.OP, apprRaw[:])
		case "webauthn-p256":
			approveErr = la.approveNewWithWebAuthn(verified.P256Pub, verified.OP, verified.AuthData, verified.ClientData, verified.WebAuthnSig, apprRaw[:])
		default:
			approveErr = errOf(core.ErrApprovalInvalid, "approval token algorithm unsupported")
		}
	} else if strings.TrimSpace(cfg.OperatorApprovalPubkey) != "" {
		opPub, perr := parseOperatorApprovalPubkey(cfg.OperatorApprovalPubkey)
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
			return exitVerify
		}
		keyPath := resolveOperatorApprovalKeyPath(*approvalKey)
		opPriv, derivedPub, kerr := loadOperatorApprovalKey(keyPath, false)
		if kerr != nil {
			fmt.Fprintln(os.Stderr, kerr.Code+": "+sanitizeTerminal(kerr.Detail))
			return exitVerify
		}
		if !equalBytes(derivedPub, opPub) {
			fmt.Fprintln(os.Stderr, core.ErrApprovalInvalid+": operator approval key does not match workspace operator_approval_pubkey")
			return exitVerify
		}
		opAppr, oerr := core.SignOperatorApproval(opPriv, cfg.WorkspaceID, id, view.RequestDigest, uint64(time.Now().Unix()))
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr.Code+": "+sanitizeTerminal(oerr.Detail))
			return exitVerify
		}
		approveErr = la.approveNewWithOperator(opAppr, apprRaw[:])
	} else {
		approveErr = la.approveNew(apprRaw[:])
	}
	if approveErr != nil {
		err := approveErr
		printGuidance(guidance{
			title: "escrow approval failed", reasonCode: uint16(core.ReasonCodeOf(err)), reason: core.ReasonName(core.ReasonCodeOf(err)),
			resourceID: fmt.Sprintf("%d", view.ResourceID), policyRule: describeRule(policy, view.ResourceID),
			requestID: id, next: "rail approve --workspace " + shellQuote(baseDir) + " --escrow-id " + id,
		})
		return exitVerify
	}
	relEnv, berr := core.BuildEnvelope(core.OpcodeEscrowRelease, 0, policy.PolicyEpoch, resp.FencingToken(), la.nextSequence(),
		view.AmountMinor, view.WorkloadID, view.ResourceID, view.IdempotencyKey, view.Payload)
	if berr != nil {
		fmt.Fprintln(os.Stderr, berr.Code+": "+sanitizeTerminal(berr.Detail))
		return exitVerify
	}
	relResp, relErr := la.submitNew(relEnv)
	if relErr != nil || relResp.Decision() != core.DecisionAllow {
		code := relResp.Reason()
		if relErr != nil {
			code = core.ReasonCodeOf(relErr)
		}
		printGuidance(guidance{
			title: "escrow release failed", reasonCode: uint16(code), reason: core.ReasonName(code),
			resourceID: fmt.Sprintf("%d", view.ResourceID), policyRule: describeRule(policy, view.ResourceID),
			requestID: id, next: "rail policy explain --file " + shellQuote(policyPath) + " --resource " + fmt.Sprintf("%d", view.ResourceID) + " --op authorize_mutation --amount " + fmt.Sprintf("%d", view.AmountMinor),
		})
		return exitVerify
	}
	receiptsDir := resolvePath(baseDir, cfg.ReceiptsDir)
	if receiptsDir == "" {
		receiptsDir = filepath.Join(baseDir, ".rail", "receipts")
	}
	meta := map[string]any{
		"action": "escrow_release", "escrow_id": id, "resource_id": view.ResourceID,
		"amount_minor": view.AmountMinor, "workload_id": hex.EncodeToString(view.WorkloadID[:]),
		"policy_hash": hex.EncodeToString(policy.Hash[:]),
	}
	artifacts, werr := writeReceiptArtifacts(receiptsDir, la, relResp.ReceiptSeq(), meta)
	if werr != nil {
		fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
		return exitVerify
	}
	autoCompact(baseDir, cfg)
	_ = os.Remove(filepath.Join(pendingDir, id+".env"))
	_ = os.Remove(filepath.Join(pendingDir, id+".json"))

	executed := false
	childExit := exitOK
	if !*noExec && len(pmeta.Command) > 0 {
		executed = true
		stdout := os.Stdout
		if *jsonOut {
			// Keep stdout as a single JSON document; child diagnostics go to stderr.
			stdout = os.Stderr
		}
		childExit = runChildWorkload(baseDir, cfg, hex.EncodeToString(view.WorkloadID[:]), pmeta.Command, false, false, pmeta.Namespace, pmeta.Sandbox, pmeta.WorkingDir, stdout, os.Stderr, nil, nil, nil)
	}
	if *jsonOut {
		emitJSON(map[string]any{
			"approved": true, "decision": "ALLOW", "escrow_id": id, "sequence": relResp.ReceiptSeq(),
			"receipt": artifacts, "executed": executed, "child_exit_code": childExit,
		})
		if childExit != exitOK {
			return childExit
		}
		return exitOK
	}
	printPrettyHeader("RAIL ESCROW APPROVED")
	printPrettyKV("escrow_id", id)
	printPrettyKV("decision", "ALLOW")
	printPrettyKV("sequence", fmt.Sprintf("%d", relResp.ReceiptSeq()))
	printPrettyKV("receipt", artifacts.ReceiptFile)
	printPrettyKV("entry", artifacts.EntryFile)
	printPrettyKV("next", artifacts.VerifyCommand)
	if executed {
		printPrettyKV("executed", "true")
	}
	if childExit != exitOK {
		return childExit
	}
	return exitOK
}
