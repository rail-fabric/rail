// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

type pendingEscrowMeta struct {
	Command   []string `json:"command"`
	Namespace bool     `json:"namespace"`
}

func runApprove(args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	escrowID := fs.String("escrow-id", "", "pending escrow id (32 hex)")
	noExec := fs.Bool("no-exec", false, "write the approval receipt without executing the held workload")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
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
	pendingDir := resolvePath(baseDir, cfg.PendingDir)
	if pendingDir == "" {
		pendingDir = filepath.Join(baseDir, ".rail", "pending")
	}
	id := strings.ToLower(strings.TrimSpace(*escrowID))
	if id == "" {
		entries, rerr := os.ReadDir(pendingDir)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: no pending escrow")
			return exitVerify
		}
		names := []string{}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".env") {
				names = append(names, strings.TrimSuffix(e.Name(), ".env"))
			}
		}
		if len(names) == 0 {
			fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: no pending escrow")
			return exitVerify
		}
		if len(names) > 1 {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": multiple pending escrows; specify --escrow-id")
			return exitVerify
		}
		id = names[0]
	}
	idBytes, derr := hex.DecodeString(id)
	if derr != nil || len(idBytes) != 16 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": escrow id must be 32 hex chars")
		return exitUsage
	}
	var idem [16]byte
	copy(idem[:], idBytes)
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
	envHex, rerr := readLimited(filepath.Join(pendingDir, id+".env"), 20000)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: pending escrow envelope missing")
		return exitVerify
	}
	envBytes, herr := hex.DecodeString(strings.TrimSpace(string(envHex)))
	if herr != nil {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope is not hex")
		return exitVerify
	}
	view, pcode := core.ParseEnvelope(envBytes)
	if pcode != core.ReasonOK {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope malformed")
		return exitVerify
	}
	if hex.EncodeToString(view.IdempotencyKey[:]) != id {
		fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending envelope id mismatch")
		return exitVerify
	}
	var pmeta pendingEscrowMeta
	if metaRaw, merr := readLimited(filepath.Join(pendingDir, id+".json"), 1<<20); merr == nil {
		if jerr := json.Unmarshal(metaRaw, &pmeta); jerr != nil {
			fmt.Fprintln(os.Stderr, core.ErrEscrowInvalid+": pending metadata malformed")
			return exitVerify
		}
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
	if err := la.approveNew(apprRaw[:]); err != nil {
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
		childExit = runChildWorkload(baseDir, cfg, hex.EncodeToString(view.WorkloadID[:]), pmeta.Command, false, false, pmeta.Namespace, stdout, nil)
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
