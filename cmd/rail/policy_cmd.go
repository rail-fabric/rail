// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"rail/core"
	"rail/core/policyfile"
)

type policyResult struct {
	Valid          bool                    `json:"valid"`
	Error          string                  `json:"error,omitempty"`
	SourceKind     string                  `json:"source_kind,omitempty"`
	PolicyEpoch    uint64                  `json:"policy_epoch,omitempty"`
	AuthorityEpoch uint64                  `json:"authority_epoch,omitempty"`
	RuleCount      int                     `json:"rule_count,omitempty"`
	PolicyHash     string                  `json:"policy_hash,omitempty"`
	Diagnostics    []policyfile.Diagnostic `json:"diagnostics,omitempty"`
}

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: policy compile|check|explain ...")
		return exitUsage
	}
	switch args[0] {
	case "compile":
		return policyCompile(args[1:])
	case "check":
		return policyCheck(args[1:])
	case "explain":
		return policyExplain(args[1:])
	case "test":
		return runPolicyTest(args[1:])
	case "diff":
		return runPolicyDiff(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: policy compile|check|explain|test|diff ...")
		return exitUsage
	}
}

func policyCompile(args []string) int {
	fs := flag.NewFlagSet("policy compile", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "policy source file (rail.toml or rail.json)")
	out := fs.String("out", "", "output binary policy file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *file == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": missing file")
		return exitUsage
	}
	raw, rerr := readLimited(*file, core.PolicyHardCapBytes)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, rerr.Code+": "+sanitizeTerminal(rerr.Detail))
		return exitVerify
	}
	res := policyfile.CompileAuto(filepath.Base(*file), raw)
	if len(res.Diagnostics) > 0 {
		if *jsonOut {
			emitJSON(map[string]any{"compiled": false, "diagnostics": res.Diagnostics})
		}
		for _, d := range res.Diagnostics {
			fmt.Fprintln(os.Stderr, formatDiagnostic(*file, d))
		}
		return exitVerify
	}
	if *out != "" {
		if err := writeFileAtomic(*out, res.Policy, 0o644); err != nil {
			if *jsonOut {
				emitJSON(map[string]any{"compiled": false, "error": "IO_ERROR: cannot write output"})
			}
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write output")
			return exitUsage
		}
	}
	hashHex := hex.EncodeToString(res.PolicyHash[:])
	if *jsonOut {
		emitJSON(map[string]any{
			"compiled": true, "rule_count": res.RuleCount, "policy_hash": hashHex, "out": filepath.ToSlash(*out),
		})
	} else {
		fmt.Printf("compiled rules=%d hash=%s\n", res.RuleCount, hashHex)
		if *out != "" {
			fmt.Printf("wrote %s\n", sanitizeTerminal(*out))
		}
	}
	return exitOK
}

func policyCheck(args []string) int {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "compiled policy or policy source file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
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
		fmt.Fprintln(os.Stderr, sanitizeTerminal(rerr.Code)+": "+sanitizeTerminal(rerr.Detail))
		return exitVerify
	}
	kind := "binary"
	policyBytes := raw
	if !(len(raw) >= 8 && (string(raw[:8]) == "RAILPOL1" || string(raw[:8]) == "RAILPOL2")) {
		kind = "source"
		res := policyfile.CompileAuto(filepath.Base(*file), raw)
		if len(res.Diagnostics) > 0 {
			d := res.Diagnostics[0]
			errText := fmt.Sprintf("%s: line %d col %d: %s", d.Code, d.Line, d.Column, d.Message)
			if *jsonOut {
				emitJSON(policyResult{Valid: false, Error: errText, SourceKind: kind, Diagnostics: res.Diagnostics})
			}
			for _, diag := range res.Diagnostics {
				fmt.Fprintln(os.Stderr, formatDiagnostic(*file, diag))
			}
			return exitVerify
		}
		policyBytes = res.Policy
	}
	p, perr := core.ParsePolicy(policyBytes)
	if perr != nil {
		if *jsonOut {
			emitJSON(policyResult{Valid: false, Error: perr.Code + ": " + perr.Detail, SourceKind: kind})
		}
		fmt.Fprintln(os.Stderr, sanitizeTerminal(perr.Code)+": "+sanitizeTerminal(perr.Detail))
		return exitVerify
	}
	hash := core.PolicyHash(policyBytes)
	if *jsonOut {
		emitJSON(policyResult{
			Valid: true, SourceKind: kind, PolicyEpoch: p.PolicyEpoch, AuthorityEpoch: p.AuthorityEpoch,
			RuleCount: p.RuleCount, PolicyHash: hex.EncodeToString(hash[:]),
		})
	} else {
		fmt.Printf("valid policy source_kind=%s policy_epoch=%d authority_epoch=%d rules=%d hash=%s\n",
			kind, p.PolicyEpoch, p.AuthorityEpoch, p.RuleCount, hex.EncodeToString(hash[:]))
	}
	return exitOK
}

func labelsForPolicy(path string) map[uint64]string {
	labels := map[uint64]string{}
	raw, err := os.ReadFile(path)
	if err != nil || (len(raw) >= 8 && string(raw[:8]) == "RAILPOL1") {
		return labels
	}
	res := policyfile.CompileAuto(filepath.Base(path), raw)
	if len(res.Diagnostics) != 0 {
		return labels
	}
	for _, r := range res.Rules {
		if r.Label != "" {
			labels[r.ResourceID] = r.Label
		}
	}
	return labels
}

type explainRule struct {
	ResourceID           uint64 `json:"resource_id"`
	Label                string `json:"label,omitempty"`
	AllowedOps           uint16 `json:"allowed_ops"`
	MaxAmountMinor       int64  `json:"max_amount_minor"`
	SpendLimitMinor      int64  `json:"spend_limit_minor"`
	RateLimit            uint64 `json:"rate_limit"`
	EscrowThresholdMinor int64  `json:"escrow_threshold_minor"`
	RequireEscrow        bool   `json:"require_escrow"`
	AllowedMethods       uint32 `json:"allowed_methods,omitempty"`
	MaxBodyBytes         uint32 `json:"max_body_bytes,omitempty"`
	PathPrefix           string `json:"path_prefix,omitempty"`
}

func explainRuleAt(p *core.CompiledPolicy, i int, labels map[uint64]string) (explainRule, bool) {
	r, ok := policyRuleAt(p, i)
	if !ok {
		return explainRule{}, false
	}
	out := explainRule{
		ResourceID: r.ResourceID, Label: labels[r.ResourceID], AllowedOps: r.AllowedOps,
		MaxAmountMinor: r.MaxAmountMinor, SpendLimitMinor: r.SpendLimitMinor, RateLimit: r.RateLimit,
		EscrowThresholdMinor: r.EscrowThresholdMinor, RequireEscrow: r.Flags&core.PolicyRuleFlagRequireEscrow != 0,
	}
	if p.V2 != nil && i < len(p.V2.Rules) {
		out.AllowedMethods = p.V2.Rules[i].AllowedMethods
		out.MaxBodyBytes = p.V2.Rules[i].MaxBodyBytes
		out.PathPrefix = p.V2.Rules[i].PathPrefix
	}
	return out, true
}

type explainOutput struct {
	Decision     string       `json:"decision"`
	Reason       string       `json:"reason"`
	ReasonCode   uint16       `json:"reason_code"`
	PolicyEpoch  uint64       `json:"policy_epoch"`
	ResourceID   uint64       `json:"resource_id"`
	Op           string       `json:"op"`
	AmountMinor  int64        `json:"amount_minor"`
	Rule         *explainRule `json:"rule"`
	Explanation  string       `json:"explanation"`
	ReproduceCmd string       `json:"reproduce"`
}

func opFromName(name string) (uint8, bool) {
	switch name {
	case "authorize_mutation":
		return core.OpcodeAuthorizeMutation, true
	case "read":
		return core.OpcodeAuthorizeRead, true
	case "escrow_release":
		return core.OpcodeEscrowRelease, true
	default:
		return 0, false
	}
}

func explainReason(reason core.ReasonCode) string {
	switch reason {
	case core.ReasonOK:
		return "request is allowed by the matched rule and the global default op mask"
	case core.ReasonEscrowRequired:
		return "request matches an escrow condition: amount >= escrow_threshold_minor, require_escrow is set, or the envelope requests escrow"
	case core.ReasonResourceNotAllowed:
		return "no rule matches the resource_id, or the op bit is not enabled by both the rule and default_allowed_ops"
	case core.ReasonAmountInvalid:
		return "amount is negative or exceeds the matched rule max_amount_minor"
	case core.ReasonSpendLimit:
		return "amount exceeds the remaining spend limit of the matched rule"
	case core.ReasonRateLimit:
		return "rate limit of the matched rule is exhausted"
	case core.ReasonStaleEpoch:
		return "envelope policy_epoch does not match the compiled policy epoch"
	case core.ReasonLeaseExpired:
		return "authority lease has expired"
	case core.ReasonSequenceReplay:
		return "request sequence is not greater than the last sequence for this workload"
	default:
		return "decision kernel returned " + core.ReasonName(reason)
	}
}

func policyExplain(args []string) int {
	fs := flag.NewFlagSet("policy explain", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "compiled policy or policy source file")
	resource := fs.Uint64("resource", 0, "resource id to explain (0 = policy summary)")
	opName := fs.String("op", "authorize_mutation", "read|authorize_mutation|escrow_release")
	amount := fs.Int64("amount", 0, "amount in minor units")
	jsonOut := fs.Bool("json", false, "emit JSON")
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *jsonOut && *pretty {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --json and --pretty are mutually exclusive")
		return exitUsage
	}
	if *file == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": missing file")
		return exitUsage
	}
	p, _, diags, err := loadCompiledPolicy(*file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if len(diags) > 0 {
		for _, d := range diags {
			fmt.Fprintln(os.Stderr, formatDiagnostic(*file, d))
		}
		return exitVerify
	}
	labels := labelsForPolicy(*file)
	hashHex := hex.EncodeToString(p.Hash[:])
	if *resource == 0 {
		if *jsonOut {
			rules := make([]explainRule, 0, p.RuleCount)
			for i := 0; i < p.RuleCount; i++ {
				if r, ok := explainRuleAt(p, i, labels); ok {
					rules = append(rules, r)
				}
			}
			emitJSON(map[string]any{
				"policy_hash": hashHex, "policy_epoch": p.PolicyEpoch, "authority_epoch": p.AuthorityEpoch,
				"min_policy_epoch": p.MinPolicyEpoch, "lease_ttl": p.LeaseTTL, "max_escrow_ticks": p.MaxEscrowTicks,
				"default_allowed_ops": opList(p.DefaultAllowedOps), "rule_count": p.RuleCount, "rules": rules,
			})
			return exitOK
		}
		printPrettyHeader("RAIL POLICY SUMMARY")
		printPrettyKV("policy_hash", hashHex)
		printPrettyKV("policy_epoch", fmt.Sprintf("%d", p.PolicyEpoch))
		printPrettyKV("authority_epoch", fmt.Sprintf("%d", p.AuthorityEpoch))
		printPrettyKV("min_policy_epoch", fmt.Sprintf("%d", p.MinPolicyEpoch))
		printPrettyKV("lease_ttl", fmt.Sprintf("%d", p.LeaseTTL))
		printPrettyKV("max_escrow_ticks", fmt.Sprintf("%d", p.MaxEscrowTicks))
		printPrettyKV("default_allowed_ops", opList(p.DefaultAllowedOps))
		printPrettyKV("rule_count", fmt.Sprintf("%d", p.RuleCount))
		for i := 0; i < p.RuleCount; i++ {
			r, ok := policyRuleAt(p, i)
			if !ok {
				continue
			}
			line := describeRule(p, r.ResourceID)
			if lbl := labels[r.ResourceID]; lbl != "" {
				line += " label=" + lbl
			}
			printPrettyKV(fmt.Sprintf("rule[%d]", i), line)
		}
		return exitOK
	}
	opcode, ok := opFromName(*opName)
	if !ok {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unknown op name")
		return exitUsage
	}
	if *amount < 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": amount must be non-negative")
		return exitUsage
	}
	if opcode == core.OpcodeAuthorizeRead && *amount != 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": amount is not valid for read")
		return exitUsage
	}
	workload := nonZeroID(sha256.Sum256([]byte("RAIL-EXPLAIN-WORKLOAD-V1")))
	idem := nonZeroID(sha256.Sum256([]byte("RAIL-EXPLAIN-IDEM-V1")))
	var fencing uint64
	if opcode == core.OpcodeEscrowRelease {
		fencing = 1
	}
	env, berr := core.BuildEnvelope(opcode, 0, p.PolicyEpoch, fencing, 1, *amount, workload, *resource, idem, []byte("explain"))
	if berr != nil {
		fmt.Fprintln(os.Stderr, berr.Code+": "+sanitizeTerminal(berr.Detail))
		return exitVerify
	}
	snap := core.NewSnapshot(p, launchTick)
	var resp core.DecisionResponse
	code := core.Decide(env, snap, &resp)
	decision := "DENY"
	switch resp.Decision() {
	case core.DecisionAllow:
		decision = "ALLOW"
	case core.DecisionEscrow:
		decision = "ESCROW"
	}
	var matched *explainRule
	for i := 0; i < p.RuleCount; i++ {
		r, ok := policyRuleAt(p, i)
		if !ok {
			continue
		}
		if r.ResourceID == *resource {
			m, mok := explainRuleAt(p, i, labels)
			if mok {
				matched = &m
			}
			break
		}
	}
	out := explainOutput{
		Decision: decision, Reason: core.ReasonName(code), ReasonCode: uint16(code), PolicyEpoch: p.PolicyEpoch,
		ResourceID: *resource, Op: *opName, AmountMinor: *amount, Rule: matched,
		Explanation: explainReason(code),
		ReproduceCmd: fmt.Sprintf("rail policy explain --file %s --resource %d --op %s --amount %d",
			shellQuote(*file), *resource, *opName, *amount),
	}
	if *jsonOut {
		emitJSON(out)
	} else {
		printPrettyHeader("RAIL POLICY EXPLAIN")
		printPrettyKV("decision", out.Decision)
		printPrettyKV("reason", fmt.Sprintf("%s (%d)", out.Reason, out.ReasonCode))
		printPrettyKV("policy_epoch", fmt.Sprintf("%d", out.PolicyEpoch))
		printPrettyKV("resource_id", fmt.Sprintf("%d", out.ResourceID))
		printPrettyKV("op", out.Op)
		printPrettyKV("amount_minor", fmt.Sprintf("%d", out.AmountMinor))
		if matched != nil {
			printPrettyKV("policy_rule", describeRule(p, matched.ResourceID))
			if matched.Label != "" {
				printPrettyKV("label", matched.Label)
			}
		} else {
			printPrettyKV("policy_rule", describeRule(p, *resource))
		}
		printPrettyKV("explanation", out.Explanation)
		printPrettyKV("reproduce", out.ReproduceCmd)
	}
	if decision == "ALLOW" {
		return exitOK
	}
	return exitVerify
}
