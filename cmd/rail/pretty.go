// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"rail/core"
)

// verifyOutput controls how verification results are rendered.
type verifyOutput struct {
	jsonOut bool
	pretty  bool
	source  string
}

func (v verifyOutput) fail(code, detail string) int {
	if v.jsonOut {
		emitJSON(verifyResult{Verified: false, Error: code + ": " + detail})
	}
	if v.pretty {
		printVerifyFailure(v.source, code, detail)
	} else {
		fmt.Fprintln(os.Stderr, sanitizeTerminal(code)+": "+sanitizeTerminal(detail))
	}
	return exitVerify
}

// printPrettyHeader prints a sanitized title line.
func printPrettyHeader(title string) {
	fmt.Println(sanitizeTerminal(title))
}

// printPrettyKV prints one sanitized key/value row.
func printPrettyKV(key, value string) {
	fmt.Printf("  %-16s %s\n", key, sanitizeTerminal(value))
}

func printVerifyFailure(source, code, detail string) {
	printPrettyHeader("RAIL VERIFY FAILED")
	printPrettyKV("reason", code)
	printPrettyKV("detail", detail)
	if source != "" {
		printPrettyKV("source", source)
	}
}

func printPrettyReceipt(root string, sequence uint64, source string) {
	printPrettyHeader("RAIL RECEIPT VERIFIED")
	printPrettyKV("root", root)
	printPrettyKV("sequence", fmt.Sprintf("%d", sequence))
	printPrettyKV("source", source)
}

func printPrettyConsistency(oldRoot, newRoot, source string) {
	printPrettyHeader("RAIL CONSISTENCY VERIFIED")
	printPrettyKV("old_root", oldRoot)
	printPrettyKV("new_root", newRoot)
	printPrettyKV("source", source)
}

func printPrettyCheckpoint(hash, source string) {
	printPrettyHeader("RAIL CHECKPOINT VERIFIED")
	printPrettyKV("checkpoint_hash", hash)
	printPrettyKV("source", source)
}

func printPrettyEntry(r entryResult, source string) {
	printPrettyHeader("RAIL ENTRY VALID")
	printPrettyKV("sequence", fmt.Sprintf("%d", r.Sequence))
	printPrettyKV("fencing_token", fmt.Sprintf("%d", r.FencingToken))
	printPrettyKV("outcome_code", fmt.Sprintf("%d", r.OutcomeCode))
	outcome := fmt.Sprintf("UNKNOWN_%d", r.OutcomeCode)
	if r.OutcomeCode == core.OutcomeCommitted {
		outcome = "COMMITTED"
	}
	printPrettyKV("outcome", outcome)
	printPrettyKV("authority_epoch", fmt.Sprintf("%d", r.AuthorityEpoch))
	printPrettyKV("prev_entry_hash", r.PrevEntryHash)
	printPrettyKV("action_digest", r.ActionDigest)
	printPrettyKV("decision_digest", r.DecisionDigest)
	printPrettyKV("policy_hash", r.PolicyHash)
	printPrettyKV("idempotency_key", r.IdempotencyKey)
	printPrettyKV("source", source)
}

// guidance is the actionable denial/escrow block (SPEC-006 §3.4).
type guidance struct {
	title      string
	reasonCode uint16
	reason     string
	resourceID string
	policyRule string
	requestID  string
	leaseID    string
	next       string
}

func printGuidance(g guidance) {
	if g.resourceID == "" {
		g.resourceID = "-"
	}
	if g.policyRule == "" {
		g.policyRule = "-"
	}
	if g.requestID == "" {
		g.requestID = "-"
	}
	if g.leaseID == "" {
		g.leaseID = "-"
	}
	fmt.Fprintf(os.Stderr, "rail: %s\n", sanitizeTerminal(g.title))
	fmt.Fprintf(os.Stderr, "  reason_code: %d\n", g.reasonCode)
	fmt.Fprintf(os.Stderr, "  reason: %s\n", sanitizeTerminal(g.reason))
	fmt.Fprintf(os.Stderr, "  resource_id: %s\n", sanitizeTerminal(g.resourceID))
	fmt.Fprintf(os.Stderr, "  policy_rule: %s\n", sanitizeTerminal(g.policyRule))
	fmt.Fprintf(os.Stderr, "  request_id: %s\n", sanitizeTerminal(g.requestID))
	fmt.Fprintf(os.Stderr, "  lease_id: %s\n", sanitizeTerminal(g.leaseID))
	fmt.Fprintf(os.Stderr, "  next: %s\n", sanitizeTerminal(g.next))
}

// denialRemediation returns a static one-line next command for a custodian
// denial reason name (SPEC-006 §3.4).
func denialRemediation(reason string) string {
	switch reason {
	case core.ErrEgressHostDenied:
		return "check the secret host allowlist and public DNS resolution; rail policy explain --file rail.toml"
	case core.ErrEgressRedirectBlocked:
		return "upstream returned a 3xx redirect; Rail never follows redirects; call the final URL directly"
	case core.ErrSecretLeaseReplayed:
		return "issue a fresh lease per request; leases are single-use"
	case core.ErrSecretLeaseInvalid, core.ErrSecretLeaseExpired:
		return "reissue the lease with a matching workload, secret, idempotency key, and request digest"
	case core.ErrAttestationInvalid, core.ErrAttestationExpired, core.ErrAttestationReplayed:
		return "check verifier_pub_hex and reference_measurement_hex in the workspace config; rail selftest --json"
	default:
		return "rail selftest --json"
	}
}

func printCustodianDenial(ev core.DenialEvent) {
	printGuidance(guidance{
		title:      "custodian denied request",
		reasonCode: uint16(ev.ReasonCode),
		reason:     ev.ReasonName,
		requestID:  fmt.Sprintf("%d", ev.RequestID),
		next:       denialRemediation(ev.ReasonName),
	})
}
