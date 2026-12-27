// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"rail/core"
)

const (
	maxPolicyCasesBytes = 1 << 20
	maxPolicyCases      = 10000
	maxPolicyCaseDepth  = 8
)

type policyTestCase struct {
	Name     string `json:"name,omitempty"`
	Resource uint64 `json:"resource"`
	Op       string `json:"op"`
	Amount   *int64 `json:"amount,omitempty"`
	Expect   string `json:"expect"`
	Reason   string `json:"reason,omitempty"`
}

type policyCaseFile struct {
	Cases []policyTestCase `json:"cases"`
}

type policyCaseResult struct {
	Index          int    `json:"index"`
	Name           string `json:"name,omitempty"`
	Resource       uint64 `json:"resource"`
	Op             string `json:"op"`
	AmountMinor    int64  `json:"amount_minor"`
	Expect         string `json:"expect"`
	Actual         string `json:"actual"`
	Reason         string `json:"reason"`
	ExpectedReason string `json:"expected_reason,omitempty"`
	Passed         bool   `json:"passed"`
	Detail         string `json:"detail,omitempty"`
}

type policyTestOutput struct {
	Passed     bool               `json:"passed"`
	PolicyHash string             `json:"policy_hash"`
	Total      int                `json:"total"`
	Failed     int                `json:"failed"`
	Cases      []policyCaseResult `json:"cases"`
}

type policyDiffChange struct {
	Index       int    `json:"index"`
	Name        string `json:"name,omitempty"`
	Resource    uint64 `json:"resource"`
	Op          string `json:"op"`
	AmountMinor int64  `json:"amount_minor"`
	OldDecision string `json:"old_decision"`
	NewDecision string `json:"new_decision"`
	OldReason   string `json:"old_reason"`
	NewReason   string `json:"new_reason"`
}

type policyDiffOutput struct {
	Changed       bool               `json:"changed"`
	OldPolicyHash string             `json:"old_policy_hash"`
	NewPolicyHash string             `json:"new_policy_hash"`
	Total         int                `json:"total"`
	ChangedCount  int                `json:"changed_count"`
	Changes       []policyDiffChange `json:"changes"`
}

func runPolicyTest(args []string) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "policy source or compiled binary file")
	casesPath := fs.String("cases", "", "JSON policy test cases file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *file == "" || *casesPath == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": policy test requires --file and --cases")
		return exitUsage
	}
	p, _, diags, perr := loadCompiledPolicy(*file)
	if perr != nil {
		fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
		return exitVerify
	}
	if len(diags) > 0 {
		for _, d := range diags {
			fmt.Fprintln(os.Stderr, formatDiagnostic(*file, d))
		}
		return exitVerify
	}
	cases, cerr := loadPolicyCases(*casesPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": "+sanitizeTerminal(cerr.Error()))
		return exitVerify
	}
	out := policyTestOutput{PolicyHash: hex.EncodeToString(p.Hash[:]), Total: len(cases), Cases: []policyCaseResult{}}
	for i, tc := range cases {
		res, err := evaluatePolicyCase(p, tc, i)
		if err != nil {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": case "+fmt.Sprint(i+1)+": "+sanitizeTerminal(err.Error()))
			return exitVerify
		}
		if !res.Passed {
			out.Failed++
		}
		out.Cases = append(out.Cases, res)
	}
	out.Passed = out.Failed == 0
	if *jsonOut {
		emitJSON(out)
	} else {
		for _, c := range out.Cases {
			label := c.Name
			if label == "" {
				label = fmt.Sprintf("case %d", c.Index+1)
			}
			if c.Passed {
				fmt.Printf("PASS %s expect=%s actual=%s reason=%s\n", sanitizeTerminal(label), c.Expect, c.Actual, c.Reason)
			} else {
				detail := c.Detail
				if detail == "" {
					detail = "expected " + c.Expect
					if c.ExpectedReason != "" {
						detail += "/" + c.ExpectedReason
					}
					detail += " got " + c.Actual + "/" + c.Reason
				}
				fmt.Printf("FAIL %s %s\n", sanitizeTerminal(label), sanitizeTerminal(detail))
			}
		}
		fmt.Printf("policy test: passed=%v total=%d failed=%d hash=%s\n", out.Passed, out.Total, out.Failed, out.PolicyHash)
	}
	if out.Passed {
		return exitOK
	}
	return exitVerify
}

func runPolicyDiff(args []string) int {
	fs := flag.NewFlagSet("policy diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	oldPath := fs.String("old", "", "old policy source or compiled binary")
	newPath := fs.String("new", "", "new policy source or compiled binary")
	casesPath := fs.String("cases", "", "JSON policy test cases file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if *oldPath == "" || *newPath == "" || *casesPath == "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": policy diff requires --old, --new, and --cases")
		return exitUsage
	}
	oldP, _, oldDiags, oldErr := loadCompiledPolicy(*oldPath)
	if oldErr != nil {
		fmt.Fprintln(os.Stderr, oldErr.Code+": "+sanitizeTerminal(oldErr.Detail))
		return exitVerify
	}
	if len(oldDiags) > 0 {
		for _, d := range oldDiags {
			fmt.Fprintln(os.Stderr, formatDiagnostic(*oldPath, d))
		}
		return exitVerify
	}
	newP, _, newDiags, newErr := loadCompiledPolicy(*newPath)
	if newErr != nil {
		fmt.Fprintln(os.Stderr, newErr.Code+": "+sanitizeTerminal(newErr.Detail))
		return exitVerify
	}
	if len(newDiags) > 0 {
		for _, d := range newDiags {
			fmt.Fprintln(os.Stderr, formatDiagnostic(*newPath, d))
		}
		return exitVerify
	}
	cases, cerr := loadPolicyCases(*casesPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": "+sanitizeTerminal(cerr.Error()))
		return exitVerify
	}
	out := policyDiffOutput{
		OldPolicyHash: hex.EncodeToString(oldP.Hash[:]),
		NewPolicyHash: hex.EncodeToString(newP.Hash[:]),
		Total:         len(cases),
		Changes:       []policyDiffChange{},
	}
	for i, tc := range cases {
		oldRes, err := evaluatePolicyCase(oldP, tc, i)
		if err != nil {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": case "+fmt.Sprint(i+1)+": "+sanitizeTerminal(err.Error()))
			return exitVerify
		}
		newRes, err := evaluatePolicyCase(newP, tc, i)
		if err != nil {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": case "+fmt.Sprint(i+1)+": "+sanitizeTerminal(err.Error()))
			return exitVerify
		}
		if oldRes.Actual != newRes.Actual || oldRes.Reason != newRes.Reason {
			out.Changes = append(out.Changes, policyDiffChange{
				Index: i, Name: tc.Name, Resource: tc.Resource, Op: tc.Op, AmountMinor: oldRes.AmountMinor,
				OldDecision: oldRes.Actual, NewDecision: newRes.Actual, OldReason: oldRes.Reason, NewReason: newRes.Reason,
			})
		}
	}
	out.ChangedCount = len(out.Changes)
	out.Changed = out.ChangedCount > 0
	if *jsonOut {
		emitJSON(out)
	} else {
		for _, ch := range out.Changes {
			label := ch.Name
			if label == "" {
				label = fmt.Sprintf("case %d", ch.Index+1)
			}
			fmt.Printf("CHANGED %s resource=%d op=%s amount=%d old=%s/%s new=%s/%s\n",
				sanitizeTerminal(label), ch.Resource, sanitizeTerminal(ch.Op), ch.AmountMinor,
				ch.OldDecision, ch.OldReason, ch.NewDecision, ch.NewReason)
		}
		fmt.Printf("policy diff: changed=%v total=%d changes=%d old_hash=%s new_hash=%s\n",
			out.Changed, out.Total, out.ChangedCount, out.OldPolicyHash, out.NewPolicyHash)
	}
	if out.Changed {
		return exitVerify
	}
	return exitOK
}

func loadPolicyCases(path string) ([]policyTestCase, error) {
	raw, rerr := readLimited(path, maxPolicyCasesBytes)
	if rerr != nil {
		return nil, errors.New("cannot read cases file")
	}
	return parsePolicyCases(raw)
}

func parsePolicyCases(raw []byte) ([]policyTestCase, error) {
	if len(raw) == 0 {
		return nil, errors.New("cases file is empty")
	}
	if len(raw) > maxPolicyCasesBytes {
		return nil, errors.New("cases file exceeds 1 MiB")
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return nil, errors.New("cases file must not contain a BOM")
	}
	if err := validateStrictJSON(raw, maxPolicyCaseDepth); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cf policyCaseFile
	if err := dec.Decode(&cf); err != nil {
		return nil, errors.New("cases JSON invalid or has unknown fields")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("cases JSON has trailing data")
	}
	if len(cf.Cases) == 0 || len(cf.Cases) > maxPolicyCases {
		return nil, errors.New("cases must contain 1..10000 entries")
	}
	return cf.Cases, nil
}

// validateStrictJSON rejects duplicate object keys, excessive nesting, and
// trailing values before typed decoding so hidden duplicate fields fail closed.
func validateStrictJSON(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkStrictJSON(dec, 1, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("cases JSON has trailing data")
	}
	return nil
}

func walkStrictJSON(dec *json.Decoder, depth, maxDepth int) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("cases JSON syntax error")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth > maxDepth {
		return errors.New("cases JSON nesting too deep")
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, kerr := dec.Token()
			if kerr != nil {
				return errors.New("cases JSON syntax error")
			}
			key, kok := keyTok.(string)
			if !kok {
				return errors.New("cases JSON object key invalid")
			}
			if seen[key] {
				return errors.New("cases JSON has duplicate key " + key)
			}
			seen[key] = true
			if werr := walkStrictJSON(dec, depth+1, maxDepth); werr != nil {
				return werr
			}
		}
		end, eerr := dec.Token()
		if eerr != nil || end != json.Delim('}') {
			return errors.New("cases JSON unterminated object")
		}
	case '[':
		for dec.More() {
			if werr := walkStrictJSON(dec, depth+1, maxDepth); werr != nil {
				return werr
			}
		}
		end, eerr := dec.Token()
		if eerr != nil || end != json.Delim(']') {
			return errors.New("cases JSON unterminated array")
		}
	default:
		return errors.New("cases JSON unexpected delimiter")
	}
	return nil
}

func evaluatePolicyCase(p *core.CompiledPolicy, tc policyTestCase, idx int) (policyCaseResult, error) {
	opcode, ok := opFromName(tc.Op)
	if !ok {
		return policyCaseResult{}, errors.New("unknown op name")
	}
	if tc.Resource == 0 {
		return policyCaseResult{}, errors.New("resource must be non-zero")
	}
	var amount int64
	if tc.Amount != nil {
		amount = *tc.Amount
	}
	if amount < 0 {
		return policyCaseResult{}, errors.New("amount must be non-negative")
	}
	if opcode == core.OpcodeAuthorizeRead && amount != 0 {
		return policyCaseResult{}, errors.New("amount is not valid for read")
	}
	expect := strings.ToUpper(strings.TrimSpace(tc.Expect))
	switch expect {
	case "ALLOW", "DENY", "ESCROW":
	default:
		return policyCaseResult{}, errors.New("expect must be ALLOW, DENY, or ESCROW")
	}
	expectedReason := strings.ToUpper(strings.TrimSpace(tc.Reason))
	workload := nonZeroID(sha256.Sum256([]byte("RAIL-POLICY-TEST-WORKLOAD-V1")))
	idem := nonZeroID(sha256.Sum256([]byte(fmt.Sprintf("RAIL-POLICY-TEST-IDEM-V1-%d", idx))))
	var fencing uint64
	if opcode == core.OpcodeEscrowRelease {
		fencing = 1
	}
	env, berr := core.BuildEnvelope(opcode, 0, p.PolicyEpoch, fencing, 1, amount, workload, tc.Resource, idem, []byte("policy-test"))
	if berr != nil {
		return policyCaseResult{}, errors.New(berr.Code + ": " + berr.Detail)
	}
	snap := core.NewSnapshot(p, launchTick)
	var resp core.DecisionResponse
	code := core.Decide(env, snap, &resp)
	actual := "DENY"
	switch resp.Decision() {
	case core.DecisionAllow:
		actual = "ALLOW"
	case core.DecisionEscrow:
		actual = "ESCROW"
	}
	reason := core.ReasonName(code)
	passed := actual == expect && (expectedReason == "" || expectedReason == reason)
	res := policyCaseResult{
		Index: idx, Name: tc.Name, Resource: tc.Resource, Op: tc.Op, AmountMinor: amount,
		Expect: expect, Actual: actual, Reason: reason, ExpectedReason: expectedReason, Passed: passed,
	}
	if !passed {
		res.Detail = fmt.Sprintf("expected %s/%s got %s/%s", expect, expectedReason, actual, reason)
		if expectedReason == "" {
			res.Detail = fmt.Sprintf("expected %s got %s/%s", expect, actual, reason)
		}
	}
	return res, nil
}
