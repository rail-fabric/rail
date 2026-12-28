// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// rail-release-check verifies Rail's license matrix, workflow hardening,
// repository ruleset, contributor terms, differential benchmarks, and offline
// package dry-runs without contacting any remote service.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

const schemaVersion = 1

type result struct {
	SchemaVersion int                      `json:"schema_version"`
	Command       string                   `json:"command"`
	Verdict       string                   `json:"verdict"`
	Reasons       []string                 `json:"reasons"`
	Details       map[string]any           `json:"details,omitempty"`
	Metrics       map[string]metricVerdict `json:"metrics,omitempty"`
	Runs          *runsVerdict             `json:"runs,omitempty"`
}

func newResult(command string) *result {
	return &result{SchemaVersion: schemaVersion, Command: command, Verdict: "PASS", Reasons: []string{}}
}

func (r *result) reject(reason string) {
	r.Verdict = "REJECT"
	r.Reasons = append(r.Reasons, reason)
}

func (r *result) emit(jsonOut bool) {
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(r)
		return
	}
	fmt.Printf("%s: %s\n", r.Command, r.Verdict)
	for _, reason := range r.Reasons {
		fmt.Printf("  - %s\n", reason)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rail-release-check <license|workflows|ruleset|dco|benchdiff|package|sbom> [flags]")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var code int
	switch cmd {
	case "license":
		code = runLicense(args)
	case "workflows":
		code = runWorkflows(args)
	case "ruleset":
		code = runRuleset(args)
	case "dco":
		code = runDCO(args)
	case "benchdiff":
		code = runBenchDiff(args)
	case "package":
		code = runPackage(args)
	case "sbom":
		code = runSBOM(args)
	default:
		usage()
		code = 2
	}
	os.Exit(code)
}

func parseFlags(fs *flag.FlagSet, args []string) (bool, int) {
	if err := fs.Parse(args); err != nil {
		return false, 2
	}
	return true, 0
}

func addRepoFlag(fs *flag.FlagSet) *string {
	return fs.String("repo", ".", "repository root")
}
