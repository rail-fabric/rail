// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
	"rail/core/policyfile"
)

// runAllow implements `rail allow <host> [--method M] [--workspace D] [--json]`
// (SPEC-045 §3.1): one-command allowlist updater + policy recompile.
func runAllow(args []string) int {
	hostArg, flagArgs, ok := extractFirstPositional(args, map[string]bool{"--method": true, "--workspace": true})
	if !ok {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected positional argument")
		return exitUsage
	}
	fs := flag.NewFlagSet("allow", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	var methods stringListFlag
	fs.Var(&methods, "method", "HTTP method to allow (repeatable)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, flagArgs); !ok {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected argument "+sanitizeTerminal(fs.Arg(0)))
		return exitUsage
	}
	hosts, herr := normalizeAllowHosts([]string{hostArg})
	if herr != nil || len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": host required (e.g. api.example.com)")
		return exitUsage
	}
	host := hosts[0]
	normMethods := make([]string, 0, len(methods))
	for _, m := range methods {
		um := strings.ToUpper(strings.TrimSpace(m))
		switch um {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
			if !containsString(normMethods, um) {
				normMethods = append(normMethods, um)
			}
		default:
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unsupported --method")
			return exitUsage
		}
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = "."
	}
	absWS, aerr := filepath.Abs(ws)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot resolve workspace")
		return exitUsage
	}
	cfgPath := filepath.Join(absWS, "rail.workspace.json")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	if !containsString(cfg.Hosts, host) {
		cfg.Hosts = append(cfg.Hosts, host)
	}
	for _, m := range normMethods {
		if !containsString(cfg.AllowedMethods, m) {
			cfg.AllowedMethods = append(cfg.AllowedMethods, m)
		}
	}
	if serr := saveWorkspaceConfig(cfgPath, cfg); serr != nil {
		fmt.Fprintln(os.Stderr, serr.Code+": "+sanitizeTerminal(serr.Detail))
		return exitUsage
	}
	baselinePath := filepath.Join(absWS, ".rail", "baseline.json")
	_, _ = core.RecordBaselineCall(baselinePath, host, "GET")
	for _, m := range normMethods {
		_, _ = core.RecordBaselineCall(baselinePath, host, m)
	}
	policyPath := resolvePath(absWS, cfg.Policy)
	if policyPath == "" {
		policyPath = filepath.Join(absWS, "rail.toml")
	}
	raw, rerr := os.ReadFile(policyPath)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot read rail.toml")
		return exitUsage
	}
	res := policyfile.CompileAuto(filepath.Base(policyPath), raw)
	if len(res.Diagnostics) > 0 {
		for _, d := range res.Diagnostics {
			fmt.Fprintln(os.Stderr, formatDiagnostic(policyPath, d))
		}
		return exitVerify
	}
	policyBin := filepath.Join(absWS, ".rail", "policy.bin")
	if werr := writeFileAtomic(policyBin, res.Policy, 0o600); werr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write policy.bin")
		return exitUsage
	}
	out := map[string]any{
		"allowed": true, "host": host, "methods": normMethods, "hosts": cfg.Hosts,
		"allowed_methods": cfg.AllowedMethods, "policy_hash": fmt.Sprintf("%x", res.PolicyHash),
		"policy_bin": filepath.ToSlash(policyBin),
	}
	if *jsonOut {
		emitJSON(out)
		return exitOK
	}
	fmt.Printf("allowed host=%s methods=%s policy_hash=%x\n", sanitizeTerminal(host), strings.Join(normMethods, ","), res.PolicyHash)
	return exitOK
}
