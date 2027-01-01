// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"rail/core"
	"rail/core/policyfile"
	"rail/core/transport"
)

// runWrap implements `rail wrap` (SPEC-043 §3.1): zero-config workspace
// bootstrap, an ephemeral local rail serve proxy bound to 127.0.0.1:0 with
// proxy environment injection, and isolated child execution with a COSE_Sign1
// launch receipt.
func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	preset := fs.String("preset", "", "workspace policy preset (coding)")
	requireI1 := fs.Bool("require-i1", false, "require kernel or external I1 isolation (fail closed)")
	amount := fs.Int64("amount", 0, "launch authorization amount in minor units")
	allowLocalWebhook := fs.Bool("allow-local-webhook", false, "allow loopback approval webhooks (local testing)")
	notifyFlag := fs.Bool("notify", false, "send native desktop notification on escrow hold")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	childArgs := fs.Args()
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: wrap [--workspace D] [--require-i1] [--amount N] [--json] -- CMD [ARGS...]")
		return exitUsage
	}
	amountSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "amount" {
			amountSet = true
		}
	})
	if amountSet && *amount < 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": amount must be non-negative")
		return exitUsage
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
	autoInit, code, werr := ensureWrapWorkspace(absWS, strings.ToLower(strings.TrimSpace(*preset)))
	if werr != nil {
		fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
		return code
	}
	proxyURL, closeProxy, perr := startWrapProxy(absWS, *allowLocalWebhook, *notifyFlag)
	if perr != nil {
		fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
		if perr.Code == core.ErrInvalidArgument || perr.Code == "IO_ERROR" {
			return exitUsage
		}
		return exitVerify
	}
	defer closeProxy()

	proxyEnv := map[string]string{}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		proxyEnv[k] = proxyURL
	}
	execArgs := []string{"--workspace", absWS}
	if *requireI1 {
		execArgs = append(execArgs, "--require-i1")
	}
	if amountSet {
		execArgs = append(execArgs, "--amount", strconv.FormatInt(*amount, 10))
	}
	if *allowLocalWebhook {
		execArgs = append(execArgs, "--allow-local-webhook")
	}
	if *notifyFlag {
		execArgs = append(execArgs, "--notify")
	}
	if *jsonOut {
		execArgs = append(execArgs, "--json")
	}
	execArgs = append(execArgs, "--")
	execArgs = append(execArgs, childArgs...)
	return runExecWithOptions(execArgs, execRunOptions{
		extraEnv: proxyEnv,
		extraMeta: map[string]any{
			"proxy_url":        proxyURL,
			"workspace":        filepath.ToSlash(absWS),
			"auto_initialized": autoInit,
		},
	})
}

// ensureWrapWorkspace initializes a missing workspace and compiles a missing
// policy binary. It returns the exit code to use on failure.
func ensureWrapWorkspace(absWS, preset string) (bool, int, *core.Error) {
	if preset != "" && preset != "coding" {
		return false, exitUsage, errOf(core.ErrInvalidArgument, "--preset must be coding")
	}
	starter := wrapStarterTOML
	if preset == "coding" {
		starter = codingStarterTOML
	}
	auto := false
	needInit := false
	anyExists := false
	for _, rel := range []string{"rail.toml", "rail.workspace.json", "rail.secret"} {
		if _, err := os.Stat(filepath.Join(absWS, rel)); err != nil {
			needInit = true
		} else {
			anyExists = true
		}
	}
	if needInit {
		if _, code := initWorkspace(absWS, anyExists, "", starter, false); code != exitOK {
			if code == exitVerify {
				return auto, exitVerify, errOf(core.ErrInvalidArgument, "workspace initialization refused")
			}
			return auto, exitUsage, errOf("IO_ERROR", "workspace initialization failed")
		}
		auto = true
	}
	policyBin := filepath.Join(absWS, ".rail", "policy.bin")
	if _, err := os.Stat(policyBin); err != nil {
		raw, rerr := os.ReadFile(filepath.Join(absWS, "rail.toml"))
		if rerr != nil {
			return auto, exitUsage, errOf("IO_ERROR", "cannot read rail.toml")
		}
		res := policyfile.CompileAuto("rail.toml", raw)
		if len(res.Diagnostics) > 0 {
			d := res.Diagnostics[0]
			return auto, exitVerify, errOf(core.ErrInvalidArgument, fmt.Sprintf("policy compile failed: %s at line %d col %d", d.Code, d.Line, d.Column))
		}
		if werr := writeFileAtomic(policyBin, res.Policy, 0o600); werr != nil {
			return auto, exitUsage, errOf("IO_ERROR", "cannot write .rail/policy.bin")
		}
		auto = true
	}
	return auto, exitOK, nil
}

// startWrapProxy starts an ephemeral rail serve HTTP/CONNECT proxy bound to
// 127.0.0.1:0 using the workspace configuration and policy.
func startWrapProxy(absWS string, allowLocalWebhook, notify bool) (string, func(), *core.Error) {
	cfg, cerr := loadWorkspaceConfig(filepath.Join(absWS, "rail.workspace.json"))
	if cerr != nil {
		return "", nil, cerr
	}
	if allowLocalWebhook {
		cfg.AllowLocalWebhook = true
	}
	if notify {
		cfg.DesktopNotify = true
	}
	ports := []uint16{443}
	if cfg.AllowPrivateHosts {
		seen := map[uint16]bool{443: true}
		for _, t := range cfg.ServeTools {
			p := t.Port
			if p == 0 {
				p = 443
			}
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	sender, terr := transport.New(transport.Config{AllowPrivateHosts: cfg.AllowPrivateHosts, AllowPorts: ports})
	if terr != nil {
		return "", nil, errOf(core.ErrInvalidArgument, "proxy transport configuration invalid")
	}
	rt, rerr := newServeRuntime(absWS, cfg, sender, serveStreamingSender{sender})
	if rerr != nil {
		return "", nil, rerr
	}
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		rt.Close()
		return "", nil, errOf("IO_ERROR", "proxy listen failed")
	}
	listenAddr := ln.Addr().String()
	meta := loadPolicyMeta(absWS, cfg)
	var loop *core.LoopDetector
	if meta.Autonomous.Preset != "" || meta.Autonomous.Baseline {
		threshold := meta.Autonomous.LoopThreshold
		windowSec := meta.Autonomous.LoopWindowSeconds
		if windowSec <= 0 {
			windowSec = 10
		}
		loop = core.NewLoopDetector(threshold, time.Duration(windowSec)*time.Second)
	}
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, listenAddr), rt: rt, loop: loop}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: serveReadHeaderLimit,
		ReadTimeout:       serveReadLimit,
		WriteTimeout:      serveWriteLimit,
		IdleTimeout:       serveIdleLimit,
		MaxHeaderBytes:    serveMaxHeaderBytes,
	}
	go func() { _ = srv.Serve(ln) }()
	closeFn := func() {
		_ = srv.Close()
		rt.Close()
	}
	return "http://" + listenAddr, closeFn, nil
}
