// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"rail/core"
	"rail/core/transport"
)

const (
	serveDefaultAddr     = "127.0.0.1:8787"
	serveMCPPath         = "/mcp"
	serveDiscoveryPath   = "/.well-known/agent-plugin.json"
	serveHealthPath      = "/healthz"
	serveReadHeaderLimit = 5 * time.Second
	serveReadLimit       = 60 * time.Second
	serveWriteLimit      = 120 * time.Second
	serveIdleLimit       = 60 * time.Second
	serveMaxHeaderBytes  = 64 << 10
	serveShutdownLimit   = 10 * time.Second
)

// serveRuntime owns the long-lived resources behind `rail serve`.
type serveRuntime struct {
	cfg         *workspaceConfig
	baseDir     string
	custodian   *core.Custodian
	wal         *core.WAL
	log         *core.ReceiptLog
	pipeline    *core.EgressPipeline
	mcp         *core.MCPGateway
	proxy       *core.ProxyHandler
	tools       []serveToolConfig
	workloadID  [16]byte
	secretID    [16]byte
	measurement [32]byte
	attestKey   ed25519.PrivateKey
	verifier    *core.AttestationVerifier
	policyHash  [32]byte
	closed      bool
}

func (rt *serveRuntime) Close() {
	if rt == nil || rt.closed {
		return
	}
	rt.closed = true
	if rt.pipeline != nil {
		rt.pipeline.Close()
	}
	if rt.wal != nil {
		_ = rt.wal.Close()
	}
	if rt.custodian != nil {
		_ = rt.custodian.Close()
	}
}

// attest produces a fresh software attestation for each egress call so the
// 300-second freshness bound is never exceeded by a long-lived server.
func (rt *serveRuntime) attest(nowTick uint64) (*core.AttestationResult, *core.Error) {
	nonce, _, cerr := rt.verifier.Challenge(rt.workloadID, nowTick)
	if cerr != nil {
		return nil, cerr
	}
	ev, serr := core.SignAttestationEvidence(&core.AttestationEvidence{
		WorkloadID:  rt.workloadID,
		Measurement: rt.measurement,
		Nonce:       nonce,
		IssuedTick:  nowTick,
		ExpiresTick: nowTick + core.MaxAttestationFreshness,
	}, rt.attestKey)
	if serr != nil {
		return nil, serr
	}
	return rt.verifier.Verify(ev, nowTick)
}

func serveErr(code, detail string) *core.Error {
	return &core.Error{Code: code, Detail: detail}
}

func serveMethodOf(s string) (uint8, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "GET":
		return core.EgressMethodGET, true
	case "POST":
		return core.EgressMethodPOST, true
	case "PUT":
		return core.EgressMethodPUT, true
	case "PATCH":
		return core.EgressMethodPATCH, true
	case "DELETE":
		return core.EgressMethodDELETE, true
	}
	return 0, false
}

func serveCompileSchema(baseDir, spec string) (*core.CapabilitySchema, *core.Error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var raw []byte
	if strings.HasPrefix(spec, "{") {
		raw = []byte(spec)
	} else {
		data, err := readLimited(resolvePath(baseDir, spec), core.MaxCapabilitySchemaBytes)
		if err != nil {
			return nil, err
		}
		raw = data
	}
	schema, cerr := core.CompileCapabilitySchema(raw)
	if cerr != nil {
		return nil, cerr
	}
	return schema, nil
}

func serveCapabilityMethods(cfg *workspaceConfig) ([]uint8, *core.Error) {
	var methods []uint8
	for _, m := range cfg.AllowedMethods {
		em, ok := serveMethodOf(m)
		if !ok {
			return nil, serveErr(core.ErrInvalidArgument, "unknown allowed_methods entry")
		}
		methods = append(methods, em)
	}
	return methods, nil
}

// servePolicySnapshot converts a compiled RAILPOL1 or RAILPOL2 policy into an
// immutable snapshot usable by CheckRuleConstraints.
func servePolicySnapshot(p *core.CompiledPolicy, tick uint64) (*core.Snapshot, *core.Error) {
	if p == nil {
		return nil, serveErr(core.ErrInvalidArgument, "serve requires a policy")
	}
	if p.V2 != nil {
		return core.NewSnapshot(p, tick), nil
	}
	rules := make([]core.PolicyRule2, p.RuleCount)
	for i := 0; i < p.RuleCount; i++ {
		rules[i] = core.PolicyRule2{PolicyRule: p.Rules[i]}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ResourceID < rules[j].ResourceID })
	raw, berr := core.BuildPolicy2(p.PolicyEpoch, p.AuthorityEpoch, p.MinPolicyEpoch, p.LeaseTTL, p.MaxEscrowTicks, p.DefaultAllowedOps, rules)
	if berr != nil {
		return nil, berr
	}
	p2, perr := core.ParsePolicy2(raw)
	if perr != nil {
		return nil, perr
	}
	cp := &core.CompiledPolicy{
		PolicyEpoch: p2.PolicyEpoch, AuthorityEpoch: p2.AuthorityEpoch, MinPolicyEpoch: p2.MinPolicyEpoch,
		LeaseTTL: p2.LeaseTTL, MaxEscrowTicks: p2.MaxEscrowTicks, DefaultAllowedOps: p2.DefaultAllowedOps,
		RuleCount: p2.RuleCount, V2: p2, Hash: p2.Hash,
	}
	return core.NewSnapshot(cp, tick), nil
}

func newServeRuntime(baseDir string, cfg *workspaceConfig, sender core.EgressSender, streamSender core.StreamingSender) (*serveRuntime, *core.Error) {
	if cfg == nil {
		return nil, serveErr(core.ErrInvalidArgument, "serve config required")
	}
	if sender == nil {
		return nil, serveErr(core.ErrInvalidArgument, "serve sender required")
	}
	if cfg.RequireHardwareAttestation {
		return nil, serveErr(core.ErrAttestationRequired, "serve requires a configured hardware attestation provider")
	}
	if cfg.SecretFile == "" || cfg.HeaderName == "" || len(cfg.Hosts) == 0 {
		return nil, serveErr(core.ErrInvalidArgument, "serve requires secret_file, header_name, hosts")
	}
	if len(cfg.ServeTools) == 0 {
		return nil, serveErr(core.ErrInvalidArgument, "serve requires at least one serve_tools binding")
	}
	if cfg.Policy == "" {
		return nil, serveErr(core.ErrInvalidArgument, "serve requires a policy file")
	}
	wlBytes, werr := parseHex(cfg.WorkloadID, 16)
	if werr != nil || isZero16([16]byte(wlBytes)) {
		return nil, serveErr(core.ErrInvalidArgument, "serve workload id must be non-zero 32 hex chars")
	}
	var workload [16]byte
	copy(workload[:], wlBytes)
	tick := core.BootTick()
	policyPath := resolvePath(baseDir, cfg.Policy)
	p, _, diags, perr := loadCompiledPolicy(policyPath)
	if perr != nil {
		return nil, perr
	}
	if len(diags) > 0 {
		return nil, serveErr(core.ErrInvalidArgument, "policy diagnostics: "+formatDiagnostic(policyPath, diags[0]))
	}
	snap, serr := servePolicySnapshot(p, tick)
	if serr != nil {
		return nil, serr
	}

	// Attestation identity: the local attest key signs fresh software
	// statements verified by a verifier pinned to the same key.
	attestKeyPath := resolvePath(baseDir, cfg.AttestKeyFile)
	if attestKeyPath == "" {
		attestKeyPath = filepath.Join(baseDir, ".rail", "attest.key")
	}
	attestPriv, attestPub, kerr := ensureHexKey(attestKeyPath)
	if kerr != nil {
		return nil, kerr
	}
	if cfg.VerifierPubHex != "" {
		wantPub, phexErr := parseHex(cfg.VerifierPubHex, ed25519.PublicKeySize)
		if phexErr != nil || !equalBytes(wantPub, attestPub) {
			return nil, serveErr(core.ErrInvalidArgument, "serve verifier_pub_hex does not match attest_key_file")
		}
	}
	var measurement [32]byte
	if cfg.ReferenceMeasurementHex != "" {
		m, merr := parseHex(cfg.ReferenceMeasurementHex, 32)
		if merr != nil {
			return nil, serveErr(core.ErrInvalidArgument, "serve reference_measurement_hex invalid")
		}
		copy(measurement[:], m)
	} else {
		measurement = sha256.Sum256(attestPub)
	}
	verifier, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
		TrustedKeys:           []ed25519.PublicKey{attestPub},
		ReferenceMeasurements: [][32]byte{measurement},
	})
	if verr != nil {
		return nil, verr
	}

	// Secret registration with capability pinning.
	secretPath := resolvePath(baseDir, cfg.SecretFile)
	secretBuf, secretLen, rerr := core.ReadLockedFile(secretPath, core.MaxSecretBytes)
	if rerr != nil {
		return nil, rerr
	}
	defer secretBuf.Zeroize()
	secret := secretBuf.Bytes()[:secretLen]
	if len(secret) > 0 && secret[len(secret)-1] == '\n' {
		secret = secret[:len(secret)-1]
		if len(secret) > 0 && secret[len(secret)-1] == '\r' {
			secret = secret[:len(secret)-1]
		}
	}
	if len(secret) == 0 {
		return nil, serveErr(core.ErrCustodianDenied, "serve secret is empty")
	}
	cust, cerr := core.NewCustodian(core.CustodianConfig{RequireHardwareAttestation: cfg.RequireHardwareAttestation})
	if cerr != nil {
		return nil, cerr
	}
	cleanupCust := true
	defer func() {
		if cleanupCust {
			_ = cust.Close()
		}
	}()
	methods, merr := serveCapabilityMethods(cfg)
	if merr != nil {
		return nil, merr
	}
	cap := core.SecretCapability{Methods: methods, PathPrefix: cfg.PathPrefix, MaxBodyBytes: cfg.MaxBodyBytes}
	if cap.MaxBodyBytes == 0 {
		cap.MaxBodyBytes = core.MaxStreamBodyBytes
	}
	secretID := deriveSecretID()
	if err := cust.RegisterSecretWithCapability(secretID, secret, cfg.HeaderName, cfg.Prefix, cfg.Hosts, cap, tick); err != nil {
		return nil, err
	}

	// Durable pipeline: WAL + receipt log + custodian injector.
	receiptsDir := resolvePath(baseDir, cfg.ReceiptsDir)
	if receiptsDir == "" {
		receiptsDir = filepath.Join(baseDir, ".rail", "receipts")
	}
	if err := os.MkdirAll(receiptsDir, 0o700); err != nil {
		return nil, serveErr("IO_ERROR", "cannot create receipts directory")
	}
	walPath := filepath.Join(receiptsDir, "serve.wal")
	wal, _, werr := core.OpenWAL(walPath, core.WALOptions{RepairCorrupt: true, QuarantinePath: walPath + ".quarantine"})
	if werr != nil {
		return nil, werr
	}
	cleanupWal := true
	defer func() {
		if cleanupWal {
			_ = wal.Close()
		}
	}()
	logKeyPath := filepath.Join(baseDir, ".rail", "log.key")
	logPriv, _, lkerr := ensureHexKey(logKeyPath)
	if lkerr != nil {
		return nil, lkerr
	}
	receiptLog, rlerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: &core.MemorySink{}, LogSigner: logPriv, Suite: core.DefaultSuitePolicy(),
	})
	if rlerr != nil {
		return nil, rlerr
	}
	pipeline, _, pipeErr := core.OpenEgressPipeline(core.EgressPipelineConfig{
		Log: receiptLog, WAL: wal, Injector: cust, Sender: sender, StreamSender: streamSender, Tick: core.BootClock{},
	})
	if pipeErr != nil {
		return nil, pipeErr
	}
	cleanupPipe := true
	defer func() {
		if cleanupPipe {
			pipeline.Close()
		}
	}()

	rt := &serveRuntime{
		cfg: cfg, baseDir: baseDir, custodian: cust, wal: wal, log: receiptLog, pipeline: pipeline,
		tools: cfg.ServeTools, workloadID: workload, secretID: secretID, measurement: measurement,
		attestKey: attestPriv, verifier: verifier, policyHash: p.Hash,
	}
	agentCfg := core.AgentEgressConfig{
		Pipeline: pipeline, Custodian: cust, AttestationSource: rt.attest,
		WorkloadID: workload, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		Tick: core.BootClock{}, Policy: snap,
	}
	bindings := make([]core.MCPToolBinding, 0, len(cfg.ServeTools))
	for _, t := range cfg.ServeTools {
		em, ok := serveMethodOf(t.Method)
		if !ok {
			return nil, serveErr(core.ErrInvalidArgument, "serve tool method invalid")
		}
		if code := core.CheckRuleConstraints(snap, t.ResourceID, em, t.Path, 0); code != core.ReasonOK {
			return nil, serveErr(core.ErrCapabilityDenied, "serve tool binding violates policy: "+sanitizeTerminal(t.Name))
		}
		schema, scerr := serveCompileSchema(baseDir, t.ArgumentsSchema)
		if scerr != nil {
			return nil, scerr
		}
		class := core.IdempotencyClassIdempotentSafe
		switch strings.ToLower(strings.TrimSpace(t.IdempotencyClass)) {
		case "", "safe", "idempotent":
		case "non-idempotent", "non_idempotent", "unknown":
			class = core.IdempotencyClassNonIdempotentUnknown
		default:
			return nil, serveErr(core.ErrInvalidArgument, "serve tool idempotency_class invalid")
		}
		bindings = append(bindings, core.MCPToolBinding{
			Name: t.Name, ResourceID: t.ResourceID, Host: t.Host, Port: t.Port,
			Method: em, Path: t.Path, SecretID: secretID, IdempotencyClass: class, ArgumentsSchema: schema,
		})
	}
	gateway, gerr := core.NewMCPGateway(core.MCPGatewayConfig{Agent: agentCfg, Tools: bindings})
	if gerr != nil {
		return nil, gerr
	}
	var tlsCfg *tls.Config
	if cfg.ServeTLSCertFile != "" || cfg.ServeTLSKeyFile != "" {
		if cfg.ServeTLSCertFile == "" || cfg.ServeTLSKeyFile == "" {
			return nil, serveErr(core.ErrInvalidArgument, "serve tls requires both cert and key files")
		}
		cert, terr := tls.LoadX509KeyPair(resolvePath(baseDir, cfg.ServeTLSCertFile), resolvePath(baseDir, cfg.ServeTLSKeyFile))
		if terr != nil {
			return nil, serveErr(core.ErrInvalidArgument, "serve tls keypair invalid")
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	resourceID := cfg.ResourceID
	if resourceID == 0 {
		resourceID = 1
	}
	proxy, perr2 := core.NewProxyHandler(core.ProxyConfig{
		Agent: agentCfg, AllowedHosts: cfg.Hosts, SecretID: secretID, ResourceID: resourceID,
		PathPrefix: cfg.PathPrefix, MaxBodyBytes: cfg.MaxBodyBytes, TLSConfig: tlsCfg,
	})
	if perr2 != nil {
		return nil, perr2
	}
	rt.mcp = gateway
	rt.proxy = proxy
	cleanupCust, cleanupWal, cleanupPipe = false, false, false
	return rt, nil
}

func buildAgentPluginDiscovery(rt *serveRuntime, listenAddr string) []byte {
	tools := make([]map[string]any, 0, len(rt.tools))
	for _, t := range rt.tools {
		tools = append(tools, map[string]any{
			"name": t.Name, "resource_id": t.ResourceID,
			"method": strings.ToUpper(strings.TrimSpace(t.Method)), "host": t.Host, "path": t.Path,
		})
	}
	base := "http://" + listenAddr
	doc := map[string]any{
		"$schema":     "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
		"name":        "rail-gateway",
		"version":     "1.0.0",
		"description": "Rail mediated MCP gateway and egress proxy",
		"license":     "Apache-2.0",
		"author":      map[string]any{"name": "Rail Contributors"},
		"extensions": map[string]any{
			"org.rail": map[string]any{
				"mcp_endpoint":     base + serveMCPPath,
				"protocol_version": core.MCPProtocolVersion,
				"proxy_url":        base,
				"tools":            tools,
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return []byte("{}\n")
	}
	return append(b, '\n')
}

type serveHandler struct {
	mcp       *core.MCPGateway
	proxy     *core.ProxyHandler
	discovery []byte
}

func writeServeError(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(map[string]string{"error": code})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h *serveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || (r.URL != nil && r.URL.Host != "") {
		h.proxy.ServeHTTP(w, r)
		return
	}
	path := "/"
	if r.URL != nil && r.URL.Path != "" {
		path = r.URL.Path
	}
	switch path {
	case serveDiscoveryPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(h.discovery)
		}
	case serveHealthPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
		}
	case serveMCPPath:
		h.mcp.ServeHTTP(w, r)
	default:
		writeServeError(w, http.StatusNotFound, "NOT_FOUND")
	}
}

// serveStreamingSender adapts a synchronous EgressSender to the
// StreamingSender interface by buffering at most MaxStreamBodyBytes.
type serveStreamingSender struct{ s core.EgressSender }

func (w serveStreamingSender) Send(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	return w.s.Send(req)
}

func (w serveStreamingSender) SendStream(req core.UpstreamRequest, body io.Reader, bodyLen int64) (core.UpstreamResponse, *core.Error) {
	var out core.UpstreamResponse
	if body == nil || bodyLen <= 0 || bodyLen > core.MaxStreamBodyBytes {
		return out, serveErr(core.ErrEgressRequestInvalid, "stream sender body length")
	}
	data, err := io.ReadAll(io.LimitReader(body, bodyLen+1))
	if err != nil || int64(len(data)) != bodyLen {
		return out, serveErr(core.ErrEgressFailed, "stream sender body read")
	}
	req.Body = data
	return w.s.Send(req)
}

type serveDiagnostics struct {
	Listening       string `json:"listening"`
	MCPEndpoint     string `json:"mcp_endpoint"`
	DiscoveryURL    string `json:"discovery_url"`
	ProxyURL        string `json:"proxy_url"`
	ProtocolVersion string `json:"protocol_version"`
	Tools           int    `json:"tools"`
	PolicyHash      string `json:"policy_hash"`
}

func runServe(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, args)
}

// serve runs the MCP gateway, forward proxy, and discovery endpoint until the
// context is cancelled or the listener fails.
func serve(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "serve config JSON (default rail.workspace.json when present)")
	listenFlag := fs.String("listen", "", "listen address (overrides serve_addr)")
	jsonOut := fs.Bool("json", false, "emit JSON startup diagnostics")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "USAGE: serve [--config F] [--listen ADDR] [--json]")
		return exitUsage
	}
	configPath := *cfgPath
	if configPath == "" {
		if _, err := os.Stat("rail.workspace.json"); err == nil {
			configPath = "rail.workspace.json"
		}
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "USAGE: serve [--config F] [--listen ADDR] [--json]")
		return exitUsage
	}
	cfg, cerr := loadWorkspaceConfig(configPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	baseDir := filepath.Dir(configPath)
	addr := strings.TrimSpace(*listenFlag)
	if addr == "" {
		addr = strings.TrimSpace(cfg.ServeAddr)
	}
	if addr == "" {
		addr = serveDefaultAddr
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
	rt, rerr := newServeRuntime(baseDir, cfg, sender, serveStreamingSender{sender})
	if rerr != nil {
		fmt.Fprintln(os.Stderr, rerr.Code+": "+sanitizeTerminal(rerr.Detail))
		if rerr.Code == core.ErrInvalidArgument || rerr.Code == "IO_ERROR" {
			return exitUsage
		}
		return exitVerify
	}
	defer rt.Close()
	ln, lerr := net.Listen("tcp", addr)
	if lerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: listen failed")
		return exitUsage
	}
	listenAddr := ln.Addr().String()
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, listenAddr)}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: serveReadHeaderLimit,
		ReadTimeout:       serveReadLimit,
		WriteTimeout:      serveWriteLimit,
		IdleTimeout:       serveIdleLimit,
		MaxHeaderBytes:    serveMaxHeaderBytes,
	}
	diag := serveDiagnostics{
		Listening: listenAddr, MCPEndpoint: "http://" + listenAddr + serveMCPPath,
		DiscoveryURL: "http://" + listenAddr + serveDiscoveryPath, ProxyURL: "http://" + listenAddr,
		ProtocolVersion: core.MCPProtocolVersion, Tools: len(rt.tools),
		PolicyHash: hex.EncodeToString(rt.policyHash[:]),
	}
	if *jsonOut {
		emitJSON(diag)
	} else {
		fmt.Printf("rail serve listening on %s\n", sanitizeTerminal(diag.Listening))
		fmt.Printf("  mcp_endpoint %s\n", sanitizeTerminal(diag.MCPEndpoint))
		fmt.Printf("  discovery %s\n", sanitizeTerminal(diag.DiscoveryURL))
		fmt.Printf("  proxy %s\n", sanitizeTerminal(diag.ProxyURL))
		fmt.Printf("  tools %d\n", diag.Tools)
		fmt.Printf("  policy_hash %s\n", diag.PolicyHash)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), serveShutdownLimit)
		defer cancel()
		if serr := srv.Shutdown(shutdownCtx); serr != nil {
			_ = srv.Close()
		}
		if !*jsonOut {
			fmt.Fprintln(os.Stderr, "rail serve stopped")
		}
		return exitOK
	case serr := <-errCh:
		if serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "IO_ERROR: serve failed")
			return exitUsage
		}
		return exitOK
	}
}
