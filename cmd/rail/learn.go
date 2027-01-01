// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"rail/core"
	"rail/core/policyfile"
)

type learnObs struct {
	Host     string         `json:"host"`
	Port     uint16         `json:"port"`
	Methods  map[string]int `json:"methods"`
	Requests int            `json:"requests"`
}

type learnReport struct {
	Command       []string   `json:"command"`
	ExitCode      int        `json:"exit_code"`
	Observed      []learnObs `json:"observed"`
	TotalRequests int        `json:"total_requests"`
}

type learnOutput struct {
	Workspace     string     `json:"workspace"`
	Out           string     `json:"out"`
	LearnJSON     string     `json:"learn_json"`
	Observed      []learnObs `json:"observed"`
	TotalRequests int        `json:"total_requests"`
	ChildExitCode int        `json:"child_exit_code"`
	Compiled      bool       `json:"compiled"`
}

type learnRecorder struct {
	mu    sync.Mutex
	stats map[string]*learnObs
}

func newLearnRecorder() *learnRecorder {
	return &learnRecorder{stats: map[string]*learnObs{}}
}

func (r *learnRecorder) record(host string, port uint16, method string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || port == 0 {
		return
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))
	r.mu.Lock()
	defer r.mu.Unlock()
	obs, ok := r.stats[key]
	if !ok {
		obs = &learnObs{Host: host, Port: port, Methods: map[string]int{}}
		r.stats[key] = obs
	}
	obs.Methods[method]++
	obs.Requests++
}

func (r *learnRecorder) snapshot() ([]learnObs, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]learnObs, 0, len(r.stats))
	total := 0
	for _, obs := range r.stats {
		cp := learnObs{Host: obs.Host, Port: obs.Port, Methods: map[string]int{}, Requests: obs.Requests}
		for k, v := range obs.Methods {
			cp.Methods[k] = v
		}
		out = append(out, cp)
		total += obs.Requests
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out, total
}

// learnProxy is a permissive observation-mode HTTP/CONNECT proxy. It forwards
// traffic unchanged while recording distinct upstream host:port and methods.
type learnProxy struct {
	rec       *learnRecorder
	transport *http.Transport
}

func newLearnProxy(rec *learnRecorder) *learnProxy {
	return &learnProxy{
		rec: rec,
		transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		},
	}
}

func splitHostPortLoose(raw string, defPort uint16) (string, uint16, bool) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return "", 0, false
	}
	if strings.HasPrefix(raw, "[") {
		if end := strings.IndexByte(raw, ']'); end > 1 {
			host := raw[1:end]
			rest := raw[end+1:]
			if rest == "" {
				return host, defPort, true
			}
			if strings.HasPrefix(rest, ":") {
				p, err := strconv.Atoi(rest[1:])
				if err == nil && p >= 1 && p <= 65535 {
					return host, uint16(p), true
				}
			}
		}
		return "", 0, false
	}
	if i := strings.LastIndexByte(raw, ':'); i > 0 && strings.Count(raw, ":") == 1 {
		p, err := strconv.Atoi(raw[i+1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		return raw[:i], uint16(p), true
	}
	return raw, defPort, true
}

func (p *learnProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	host, port, ok := splitHostPortLoose(r.Host, 80)
	if r.URL != nil && r.URL.Host != "" {
		host, port, ok = splitHostPortLoose(r.URL.Host, 80)
	}
	if !ok || host == "" {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}
	p.rec.record(host, port, r.Method)
	outReq := r.Clone(context.Background())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	if r.URL != nil && r.URL.Host != "" {
		outReq.Host = r.URL.Host
	} else {
		outReq.Host = r.Host
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
			"te", "trailer", "transfer-encoding", "upgrade", "content-length":
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *learnProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, ok := splitHostPortLoose(r.Host, 443)
	if !ok || host == "" {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	p.rec.record(host, port, http.MethodConnect)
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT not supported", http.StatusNotImplemented)
		return
	}
	upstream, derr := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 10*time.Second)
	if derr != nil {
		http.Error(w, "upstream connect failed", http.StatusBadGateway)
		return
	}
	client, buf, herr := hj.Hijack()
	if herr != nil {
		_ = upstream.Close()
		return
	}
	if _, werr := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	if ferr := buf.Flush(); ferr != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, buf)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

func runLearn(args []string) int {
	fs := flag.NewFlagSet("learn", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	outFlag := fs.String("out", "", "output policy path")
	force := fs.Bool("force", false, "overwrite rail.toml when it already exists")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	childArgs := fs.Args()
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: learn [--workspace D] [--out PATH] [--force] [--json] -- CMD [ARGS...]")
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
	if err := os.MkdirAll(filepath.Join(absWS, ".rail"), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot create .rail directory")
		return exitUsage
	}
	rec := newLearnRecorder()
	proxy := newLearnProxy(rec)
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: learn proxy listen failed")
		return exitUsage
	}
	srv := &http.Server{Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	proxyURL := "http://" + ln.Addr().String()

	ctx := context.Background()
	cmd := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
	cmd.Dir = absWS
	proxyEnv := map[string]string{}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		proxyEnv[k] = proxyURL
	}
	childEnv, envErr := buildChildEnv(os.Environ(), proxyEnv)
	if envErr != nil {
		_ = srv.Close()
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": "+sanitizeTerminal(envErr.Error()))
		return exitUsage
	}
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	if *jsonOut {
		// Keep stdout a single JSON document; child output streams to stderr.
		cmd.Stdout = os.Stderr
	} else {
		cmd.Stdout = os.Stdout
	}
	cmd.Stderr = os.Stderr
	runErr := cmd.Run()
	_ = srv.Close()

	childCode := exitOK
	if runErr != nil {
		var exitErr interface{ ExitCode() int }
		if errors.As(runErr, &exitErr) {
			childCode = exitErr.ExitCode()
			if childCode < 0 {
				childCode = exitUsage
			}
		} else {
			fmt.Fprintln(os.Stderr, "EXEC_FAILED")
			return exitUsage
		}
	}
	observed, total := rec.snapshot()
	report := learnReport{Command: append([]string(nil), childArgs...), ExitCode: childCode, Observed: observed, TotalRequests: total}
	learnPath := filepath.Join(absWS, ".rail", "learn.json")
	reportBytes, jerr := json.MarshalIndent(report, "", "  ")
	if jerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot encode learn report")
		return exitUsage
	}
	reportBytes = append(reportBytes, '\n')
	if werr := writeFileAtomic(learnPath, reportBytes, 0o600); werr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write .rail/learn.json")
		return exitUsage
	}

	outPath := ""
	if strings.TrimSpace(*outFlag) != "" {
		outPath = resolvePath(absWS, strings.TrimSpace(*outFlag))
	} else {
		defaultPath := filepath.Join(absWS, "rail.toml")
		if _, err := os.Stat(defaultPath); err == nil && !*force {
			outPath = filepath.Join(absWS, "rail.learned.toml")
		} else {
			outPath = defaultPath
		}
	}
	tomlSrc := renderLearnedTOML(observed)
	res := policyfile.CompileTOML([]byte(tomlSrc))
	if len(res.Diagnostics) > 0 {
		d := res.Diagnostics[0]
		fmt.Fprintln(os.Stderr, fmt.Sprintf("POLICY_SYNTAX: generated policy invalid: %s line %d col %d", d.Code, d.Line, d.Column))
		return exitUsage
	}
	if werr := writeFileAtomic(outPath, []byte(tomlSrc), 0o644); werr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write learned policy")
		return exitUsage
	}
	updateLearnedWorkspaceConfig(absWS, observed)
	out := learnOutput{
		Workspace: filepath.ToSlash(absWS), Out: filepath.ToSlash(outPath), LearnJSON: filepath.ToSlash(learnPath),
		Observed: observed, TotalRequests: total, ChildExitCode: childCode, Compiled: true,
	}
	if *jsonOut {
		emitJSON(out)
	} else {
		fmt.Printf("learned %d request(s) across %d host(s); wrote %s and %s\n", total, len(observed), sanitizeTerminal(out.LearnJSON), sanitizeTerminal(out.Out))
		for _, obs := range observed {
			fmt.Printf("  %s:%d %s requests=%d\n", sanitizeTerminal(obs.Host), obs.Port, sanitizeTerminal(joinMethods(obs.Methods)), obs.Requests)
		}
	}
	return childCode
}

func joinMethods(methods map[string]int) string {
	names := make([]string, 0, len(methods))
	for k := range methods {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// renderLearnedTOML produces a valid, locked-down rail.toml with conservative
// rate and spend caps. Observed hosts/methods are recorded as comments; the
// enforced host/method allowlist lives in rail.workspace.json.
func renderLearnedTOML(observed []learnObs) string {
	var b strings.Builder
	b.WriteString("# Rail learned policy (SPEC-043). Generated by `rail learn`; review before production use.\n")
	if len(observed) == 0 {
		b.WriteString("# observed_hosts: none (no outbound traffic observed)\n")
	}
	for _, obs := range observed {
		b.WriteString(fmt.Sprintf("# observed_host: %s:%d methods: %s requests: %d\n", obs.Host, obs.Port, joinMethods(obs.Methods), obs.Requests))
	}
	b.WriteString(`policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 60
max_calls_per_window = 60
window_ms = 60000
escrow_threshold_minor = 500
require_escrow = false
label = "learned"
`)
	return b.String()
}

// updateLearnedWorkspaceConfig narrows the existing workspace host/method
// allowlist to only the observed destinations when a workspace config exists.
func updateLearnedWorkspaceConfig(absWS string, observed []learnObs) {
	cfgPath := filepath.Join(absWS, "rail.workspace.json")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil || len(observed) == 0 {
		return
	}
	hosts := make([]string, 0, len(observed))
	methodSet := map[string]bool{}
	methods := make([]string, 0, 5)
	for _, obs := range observed {
		h := obs.Host
		if obs.Port != 0 && obs.Port != 80 && obs.Port != 443 {
			h = net.JoinHostPort(obs.Host, strconv.Itoa(int(obs.Port)))
		}
		if !containsString(hosts, h) {
			hosts = append(hosts, h)
		}
		for m := range obs.Methods {
			if m == http.MethodConnect || m == "CONNECT" {
				continue
			}
			if !methodSet[m] {
				methodSet[m] = true
				methods = append(methods, m)
			}
		}
	}
	sort.Strings(hosts)
	sort.Strings(methods)
	cfg.Hosts = hosts
	if len(methods) > 0 {
		cfg.AllowedMethods = methods
	}
	cfgBytes, jerr := json.MarshalIndent(cfg, "", "  ")
	if jerr != nil {
		return
	}
	cfgBytes = append(cfgBytes, '\n')
	_ = writeFileAtomic(cfgPath, cfgBytes, 0o644)
}
