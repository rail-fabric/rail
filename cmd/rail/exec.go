// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"rail/core"
	"rail/core/hostiso"
	"rail/core/localipc"
	"rail/core/transport"
)

type execConfig struct {
	SecretFile              string   `json:"secret_file"`
	HeaderName              string   `json:"header_name"`
	Prefix                  string   `json:"prefix"`
	Hosts                   []string `json:"hosts"`
	TLSCAFile               string   `json:"tls_ca_file"`
	SocketPath              string   `json:"socket_path"`
	VerifierPubHex          string   `json:"verifier_pub_hex"`
	ReferenceMeasurementHex string   `json:"reference_measurement_hex"`
}

var childEnvAllowlist = []string{"PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG", "TZ"}

// buildChildEnv constructs the workload environment from an explicit safe
// allowlist plus Rail IPC variables. No parent secret-bearing variable is
// inherited by construction.
func buildChildEnv(parent []string, extra map[string]string) []string {
	values := map[string]string{}
	for _, kv := range parent {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		values[kv[:idx]] = kv[idx+1:]
	}
	out := make([]string, 0, len(childEnvAllowlist)+len(extra))
	for _, k := range childEnvAllowlist {
		if v, ok := values[k]; ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+extra[k])
	}
	return out
}

func runExec(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "exec config JSON")
	workloadHex := fs.String("workload-id", "", "16-byte workload id hex")
	requireI1 := fs.Bool("require-i1", false, "require I1 boundary and external isolation")
	external := fs.Bool("external-isolation", false, "declare external isolation boundary")
	namespace := fs.Bool("namespace", false, "run child in Linux user/net/mount namespaces")
	jsonOut := fs.Bool("json", false, "emit startup JSON (stderr diagnostics only)")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	childArgs := fs.Args()
	if *cfgPath == "" || *workloadHex == "" || len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: exec --config F --workload-id HEX32 -- CMD [ARGS...]")
		return exitUsage
	}
	wlBytes, werr := hex.DecodeString(strings.TrimSpace(*workloadHex))
	if werr != nil || len(wlBytes) != 16 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workload id must be 32 hex chars")
		return exitUsage
	}
	var workload [16]byte
	copy(workload[:], wlBytes)
	if isZero16(workload) {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": workload id must be non-zero")
		return exitUsage
	}
	cfgRaw, rerr := os.ReadFile(*cfgPath)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot read config")
		return exitUsage
	}
	var cfg execConfig
	if jerr := json.Unmarshal(cfgRaw, &cfg); jerr != nil {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": invalid config JSON")
		return exitUsage
	}
	if cfg.SecretFile == "" || cfg.HeaderName == "" || len(cfg.Hosts) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": config requires secret_file, header_name, hosts")
		return exitUsage
	}
	secretRaw, serr := readLimited(cfg.SecretFile, core.MaxSecretBytes)
	if serr != nil {
		fmt.Fprintln(os.Stderr, serr.Code+": "+serr.Detail)
		return exitUsage
	}
	// Trim a single trailing newline so secret files can be written with echo.
	secret := secretRaw
	if len(secret) > 0 && secret[len(secret)-1] == '\n' {
		secret = secret[:len(secret)-1]
		if len(secret) > 0 && secret[len(secret)-1] == '\r' {
			secret = secret[:len(secret)-1]
		}
	}
	if len(secret) == 0 {
		fmt.Fprintln(os.Stderr, core.ErrCustodianDenied+": empty secret")
		return exitUsage
	}
	defer func() {
		for i := range secretRaw {
			secretRaw[i] = 0
		}
	}()

	ctx := context.Background()
	adapter := hostiso.NewUnixSocketAdapter(*external)
	if err := adapter.Start(ctx, hostiso.StartConfig{
		ExternalIsolation: *external, RequireI1: *requireI1, NowTick: 1000,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitUnsupported
	}
	if *namespace {
		nsAdapter := hostiso.NewNamespaceAdapter()
		if err := nsAdapter.Probe(ctx); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return exitUnsupported
		}
	}

	var roots *x509.CertPool
	if cfg.TLSCAFile != "" {
		pemBytes, perr := readLimited(cfg.TLSCAFile, 1<<20)
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr.Code+": "+perr.Detail)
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
		fmt.Fprintln(os.Stderr, terr.Error())
		return exitUsage
	}
	var verifier *core.AttestationVerifier
	if cfg.VerifierPubHex != "" || cfg.ReferenceMeasurementHex != "" {
		if cfg.VerifierPubHex == "" || cfg.ReferenceMeasurementHex == "" {
			fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": verifier config requires both pub and measurement")
			return exitUsage
		}
		pub, kerr := parseHex(cfg.VerifierPubHex, ed25519.PublicKeySize)
		if kerr != nil {
			fmt.Fprintln(os.Stderr, kerr.Error())
			return exitUsage
		}
		meas, merr := parseHex(cfg.ReferenceMeasurementHex, 32)
		if merr != nil {
			fmt.Fprintln(os.Stderr, merr.Error())
			return exitUsage
		}
		var m [32]byte
		copy(m[:], meas)
		v, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
			TrustedKeys: []ed25519.PublicKey{ed25519.PublicKey(pub)}, ReferenceMeasurements: [][32]byte{m},
		})
		if verr != nil {
			fmt.Fprintln(os.Stderr, verr.Error())
			return exitUsage
		}
		verifier = v
	}
	cust, cerr := core.NewCustodian(core.CustodianConfig{})
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Error())
		return exitUnsupported
	}
	defer cust.Close()
	secretID := deriveSecretID()
	if err := cust.RegisterSecret(secretID, secret, cfg.HeaderName, cfg.Prefix, cfg.Hosts, 1000); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitUsage
	}
	custServer, cserr := core.NewCustodianServer(core.CustodianServerConfig{
		Custodian: cust, Verifier: verifier, Sender: sender,
	})
	if cserr != nil {
		fmt.Fprintln(os.Stderr, cserr.Error())
		return exitUsage
	}
	sockPath := cfg.SocketPath
	if sockPath == "" {
		dir, derr := os.MkdirTemp("", "railexec")
		if derr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: socket temp dir")
			return exitUsage
		}
		defer os.RemoveAll(dir)
		sockPath = filepath.Join(dir, "c.sock")
	}
	ipcServer, ierr := localipc.NewServer(localipc.ServerConfig{
		SocketPath: sockPath, Handler: custServer, ReplaceStale: true,
		Tick:         func() uint64 { return uint64(time.Now().UnixMilli()) },
		FrameTimeout: 2 * time.Second,
	})
	if ierr != nil {
		fmt.Fprintln(os.Stderr, ierr.Error())
		return exitUsage
	}
	if err := ipcServer.Start(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: ipc listen")
		return exitUsage
	}
	defer ipcServer.Close()

	cmd := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
	cmd.Env = buildChildEnv(os.Environ(), map[string]string{
		"RAIL_IPC_SOCKET":  sockPath,
		"RAIL_WORKLOAD_ID": strings.ToLower(*workloadHex),
	})
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = nil
	if *namespace {
		if err := applyIsolation(cmd); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return exitUnsupported
		}
	}
	if *jsonOut {
		emitJSON(map[string]any{
			"workload_id":        strings.ToLower(*workloadHex),
			"ipc_socket":         sockPath,
			"external_isolation": *external,
			"i1_enforced":        *requireI1 && *external,
		})
	}
	err := cmd.Run()
	if err == nil {
		return exitOK
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code < 0 {
			return exitUsage
		}
		return code
	}
	fmt.Fprintln(os.Stderr, "EXEC_FAILED")
	return exitUsage
}

func deriveSecretID() [16]byte {
	sum := sha256.Sum256([]byte("rail-exec-secret-v1"))
	var id [16]byte
	copy(id[:], sum[:16])
	if isZero16(id) {
		id[0] = 1
	}
	return id
}

func isZero16(v [16]byte) bool {
	var x byte
	for _, b := range v {
		x |= b
	}
	return x == 0
}
