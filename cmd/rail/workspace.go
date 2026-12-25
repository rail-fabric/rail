// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
	"rail/core/policyfile"
)

const launchTick uint64 = 1000

// workspaceConfig is the SPEC-006 workspace / exec config. It is a strict
// superset of the SPEC-005 exec config; when Policy is empty the legacy
// behavior is preserved.
type workspaceConfig struct {
	Version                    int               `json:"version,omitempty"`
	WorkloadID                 string            `json:"workload_id,omitempty"`
	Policy                     string            `json:"policy,omitempty"`
	SecretFile                 string            `json:"secret_file"`
	HeaderName                 string            `json:"header_name"`
	Prefix                     string            `json:"prefix"`
	Hosts                      []string          `json:"hosts"`
	TLSCAFile                  string            `json:"tls_ca_file"`
	SocketPath                 string            `json:"socket_path"`
	VerifierPubHex             string            `json:"verifier_pub_hex,omitempty"`
	ReferenceMeasurementHex    string            `json:"reference_measurement_hex,omitempty"`
	AttestKeyFile              string            `json:"attest_key_file,omitempty"`
	RequireHardwareAttestation bool              `json:"require_hardware_attestation,omitempty"`
	AllowedMethods             []string          `json:"allowed_methods,omitempty"`
	PathPrefix                 string            `json:"path_prefix,omitempty"`
	MaxBodyBytes               int               `json:"max_body_bytes,omitempty"`
	ReceiptsDir                string            `json:"receipts_dir,omitempty"`
	PendingDir                 string            `json:"pending_dir,omitempty"`
	ApproverKeyFile            string            `json:"approver_key_file,omitempty"`
	ApproverPubFile            string            `json:"approver_pub_file,omitempty"`
	ApproverID                 string            `json:"approver_id,omitempty"`
	ResourceID                 uint64            `json:"resource_id,omitempty"`
	AmountMinor                int64             `json:"amount_minor,omitempty"`
	ServeAddr                  string            `json:"serve_addr,omitempty"`
	ServeTools                 []serveToolConfig `json:"serve_tools,omitempty"`
	ServeTLSCertFile           string            `json:"serve_tls_cert_file,omitempty"`
	ServeTLSKeyFile            string            `json:"serve_tls_key_file,omitempty"`
	ServeWitnessKeyFiles       []string          `json:"serve_witness_key_files,omitempty"`
	ServeWitnessQuorum         int               `json:"serve_witness_quorum,omitempty"`
	ServeEscrowApproverPub     string            `json:"serve_escrow_approver_pub,omitempty"`
}

// serveToolConfig binds one MCP tool name to a policy resource and a pinned
// upstream egress destination (SPEC-007 §3.10, SPEC-008 §11).
type serveToolConfig struct {
	Name             string `json:"name"`
	ResourceID       uint64 `json:"resource_id"`
	Host             string `json:"host"`
	Port             uint16 `json:"port,omitempty"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	ArgumentsSchema  string `json:"arguments_schema,omitempty"`
	IdempotencyClass string `json:"idempotency_class,omitempty"`
}

func errOf(code, detail string) *core.Error {
	return &core.Error{Code: code, Detail: detail}
}

func resolvePath(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func loadWorkspaceConfig(path string) (*workspaceConfig, *core.Error) {
	raw, rerr := readLimited(path, 65536)
	if rerr != nil {
		return nil, rerr
	}
	var cfg workspaceConfig
	if jerr := json.Unmarshal(raw, &cfg); jerr != nil {
		return nil, errOf(core.ErrInvalidArgument, "invalid config JSON")
	}
	return &cfg, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		// Chmod is best-effort on Windows; continue.
		_ = err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ensureHexKey loads a 32-byte Ed25519 seed from path (hex) or generates and
// persists a new one with mode 0600.
func ensureHexKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, *core.Error) {
	if data, err := os.ReadFile(path); err == nil {
		seed, derr := hex.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(seed) != ed25519.SeedSize {
			return nil, nil, errOf(core.ErrInvalidArgument, "invalid key file")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return priv, priv.Public().(ed25519.PublicKey), nil
	} else if !os.IsNotExist(err) {
		return nil, nil, errOf("IO_ERROR", "cannot read key file")
	}
	_, priv, gerr := ed25519.GenerateKey(rand.Reader)
	if gerr != nil {
		return nil, nil, errOf("IO_ERROR", "key generation failed")
	}
	seed := priv.Seed()
	if werr := writeFileAtomic(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); werr != nil {
		return nil, nil, errOf("IO_ERROR", "cannot write key file")
	}
	return priv, priv.Public().(ed25519.PublicKey), nil
}

func loadApprover(baseDir string, cfg *workspaceConfig) (ed25519.PrivateKey, [16]byte, *core.Error) {
	var id [16]byte
	if cfg.ApproverKeyFile == "" {
		return nil, id, nil
	}
	keyPath := resolvePath(baseDir, cfg.ApproverKeyFile)
	if _, err := os.Stat(keyPath); err != nil {
		if os.IsNotExist(err) {
			return nil, id, nil
		}
		return nil, id, errOf("IO_ERROR", "cannot stat approver key")
	}
	priv, pub, kerr := ensureHexKey(keyPath)
	if kerr != nil {
		return nil, id, kerr
	}
	if cfg.ApproverID == "" {
		return nil, id, errOf(core.ErrInvalidArgument, "approver_id required with approver key")
	}
	idBytes, derr := hex.DecodeString(strings.TrimSpace(cfg.ApproverID))
	if derr != nil || len(idBytes) != 16 {
		return nil, id, errOf(core.ErrInvalidArgument, "approver_id must be 32 hex chars")
	}
	copy(id[:], idBytes)
	if cfg.ApproverPubFile != "" {
		pubPath := resolvePath(baseDir, cfg.ApproverPubFile)
		if data, err := os.ReadFile(pubPath); err == nil {
			got, herr := hex.DecodeString(strings.TrimSpace(string(data)))
			if herr != nil || len(got) != ed25519.PublicKeySize || !equalBytes(got, pub) {
				return nil, id, errOf(core.ErrInvalidArgument, "approver public key mismatch")
			}
		}
	}
	return priv, id, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// loadCompiledPolicy reads either a canonical binary policy (RAILPOL1) or a
// TOML/JSON policy source. Diagnostics are returned for source files.
func loadCompiledPolicy(path string) (*core.CompiledPolicy, []byte, []policyfile.Diagnostic, *core.Error) {
	raw, rerr := readLimited(path, core.PolicyHardCapBytes)
	if rerr != nil {
		return nil, nil, nil, rerr
	}
	if len(raw) >= 8 && string(raw[:8]) == "RAILPOL1" {
		p, perr := core.ParsePolicy(raw)
		if perr != nil {
			return nil, nil, nil, perr
		}
		return p, raw, nil, nil
	}
	res := policyfile.CompileAuto(filepath.Base(path), raw)
	if len(res.Diagnostics) > 0 {
		return nil, nil, res.Diagnostics, nil
	}
	p, perr := core.ParsePolicy(res.Policy)
	if perr != nil {
		return nil, nil, nil, perr
	}
	return p, res.Policy, nil, nil
}

func formatDiagnostic(file string, d policyfile.Diagnostic) string {
	return fmt.Sprintf("%s:%d:%d: %s: %s", sanitizeTerminal(file), d.Line, d.Column, sanitizeTerminal(d.Code), sanitizeTerminal(d.Message))
}

func opList(mask uint16) string {
	names := []string{}
	if mask&0x0001 != 0 {
		names = append(names, "authorize_mutation")
	}
	if mask&0x0002 != 0 {
		names = append(names, "read")
	}
	if mask&0x0004 != 0 {
		names = append(names, "escrow_release")
	}
	if len(names) == 0 {
		return "[]"
	}
	return "[" + strings.Join(names, ",") + "]"
}

func describeRule(p *core.CompiledPolicy, resourceID uint64) string {
	if p == nil {
		return ""
	}
	for i := 0; i < p.RuleCount; i++ {
		r := p.Rules[i]
		if r.ResourceID != resourceID {
			continue
		}
		return fmt.Sprintf("resource_id=%d ops=%s max_amount_minor=%d spend_limit_minor=%d rate_limit=%d escrow_threshold_minor=%d require_escrow=%v",
			r.ResourceID, opList(r.AllowedOps), r.MaxAmountMinor, r.SpendLimitMinor, r.RateLimit, r.EscrowThresholdMinor,
			r.Flags&core.PolicyRuleFlagRequireEscrow != 0)
	}
	return fmt.Sprintf("no rule for resource_id=%d (deny by default)", resourceID)
}

// launchAuthority bundles the ephemeral receipt log, authority, and keys used
// for one CLI invocation.
type launchAuthority struct {
	auth      *core.MutationAuthority
	log       *core.ReceiptLog
	logPriv   ed25519.PrivateKey
	mldsaSeed [32]byte
	hasMldsa  bool
	approvers map[[16]byte]ed25519.PublicKey
}

func ensureSeed32(path string) ([32]byte, *core.Error) {
	var seed [32]byte
	if data, err := os.ReadFile(path); err == nil {
		b, derr := hex.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(b) != 32 {
			return seed, errOf(core.ErrInvalidArgument, "invalid seed file")
		}
		copy(seed[:], b)
		return seed, nil
	} else if !os.IsNotExist(err) {
		return seed, errOf("IO_ERROR", "cannot read seed file")
	}
	if _, err := rand.Read(seed[:]); err != nil {
		return seed, errOf("IO_ERROR", "seed generation failed")
	}
	if err := writeFileAtomic(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return seed, errOf("IO_ERROR", "cannot write seed file")
	}
	return seed, nil
}

func loadSeed32(path string) ([32]byte, bool, *core.Error) {
	var seed [32]byte
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return seed, false, nil
	}
	if err != nil {
		return seed, false, errOf("IO_ERROR", "cannot read seed file")
	}
	b, derr := hex.DecodeString(strings.TrimSpace(string(data)))
	if derr != nil || len(b) != 32 {
		return seed, false, errOf(core.ErrInvalidArgument, "invalid seed file")
	}
	copy(seed[:], b)
	return seed, true, nil
}

func setupLaunchAuthority(baseDir string, cfg *workspaceConfig, policy *core.CompiledPolicy, policyBytes []byte) (*launchAuthority, *core.Error) {
	logKeyPath := filepath.Join(baseDir, ".rail", "log.key")
	logPriv, _, kerr := ensureHexKey(logKeyPath)
	if kerr != nil {
		return nil, kerr
	}
	rl, lerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: &core.MemorySink{}, LogSigner: logPriv, Suite: core.DefaultSuitePolicy(),
	})
	if lerr != nil {
		return nil, lerr
	}
	approvers := map[[16]byte]ed25519.PublicKey{}
	if cfg != nil {
		priv, id, aerr := loadApprover(baseDir, cfg)
		if aerr != nil {
			return nil, aerr
		}
		if priv != nil {
			approvers[id] = priv.Public().(ed25519.PublicKey)
		}
	}
	auth, auerr := core.NewMutationAuthority(core.AuthorityConfig{
		Tick: core.FuncTick(func() uint64 { return launchTick }), Log: rl, Approvers: approvers,
		MaxIdempotency: 64, MaxEscrows: 64,
	})
	if auerr != nil {
		return nil, auerr
	}
	if err := auth.ApplyPolicy(policyBytes, launchTick); err != nil {
		return nil, err
	}
	seed, hasMldsa, serr := loadSeed32(filepath.Join(baseDir, ".rail", "mldsa.key"))
	if serr != nil {
		return nil, serr
	}
	return &launchAuthority{auth: auth, log: rl, logPriv: logPriv, mldsaSeed: seed, hasMldsa: hasMldsa, approvers: approvers}, nil
}

type receiptArtifacts struct {
	Dir           string `json:"receipt_dir"`
	ReceiptFile   string `json:"receipt_file"`
	EntryFile     string `json:"entry_file"`
	PubHex        string `json:"pub_hex"`
	MLDSAPubHex   string `json:"mldsa_pub_hex,omitempty"`
	MLDSAPubFile  string `json:"mldsa_pub_file,omitempty"`
	VerifyCommand string `json:"verify_command"`
}

func shellQuote(s string) string {
	safe := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '/' || c == ':' || c == '-' {
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func verifyCommand(receiptFile, entryFile, pubHex, mldsaPubHex string) string {
	cmd := fmt.Sprintf("rail verify receipt --receipt %s --entry %s --pub %s --pretty",
		shellQuote(receiptFile), shellQuote(entryFile), shellQuote(pubHex))
	if mldsaPubHex != "" {
		cmd += " --mldsa-pub " + shellQuote(mldsaPubHex)
	}
	return cmd
}

// writeReceiptArtifacts writes entry.bin, receipt.bin, log.pub, and meta.json
// atomically into dir. It is called before any launched effect (I4).
func writeReceiptArtifacts(dir string, la *launchAuthority, seq uint64, meta map[string]any) (receiptArtifacts, *core.Error) {
	var out receiptArtifacts
	entryRaw, eerr := la.log.Entry(seq)
	if eerr != nil {
		return out, eerr
	}
	proof, perr := la.log.InclusionProof(seq)
	if perr != nil {
		return out, perr
	}
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	var receiptBytes []byte
	var berr *core.Error
	mldsaPubHex := ""
	mldsaPubFile := ""
	if la.hasMldsa {
		mlPriv := core.MLDSA65KeyFromSeed(la.mldsaSeed)
		receiptBytes, berr = core.BuildHybridInclusionReceipt(entryRaw, proof.TreeSize, proof.LeafIndex, path, la.logPriv, mlPriv)
		if berr != nil {
			return out, berr
		}
		mldsaPubHex = hex.EncodeToString(core.MLDSA65PublicFromSeed(la.mldsaSeed))
		mldsaPubFile = filepath.Join(dir, "mldsa.pub")
		if err := writeFileAtomic(mldsaPubFile, []byte(mldsaPubHex+"\n"), 0o644); err != nil {
			return out, errOf("IO_ERROR", "cannot write mldsa public key")
		}
	} else {
		receiptBytes, berr = core.BuildInclusionReceipt(entryRaw, proof.TreeSize, proof.LeafIndex, path, core.EmitAlg, la.logPriv)
		if berr != nil {
			return out, berr
		}
	}
	logPub := la.logPriv.Public().(ed25519.PublicKey)
	pubHex := hex.EncodeToString(logPub)
	receiptFile := filepath.Join(dir, "receipt.bin")
	entryFile := filepath.Join(dir, "entry.bin")
	if err := writeFileAtomic(entryFile, entryRaw, 0o600); err != nil {
		return out, errOf("IO_ERROR", "cannot write receipt entry")
	}
	if err := writeFileAtomic(receiptFile, receiptBytes, 0o600); err != nil {
		return out, errOf("IO_ERROR", "cannot write receipt")
	}
	if err := writeFileAtomic(filepath.Join(dir, "log.pub"), []byte(pubHex+"\n"), 0o644); err != nil {
		return out, errOf("IO_ERROR", "cannot write log public key")
	}
	out = receiptArtifacts{
		Dir: dir, ReceiptFile: receiptFile, EntryFile: entryFile, PubHex: pubHex,
		MLDSAPubHex: mldsaPubHex, MLDSAPubFile: mldsaPubFile,
		VerifyCommand: verifyCommand(receiptFile, entryFile, pubHex, mldsaPubHex),
	}
	if meta == nil {
		meta = map[string]any{}
	}
	meta["sequence"] = seq
	root := la.log.Root()
	meta["root"] = hex.EncodeToString(root[:])
	meta["pub_hex"] = pubHex
	meta["receipt_file"] = receiptFile
	meta["entry_file"] = entryFile
	if metaBytes, jerr := json.MarshalIndent(meta, "", "  "); jerr == nil {
		if werr := writeFileAtomic(filepath.Join(dir, "meta.json"), append(metaBytes, '\n'), 0o644); werr != nil {
			return out, errOf("IO_ERROR", "cannot write receipt metadata")
		}
	}
	return out, nil
}
