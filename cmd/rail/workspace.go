// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	WorkspaceID                string            `json:"workspace_id,omitempty"`
	WorkloadID                 string            `json:"workload_id,omitempty"`
	OperatorApprovalPubkey     string            `json:"operator_approval_pubkey,omitempty"`
	WebAuthnP256Pubkey         string            `json:"webauthn_p256_pubkey,omitempty"`
	ApprovalP256Pubkey         string            `json:"approval_p256_pubkey,omitempty"`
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
	DefaultAmountMinor         *int64            `json:"default_amount_minor,omitempty"`
	ServeAddr                  string            `json:"serve_addr,omitempty"`
	AllowPrivateHosts          bool              `json:"allow_private_hosts,omitempty"`
	ServeTools                 []serveToolConfig `json:"serve_tools,omitempty"`
	ServeTLSCertFile           string            `json:"serve_tls_cert_file,omitempty"`
	ServeTLSKeyFile            string            `json:"serve_tls_key_file,omitempty"`
	ServeWitnessKeyFiles       []string          `json:"serve_witness_key_files,omitempty"`
	ServeWitnessQuorum         int               `json:"serve_witness_quorum,omitempty"`
	ServeEscrowApproverPub     string            `json:"serve_escrow_approver_pub,omitempty"`
	Sandbox                    bool              `json:"sandbox,omitempty"`
	CompactReceiptPointers     bool              `json:"compact_receipt_pointers,omitempty"`
	WebhookURL                 string            `json:"webhook_url,omitempty"`
	WebhookSecretFile          string            `json:"webhook_secret_file,omitempty"`
	WebhookSigningKeyFile      string            `json:"webhook_signing_key_file,omitempty"`
	WebhookCACert              string            `json:"webhook_ca_cert,omitempty"`
	ScrubResponseSecrets       bool              `json:"scrub_response_secrets,omitempty"`
	CanaryTokens               []string          `json:"canary_tokens,omitempty"`
	EnvSecrets                 []envSecretRef    `json:"env_secrets,omitempty"`
	AllowLocalWebhook          bool              `json:"allow_local_webhook,omitempty"`
	DesktopNotify              bool              `json:"desktop_notify,omitempty"`
}

// envSecretRef is the value-free workspace secret store index entry written by
// `rail env import` (SPEC-043). Raw values live only in the referenced
// owner-only file under .rail/secrets/.
type envSecretRef struct {
	Name  string   `json:"name"`
	File  string   `json:"file"`
	Hosts []string `json:"hosts,omitempty"`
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
	// AmountField names the tool argument carrying monetary minor units.
	AmountField string `json:"amount_field,omitempty"`
	// Amount fixes the monetary minor-unit amount for every call.
	Amount *int64 `json:"amount,omitempty"`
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

// loadPolicyMeta reads non-policy metadata ([approvals], [autonomous],
// [receipts]) from the workspace policy source.
func loadPolicyMeta(baseDir string, cfg *workspaceConfig) policyfile.Result {
	candidates := []string{}
	if cfg != nil && strings.TrimSpace(cfg.Policy) != "" {
		candidates = append(candidates, resolvePath(baseDir, cfg.Policy))
	}
	candidates = append(candidates, filepath.Join(baseDir, "rail.toml"))
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) > policyfile.MaxSourceBytes {
			continue
		}
		res := policyfile.CompileAuto(filepath.Base(p), raw)
		if len(res.Diagnostics) == 0 {
			return res
		}
	}
	return policyfile.Result{}
}

func loadApprovalsConfig(baseDir string, cfg *workspaceConfig) policyfile.ApprovalsConfig {
	return loadPolicyMeta(baseDir, cfg).Approvals
}

// saveWorkspaceConfig atomically writes the workspace configuration with// deterministic JSON formatting (shared by init, env import, and learn).
func saveWorkspaceConfig(path string, cfg *workspaceConfig) *core.Error {
	if cfg == nil {
		return errOf(core.ErrInvalidArgument, "workspace config nil")
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return errOf("IO_ERROR", "workspace config encode failed")
	}
	raw = append(raw, '\n')
	if werr := writeFileAtomic(path, raw, 0o644); werr != nil {
		return errOf("IO_ERROR", "cannot write workspace config")
	}
	return nil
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
	hardenFileHandle(tmp)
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
	if err := rejectSymlink(path, "key file"); err != nil {
		return nil, nil, err
	}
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

// loadCompiledPolicy reads either a canonical binary policy (RAILPOL1 or
// RAILPOL2) or a TOML/JSON policy source. Diagnostics are returned for source
// files.
func loadCompiledPolicy(path string) (*core.CompiledPolicy, []byte, []policyfile.Diagnostic, *core.Error) {
	raw, rerr := readLimited(path, core.PolicyHardCapBytes)
	if rerr != nil {
		return nil, nil, nil, rerr
	}
	if len(raw) >= 8 && (string(raw[:8]) == "RAILPOL1" || string(raw[:8]) == "RAILPOL2") {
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

// policyRuleAt returns rule i for either RAILPOL1 (fixed 64-rule array) or
// RAILPOL2 (dynamic arena) without indexing past the fixed array.
func policyRuleAt(p *core.CompiledPolicy, i int) (core.PolicyRule, bool) {
	if p == nil || i < 0 || i >= p.RuleCount {
		return core.PolicyRule{}, false
	}
	if p.V2 != nil {
		if i >= len(p.V2.Rules) {
			return core.PolicyRule{}, false
		}
		return p.V2.Rules[i].PolicyRule, true
	}
	if i >= core.MaxPolicyRules {
		return core.PolicyRule{}, false
	}
	return p.Rules[i], true
}

func describeRule(p *core.CompiledPolicy, resourceID uint64) string {
	if p == nil {
		return ""
	}
	for i := 0; i < p.RuleCount; i++ {
		r, ok := policyRuleAt(p, i)
		if !ok || r.ResourceID != resourceID {
			continue
		}
		return fmt.Sprintf("resource_id=%d ops=%s max_amount_minor=%d spend_limit_minor=%d rate_limit=%d escrow_threshold_minor=%d require_escrow=%v",
			r.ResourceID, opList(r.AllowedOps), r.MaxAmountMinor, r.SpendLimitMinor, r.RateLimit, r.EscrowThresholdMinor,
			r.Flags&core.PolicyRuleFlagRequireEscrow != 0)
	}
	return fmt.Sprintf("no rule for resource_id=%d (deny by default)", resourceID)
}

// launchAuthority bundles the durable receipt log, authority, keys, and
// operation journal used by one CLI invocation. State is reconstructed from
// .rail/cli.ops and .rail/cli.wal on every invocation.
type launchAuthority struct {
	auth        *core.MutationAuthority
	log         *core.ReceiptLog
	wal         *core.WAL
	sink        *cliReplaySink
	logPriv     ed25519.PrivateKey
	mldsaSeed   [32]byte
	hasMldsa    bool
	approvers   map[[16]byte]ed25519.PublicKey
	opsPath     string
	opsSize     int64
	seenIdem    map[[16]byte]uint8
	usedEscrows map[[16]byte]bool
	holdSeq     map[[16]byte]uint64
	nextSeq     uint64
}

// nextSequence returns the next per-workload envelope sequence. Sequences
// must strictly increase across CLI invocations for the same workload.
func (la *launchAuthority) nextSequence() uint64 {
	if la.nextSeq == 0 {
		la.nextSeq = 1
	}
	return la.nextSeq
}

func (la *launchAuthority) observeSequence(seq uint64) {
	if seq >= la.nextSeq {
		la.nextSeq = seq + 1
	}
}

func (la *launchAuthority) Close() {
	if la != nil && la.wal != nil {
		_ = la.wal.Close()
		la.wal = nil
	}
}

func (la *launchAuthority) recordSeen(env []byte, resp core.DecisionResponse) {
	view, code := core.ParseEnvelope(env)
	if code != core.ReasonOK {
		return
	}
	if resp.Decision() == core.DecisionDeny {
		return
	}
	la.seenIdem[view.IdempotencyKey] = resp.Decision()
	la.observeSequence(view.Sequence)
	if view.Opcode == core.OpcodeEscrowRelease {
		la.usedEscrows[view.IdempotencyKey] = true
	}
	if view.Opcode == core.OpcodeAuthorizeMutation {
		la.holdSeq[view.IdempotencyKey] = view.Sequence
	}
}

const (
	cliOpMagic   = "RAILOP1"
	cliOpDomain  = "RAIL-CLI-OP-V1"
	cliOpsMaxLen = 64 << 20
)

type cliOp struct {
	kind string
	data []byte
}

var errCLIStateMismatch = errors.New("cli state mismatch")

// cliReplaySink compares receipt entries generated during operation replay
// against the durable WAL records. A missing trailing WAL record is recovered
// by appending it (crash between op-journal append and WAL append). After
// replay the sink switches to live WAL appends.
type cliReplaySink struct {
	wal       *core.WAL
	records   []core.WALRecord
	next      int
	live      bool
	mismatch  bool
	recovered int
}

func (s *cliReplaySink) Append(b []byte) error {
	if s.live {
		return s.wal.Append(b)
	}
	if s.next < len(s.records) {
		if !bytes.Equal(s.records[s.next].Payload, b) {
			s.mismatch = true
			return errCLIStateMismatch
		}
		s.next++
		return nil
	}
	if err := s.wal.Append(b); err != nil {
		return err
	}
	s.recovered++
	s.next++
	return nil
}

func cliOpHash(kind string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(cliOpDomain))
	h.Write([]byte(kind))
	h.Write([]byte(":"))
	h.Write([]byte(hex.EncodeToString(data)))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func appendCLIOp(path, kind string, data []byte) (int64, *core.Error) {
	if kind != "submit" && kind != "approve" {
		return 0, errOf(core.ErrInvalidArgument, "unknown cli op")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, errOf("IO_ERROR", "cannot create journal directory")
	}
	sum := cliOpHash(kind, data)
	line := cliOpMagic + " " + kind + " " + hex.EncodeToString(data) + " " + hex.EncodeToString(sum[:]) + "\n"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, errOf("IO_ERROR", "cannot open cli journal")
	}
	hardenFileHandle(f)
	if _, werr := f.WriteString(line); werr != nil {
		_ = f.Close()
		return 0, errOf("IO_ERROR", "cannot append cli journal")
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		return 0, errOf("IO_ERROR", "cannot sync cli journal")
	}
	if cerr := f.Close(); cerr != nil {
		return 0, errOf("IO_ERROR", "cannot close cli journal")
	}
	fi, serr := os.Stat(path)
	if serr != nil {
		return 0, errOf("IO_ERROR", "cannot stat cli journal")
	}
	return fi.Size(), nil
}

func loadCLIOps(path string) ([]cliOp, int64, *core.Error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, errOf("IO_ERROR", "cannot read cli journal")
	}
	if len(raw) > cliOpsMaxLen {
		return nil, 0, errOf(core.ErrResourceExhausted, "cli journal too large")
	}
	ops := []cliOp{}
	validEnd := 0
	for validEnd < len(raw) {
		nl := bytes.IndexByte(raw[validEnd:], '\n')
		if nl < 0 {
			// Torn trailing write: truncate to the last complete line.
			if terr := os.Truncate(path, int64(validEnd)); terr != nil {
				return nil, 0, errOf("IO_ERROR", "cannot truncate torn cli journal")
			}
			return ops, int64(validEnd), nil
		}
		line := string(raw[validEnd : validEnd+nl])
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != cliOpMagic {
			return nil, 0, errOf("CLI_STATE_CORRUPT", "cli journal line malformed")
		}
		kind := fields[1]
		if kind != "submit" && kind != "approve" {
			return nil, 0, errOf("CLI_STATE_CORRUPT", "cli journal op invalid")
		}
		data, derr := hex.DecodeString(fields[2])
		if derr != nil {
			return nil, 0, errOf("CLI_STATE_CORRUPT", "cli journal payload invalid")
		}
		want := cliOpHash(kind, data)
		if !strings.EqualFold(fields[3], hex.EncodeToString(want[:])) {
			return nil, 0, errOf("CLI_STATE_CORRUPT", "cli journal hash mismatch")
		}
		ops = append(ops, cliOp{kind: kind, data: data})
		validEnd += nl + 1
	}
	return ops, int64(validEnd), nil
}

func (la *launchAuthority) submitNew(env []byte) (core.DecisionResponse, *core.Error) {
	var zero core.DecisionResponse
	before := la.opsSize
	newSize, jerr := appendCLIOp(la.opsPath, "submit", env)
	if jerr != nil {
		return zero, jerr
	}
	resp, serr := la.auth.Submit(env)
	if serr != nil {
		_ = os.Truncate(la.opsPath, before)
		return resp, serr
	}
	if resp.Decision() == core.DecisionDeny {
		// A denial has no durable effect; drop the journal line so replay does
		// not depend on a transient denial.
		if terr := os.Truncate(la.opsPath, before); terr != nil {
			return resp, errOf("IO_ERROR", "cannot rollback cli journal")
		}
		return resp, nil
	}
	la.opsSize = newSize
	la.recordSeen(env, resp)
	return resp, nil
}

func (la *launchAuthority) approveNew(approval []byte) *core.Error {
	if aerr := la.auth.Approve(approval); aerr != nil {
		return aerr
	}
	newSize, jerr := appendCLIOp(la.opsPath, "approve", approval)
	if jerr != nil {
		return jerr
	}
	la.opsSize = newSize
	return nil
}

func (la *launchAuthority) approveNewWithOperator(op *core.OperatorApproval, approval []byte) *core.Error {
	if aerr := la.auth.ApproveWithOperator(op, approval); aerr != nil {
		return aerr
	}
	newSize, jerr := appendCLIOp(la.opsPath, "approve", approval)
	if jerr != nil {
		return jerr
	}
	la.opsSize = newSize
	return nil
}

func (la *launchAuthority) approveNewWithP256(pub *ecdsa.PublicKey, op *core.OperatorApproval, approval []byte) *core.Error {
	if aerr := la.auth.ApproveWithOperatorP256(pub, op, approval); aerr != nil {
		return aerr
	}
	newSize, jerr := appendCLIOp(la.opsPath, "approve", approval)
	if jerr != nil {
		return jerr
	}
	la.opsSize = newSize
	return nil
}

func (la *launchAuthority) approveNewWithWebAuthn(pub *ecdsa.PublicKey, op *core.OperatorApproval, authData, clientData, sig, approval []byte) *core.Error {
	if aerr := la.auth.ApproveWithOperatorWebAuthn(pub, op, authData, clientData, sig, approval); aerr != nil {
		return aerr
	}
	newSize, jerr := appendCLIOp(la.opsPath, "approve", approval)
	if jerr != nil {
		return jerr
	}
	la.opsSize = newSize
	return nil
}

func ensureSeed32(path string) ([32]byte, *core.Error) {
	var seed [32]byte
	if err := rejectSymlink(path, "key file"); err != nil {
		return seed, err
	}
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
	if err := rejectSymlink(path, "key file"); err != nil {
		return seed, false, err
	}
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
	railDir := filepath.Join(baseDir, ".rail")
	if err := os.MkdirAll(railDir, 0o700); err != nil {
		return nil, errOf("IO_ERROR", "cannot create .rail directory")
	}
	logKeyPath := filepath.Join(railDir, "log.key")
	logPriv, _, kerr := ensureHexKey(logKeyPath)
	if kerr != nil {
		return nil, kerr
	}
	walPath := filepath.Join(railDir, "cli.wal")
	wal, _, werr := core.OpenWAL(walPath, core.WALOptions{})
	if werr != nil {
		return nil, werr
	}
	cleanupWal := true
	defer func() {
		if cleanupWal {
			_ = wal.Close()
		}
	}()
	records, _, rerr := wal.ReadRecords()
	if rerr != nil {
		return nil, rerr
	}
	opsPath := filepath.Join(railDir, "cli.ops")
	ops, opsSize, oerr := loadCLIOps(opsPath)
	if oerr != nil {
		return nil, oerr
	}
	sink := &cliReplaySink{wal: wal, records: records}
	rl, lerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: sink, LogSigner: logPriv, Suite: core.DefaultSuitePolicy(),
		CheckpointEntries: 1 << 30, MaxBytes: 64 << 20,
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
	var opPub ed25519.PublicKey
	workspaceID := ""
	if cfg != nil {
		workspaceID = strings.TrimSpace(cfg.WorkspaceID)
		if cfg.OperatorApprovalPubkey != "" {
			var perr *core.Error
			opPub, perr = parseOperatorApprovalPubkey(cfg.OperatorApprovalPubkey)
			if perr != nil {
				return nil, perr
			}
			if workspaceID == "" {
				return nil, errOf(core.ErrInvalidArgument, "workspace_id required with operator_approval_pubkey")
			}
		}
	}
	auth, auerr := core.NewMutationAuthority(core.AuthorityConfig{
		Tick: core.FuncTick(func() uint64 { return launchTick }), Log: rl, Approvers: approvers,
		MaxIdempotency: 4096, MaxEscrows: 4096,
		WorkspaceID: workspaceID, OperatorApprovalPubkey: opPub,
	})
	if auerr != nil {
		return nil, auerr
	}
	if err := auth.ApplyPolicy(policyBytes, launchTick); err != nil {
		return nil, err
	}
	seed, hasMldsa, serr := loadSeed32(filepath.Join(railDir, "mldsa.key"))
	if serr != nil {
		return nil, serr
	}
	la := &launchAuthority{
		auth: auth, log: rl, wal: wal, sink: sink, logPriv: logPriv,
		mldsaSeed: seed, hasMldsa: hasMldsa, approvers: approvers,
		opsPath: opsPath, opsSize: opsSize,
		seenIdem: map[[16]byte]uint8{}, usedEscrows: map[[16]byte]bool{},
		holdSeq: map[[16]byte]uint64{}, nextSeq: 1,
	}
	for _, op := range ops {
		switch op.kind {
		case "submit":
			view, vcode := core.ParseEnvelope(op.data)
			if vcode != core.ReasonOK {
				return nil, errOf("CLI_STATE_CORRUPT", "replay envelope malformed")
			}
			resp, serr := auth.Submit(op.data)
			if serr != nil {
				return nil, errOf("CLI_STATE_CORRUPT", "replay submit failed: "+serr.Code)
			}
			la.recordSeen(op.data, resp)
			if resp.Decision() != core.DecisionDeny && view.Sequence >= la.nextSeq {
				la.nextSeq = view.Sequence + 1
			}
		case "approve":
			if aerr := auth.Approve(op.data); aerr != nil {
				return nil, errOf("CLI_STATE_CORRUPT", "replay approve failed: "+aerr.Code)
			}
		}
		if sink.mismatch {
			return nil, errOf("CLI_STATE_CORRUPT", "receipt WAL does not match operation journal")
		}
	}
	if sink.next != len(records) {
		return nil, errOf("CLI_STATE_CORRUPT", "receipt WAL has entries without journal operations")
	}
	sink.live = true
	cleanupWal = false
	return la, nil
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
	if runtime.GOOS == "windows" {
		// Double quotes are honored by PowerShell and cmd.exe; single quotes
		// are literal characters in cmd.exe.
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellDisplayPath(path string) string {
	if path == "" {
		return ""
	}
	if cwd, err := os.Getwd(); err == nil {
		if rel, rerr := filepath.Rel(cwd, path); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

func verifyCommand(receiptFile, entryFile, pubFile, mldsaPubFile string) string {
	cmd := fmt.Sprintf("rail verify receipt --receipt %s --entry %s --pub-file %s",
		shellQuote(receiptFile), shellQuote(entryFile), shellQuote(pubFile))
	if mldsaPubFile != "" {
		cmd += " --mldsa-pub-file " + shellQuote(mldsaPubFile)
	}
	cmd += " --pretty"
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
	logPubFile := filepath.Join(dir, "log.pub")
	if err := writeFileAtomic(entryFile, entryRaw, 0o600); err != nil {
		return out, errOf("IO_ERROR", "cannot write receipt entry")
	}
	if err := writeFileAtomic(receiptFile, receiptBytes, 0o600); err != nil {
		return out, errOf("IO_ERROR", "cannot write receipt")
	}
	if err := writeFileAtomic(logPubFile, []byte(pubHex+"\n"), 0o644); err != nil {
		return out, errOf("IO_ERROR", "cannot write log public key")
	}
	out = receiptArtifacts{
		Dir: dir, ReceiptFile: receiptFile, EntryFile: entryFile, PubHex: pubHex,
		MLDSAPubHex: mldsaPubHex, MLDSAPubFile: mldsaPubFile,
		VerifyCommand: verifyCommand(receiptFile, entryFile, logPubFile, mldsaPubFile),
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
