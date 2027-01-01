// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"rail/core"
	"rail/core/transport"
)

const (
	serveDefaultAddr     = "127.0.0.1:8787"
	serveMCPPath         = "/mcp"
	serveDiscoveryPath   = "/.well-known/agent-plugin.json"
	serveTrustPath       = "/.well-known/rail-trust-bundle.json"
	serveProofPrefix     = "/rail/proof/"
	serveReceiptPrefix   = "/.well-known/rail-receipt/"
	serveIPCDelegatePath = "/rail/ipc/delegate"
	serveHealthPath      = "/healthz"
	serveReadyPath       = "/readyz"
	serveMetricsPath     = "/metrics"
	serveReadHeaderLimit = 5 * time.Second
	serveReadLimit       = 60 * time.Second
	serveWriteLimit      = 120 * time.Second
	serveIdleLimit       = 60 * time.Second
	serveMaxHeaderBytes  = 64 << 10
	serveShutdownLimit   = 30 * time.Second
)

// serveTickSource is the logical tick source used by serve runtimes. Tests may
// inject a deterministic clock; production uses the monotonic boot clock.
var serveTickSource core.TickSource = core.BootClock{}

type serveClearingProof struct {
	receipt     []byte
	statement   *core.ClearingStatement
	attestation *core.AttestationResult
}

type serveReceiptEntry struct {
	receipt []byte
	expires time.Time
}

// serveRuntime owns the long-lived resources behind `rail serve`.
type serveRuntime struct {
	cfg              *workspaceConfig
	baseDir          string
	custodian        *core.Custodian
	wal              *core.WAL
	log              *core.ReceiptLog
	pipeline         *core.EgressPipeline
	mcp              *core.MCPGateway
	proxy            *core.ProxyHandler
	tools            []serveToolConfig
	workloadID       [16]byte
	secretID         [16]byte
	measurement      [32]byte
	attestKey        ed25519.PrivateKey
	verifier         *core.AttestationVerifier
	policyHash       [32]byte
	policyBytes      []byte
	logPriv          ed25519.PrivateKey
	mldsaSigner      *mldsa65.PrivateKey
	mldsaPub         []byte
	credentialHeader string
	escrowApprover   ed25519.PublicKey
	escrowRequired   bool
	closed           bool
	auth             *core.MutationAuthority
	authMu           sync.Mutex
	seq              atomic.Uint64
	clock            core.TickSource
	stopRenew        chan struct{}
	closeOnce        sync.Once
	renewWG          sync.WaitGroup
	ticketPath       string
	delegationPath   string
	controlPath      string
	webhook          *webhookDispatcher
	metrics          *metricsRegistry
	stopWorker       chan struct{}
	workerWG         sync.WaitGroup
	seenMu           sync.Mutex
	seenVetoes       map[string]bool
	seenLeases       map[string]bool
	seenReleased     map[string]bool

	proofMu      sync.Mutex
	clearing     map[uint64]serveClearingProof
	receiptIndex map[[32]byte]serveReceiptEntry
	evidence     map[[32]byte][]byte

	trustMu   sync.Mutex
	trustRaw  []byte
	trustETag string
}

func (rt *serveRuntime) Close() {
	if rt == nil {
		return
	}
	rt.closeOnce.Do(func() {
		rt.closed = true
		if rt.stopWorker != nil {
			close(rt.stopWorker)
			rt.workerWG.Wait()
		}
		if rt.webhook != nil {
			rt.webhook.Close()
		}
		if rt.stopRenew != nil {
			close(rt.stopRenew)
			rt.renewWG.Wait()
		}
		if rt.pipeline != nil {
			rt.pipeline.Close()
		}
		if rt.wal != nil {
			_ = rt.wal.Close()
		}
		if rt.custodian != nil {
			_ = rt.custodian.Close()
		}
	})
}

// authorityHealthy reports whether the authority can currently authorize a
// mutation. A lapsed or regressed lease makes /healthz return non-200.
func (rt *serveRuntime) authorityHealthy() *core.Error {
	if rt == nil || rt.auth == nil {
		return nil
	}
	clock := rt.clock
	if clock == nil {
		clock = core.BootClock{}
	}
	return rt.auth.CheckLease(clock.NowTick())
}

// renewLeaseOnce renews the authority lease before expiry, or recovers a
// lapsed lease after a clock jump without resetting authority state.
func (rt *serveRuntime) renewLeaseOnce() *core.Error {
	if rt == nil || rt.auth == nil {
		return nil
	}
	clock := rt.clock
	if clock == nil {
		clock = core.BootClock{}
	}
	now := clock.NowTick()
	if err := rt.auth.CheckLease(now); err != nil {
		if err.Code == core.ErrLeaseExpired {
			return rt.auth.RecoverLease(now)
		}
		return err
	}
	if err := rt.auth.RenewLease(now); err != nil {
		if err.Code == core.ErrLeaseRenewTooSoon {
			return nil
		}
		if err.Code == core.ErrLeaseExpired {
			return rt.auth.RecoverLease(now)
		}
		return err
	}
	return nil
}

// startLeaseRenewal launches the background authority lease maintainer. The
// interval is at least RenewMinInterval (2000 ticks) and at most one third of
// the configured lease_ttl so renewal always precedes expiry.
func (rt *serveRuntime) startLeaseRenewal() {
	if rt == nil || rt.auth == nil || rt.stopRenew != nil {
		return
	}
	ttl := uint64(core.DefaultLeaseTTL)
	if snap := rt.auth.Snapshot(); snap != nil && snap.LeaseTTL > 0 {
		ttl = snap.LeaseTTL
	}
	intervalMs := ttl / 3
	if intervalMs < core.RenewMinInterval {
		intervalMs = core.RenewMinInterval
	}
	rt.stopRenew = make(chan struct{})
	rt.renewWG.Add(1)
	go func() {
		defer rt.renewWG.Done()
		ticker := time.NewTicker(time.Duration(intervalMs) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-rt.stopRenew:
				return
			case <-ticker.C:
				_ = rt.renewLeaseOnce()
			}
		}
	}()
}

// nextSequence returns a strictly increasing per-workload envelope sequence
// for MutationAuthority submissions on the MCP and proxy paths.
func (rt *serveRuntime) nextSequence() uint64 {
	return rt.seq.Add(1)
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
	res, verr := rt.verifier.Verify(ev, nowTick)
	if verr != nil {
		return nil, verr
	}
	// Retain the evidence keyed by result digest for offline proof bundles
	// (bounded; newest wins).
	rt.proofMu.Lock()
	if rt.evidence == nil {
		rt.evidence = map[[32]byte][]byte{}
	}
	if len(rt.evidence) >= 128 {
		for k := range rt.evidence {
			delete(rt.evidence, k)
			break
		}
	}
	cp := make([]byte, len(ev))
	copy(cp, ev)
	rt.evidence[res.ResultDigest] = cp
	rt.proofMu.Unlock()
	return res, nil
}

// recordClearing retains the clearing receipt and attestation metadata for
// proof export (bounded to 256 most recent sequences).
func (rt *serveRuntime) recordClearing(seq uint64, receipt []byte, stmt *core.ClearingStatement, att *core.AttestationResult) {
	if stmt == nil {
		return
	}
	rt.proofMu.Lock()
	defer rt.proofMu.Unlock()
	if rt.clearing == nil {
		rt.clearing = map[uint64]serveClearingProof{}
	}
	if len(rt.clearing) >= 256 {
		var oldest uint64
		first := true
		for k := range rt.clearing {
			if first || k < oldest {
				oldest = k
				first = false
			}
		}
		delete(rt.clearing, oldest)
	}
	cpReceipt := make([]byte, len(receipt))
	copy(cpReceipt, receipt)
	cpStmt := *stmt
	var cpAtt *core.AttestationResult
	if att != nil {
		a := *att
		cpAtt = &a
	}
	rt.clearing[seq] = serveClearingProof{receipt: cpReceipt, statement: &cpStmt, attestation: cpAtt}
	if rt.receiptIndex == nil {
		rt.receiptIndex = map[[32]byte]serveReceiptEntry{}
	}
	now := time.Now()
	for id, ent := range rt.receiptIndex {
		if !now.Before(ent.expires) {
			delete(rt.receiptIndex, id)
		}
	}
	if len(rt.receiptIndex) >= 256 {
		var oldestID [32]byte
		oldest := time.Time{}
		for id, ent := range rt.receiptIndex {
			if oldest.IsZero() || ent.expires.Before(oldest) {
				oldest = ent.expires
				oldestID = id
			}
		}
		delete(rt.receiptIndex, oldestID)
	}
	cpRef := make([]byte, len(cpReceipt))
	copy(cpRef, cpReceipt)
	rt.receiptIndex[core.ClearingReceiptID(cpRef)] = serveReceiptEntry{receipt: cpRef, expires: now.Add(5 * time.Minute)}
}

// trustBundle builds and caches the signed public trust bundle.
func (rt *serveRuntime) trustBundle() ([]byte, string, *core.Error) {
	rt.trustMu.Lock()
	defer rt.trustMu.Unlock()
	if rt.trustRaw != nil {
		return append([]byte(nil), rt.trustRaw...), rt.trustETag, nil
	}
	epochs := rt.log.Epochs()
	levels := []string{"software"}
	measurements := []string{hex.EncodeToString(rt.measurement[:])}
	var approvers []string
	if len(rt.escrowApprover) == ed25519.PublicKeySize {
		approvers = append(approvers, hex.EncodeToString(rt.escrowApprover))
	}
	now := core.BootTick()
	in := core.TrustBundleInput{
		Issuer:           "rail-gateway",
		LogPublicKey:     rt.log.LogPublicKey(),
		MLDSA65PublicKey: rt.mldsaPub,
		PolicyHash:       rt.policyHash,
		CredentialHeader: rt.credentialHeader,
		WitnessEpochs:    epochs,
		Attestation:      core.TrustBundleAttestation{Levels: levels, Measurements: measurements},
		Escrow:           core.TrustBundleEscrow{Required: rt.escrowRequired, Approvers: approvers},
		UpdatedTick:      now,
		NextUpdateTick:   now + 60000,
	}
	_, raw, berr := core.BuildTrustBundle(in, rt.logPriv, rt.mldsaSigner)
	if berr != nil {
		return nil, "", berr
	}
	digest := core.TrustBundleDigest(raw)
	rt.trustRaw = append([]byte(nil), raw...)
	rt.trustETag = `"sha256:` + hex.EncodeToString(digest[:]) + `"`
	return raw, rt.trustETag, nil
}

// exportProof builds a self-contained clearing proof bundle for one committed
// receipt sequence.
func (rt *serveRuntime) exportProof(seq uint64) ([]byte, *core.Error) {
	rt.proofMu.Lock()
	rec, ok := rt.clearing[seq]
	var att *core.AttestationResult
	var evidence []byte
	if ok {
		if rec.attestation != nil {
			a := *rec.attestation
			att = &a
			evidence = rt.evidence[a.ResultDigest]
			evidence = append([]byte(nil), evidence...)
		}
	}
	rt.proofMu.Unlock()
	if !ok {
		return nil, serveErr(core.ErrReceiptUnavailable, "clearing receipt not retained")
	}
	entry, eerr := rt.log.Entry(seq)
	if eerr != nil {
		return nil, eerr
	}
	if _, cerr := rt.log.Checkpoint(core.BootTick()); cerr != nil {
		return nil, cerr
	}
	body, bundle, lerr := rt.log.LastCheckpoint()
	if lerr != nil {
		return nil, lerr
	}
	dec, derr := core.DecodeCheckpointBody(body)
	if derr != nil {
		return nil, derr
	}
	proof, perr := rt.log.InclusionProof(seq)
	if perr != nil {
		return nil, perr
	}
	if proof.TreeSize != dec.TreeSize {
		return nil, serveErr(core.ErrCheckpointInvalid, "log advanced during proof export")
	}
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	var inclusion []byte
	var ierr *core.Error
	if rt.mldsaSigner != nil {
		inclusion, ierr = core.BuildHybridInclusionReceipt(entry, proof.TreeSize, proof.LeafIndex, path, rt.logPriv, rt.mldsaSigner)
	} else {
		inclusion, ierr = core.BuildInclusionReceipt(entry, proof.TreeSize, proof.LeafIndex, path, core.EmitAlg, rt.logPriv)
	}
	if ierr != nil {
		return nil, ierr
	}
	trustRaw, _, terr := rt.trustBundle()
	if terr != nil {
		return nil, terr
	}
	attPub := rt.attestKey.Public().(ed25519.PublicKey)
	input := core.ProofBundleInput{
		TrustBundleRaw: trustRaw, PolicyBytes: rt.policyBytes, Entry: entry,
		InclusionReceipt: inclusion, ClearingReceipt: rec.receipt,
		CheckpointBody: body, CheckpointBundle: bundle,
		Attestation: att, AttestationEvidence: evidence,
		AttestationPublicKey: attPub, AttestationProvider: "software-ed25519",
		AllowPrivateHosts: rt.cfg != nil && rt.cfg.AllowPrivateHosts,
	}
	return core.BuildProofBundle(input)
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
func servePolicySnapshot(p *core.CompiledPolicy, raw []byte, tick uint64) (*core.Snapshot, []byte, *core.Error) {
	if p == nil {
		return nil, nil, serveErr(core.ErrInvalidArgument, "serve requires a policy")
	}
	if p.V2 != nil {
		return core.NewSnapshot(p, tick), append([]byte(nil), raw...), nil
	}
	rules := make([]core.PolicyRule2, p.RuleCount)
	for i := 0; i < p.RuleCount; i++ {
		rules[i] = core.PolicyRule2{PolicyRule: p.Rules[i]}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ResourceID < rules[j].ResourceID })
	raw, berr := core.BuildPolicy2(p.PolicyEpoch, p.AuthorityEpoch, p.MinPolicyEpoch, p.LeaseTTL, p.MaxEscrowTicks, p.DefaultAllowedOps, rules)
	if berr != nil {
		return nil, nil, berr
	}
	p2, perr := core.ParsePolicy2(raw)
	if perr != nil {
		return nil, nil, perr
	}
	cp := &core.CompiledPolicy{
		PolicyEpoch: p2.PolicyEpoch, AuthorityEpoch: p2.AuthorityEpoch, MinPolicyEpoch: p2.MinPolicyEpoch,
		LeaseTTL: p2.LeaseTTL, MaxEscrowTicks: p2.MaxEscrowTicks, DefaultAllowedOps: p2.DefaultAllowedOps,
		RuleCount: p2.RuleCount, V2: p2, Hash: p2.Hash,
	}
	return core.NewSnapshot(cp, tick), append([]byte(nil), raw...), nil
}

func loadServeWitnesses(baseDir string, cfg *workspaceConfig) ([]ed25519.PrivateKey, []ed25519.PublicKey, int, *core.Error) {
	files := cfg.ServeWitnessKeyFiles
	if len(files) == 0 {
		files = []string{".rail/witness-1.key", ".rail/witness-2.key", ".rail/witness-3.key"}
	}
	if len(files) < 2 || len(files) > 3 {
		return nil, nil, 0, serveErr(core.ErrInvalidArgument, "serve requires two or three witness key files")
	}
	privs := make([]ed25519.PrivateKey, 0, len(files))
	pubs := make([]ed25519.PublicKey, 0, len(files))
	for _, f := range files {
		priv, pub, kerr := ensureHexKey(resolvePath(baseDir, f))
		if kerr != nil {
			return nil, nil, 0, kerr
		}
		privs = append(privs, priv)
		pubs = append(pubs, pub)
	}
	quorum := cfg.ServeWitnessQuorum
	if quorum == 0 {
		quorum = 2
	}
	if quorum < 2 || quorum > len(pubs) {
		return nil, nil, 0, serveErr(core.ErrInvalidArgument, "serve witness quorum")
	}
	return privs, pubs, quorum, nil
}

func loadServeEscrowApprover(baseDir string, cfg *workspaceConfig) (ed25519.PublicKey, *core.Error) {
	path := ""
	if strings.TrimSpace(cfg.ServeEscrowApproverPub) != "" {
		path = resolvePath(baseDir, cfg.ServeEscrowApproverPub)
	} else if strings.TrimSpace(cfg.ApproverPubFile) != "" {
		path = resolvePath(baseDir, cfg.ApproverPubFile)
	} else {
		candidate := filepath.Join(baseDir, ".rail", "approver.pub")
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
		}
	}
	if path == "" {
		return nil, nil
	}
	data, err := readLimited(path, 256)
	if err != nil {
		return nil, err
	}
	raw, herr := parseHex(strings.TrimSpace(string(data)), ed25519.PublicKeySize)
	if herr != nil {
		return nil, serveErr(core.ErrInvalidArgument, "serve escrow approver public key")
	}
	return ed25519.PublicKey(raw), nil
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
	tickSource := serveTickSource
	if tickSource == nil {
		tickSource = core.BootClock{}
	}
	tick := tickSource.NowTick()
	policyPath := resolvePath(baseDir, cfg.Policy)
	p, rawPolicyBytes, diags, perr := loadCompiledPolicy(policyPath)
	if perr != nil {
		return nil, perr
	}
	if len(diags) > 0 {
		return nil, serveErr(core.ErrInvalidArgument, "policy diagnostics: "+formatDiagnostic(policyPath, diags[0]))
	}
	snap, policyBytes, serr := servePolicySnapshot(p, rawPolicyBytes, tick)
	if serr != nil {
		return nil, serr
	}
	if snap.LeaseTTL < core.RenewMinInterval {
		return nil, serveErr(core.ErrInvalidArgument, "serve policy lease_ttl below 2000 ticks")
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
	cust, cerr := core.NewCustodian(core.CustodianConfig{
		RequireHardwareAttestation: cfg.RequireHardwareAttestation,
		AllowPrivateHosts:          cfg.AllowPrivateHosts,
	})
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
	witnessPrivs, witnessPubs, witnessQuorum, werr := loadServeWitnesses(baseDir, cfg)
	if werr != nil {
		return nil, werr
	}
	mldsaSeed, hasMldsa, mldsaErr := loadSeed32(filepath.Join(baseDir, ".rail", "mldsa.key"))
	if mldsaErr != nil {
		return nil, mldsaErr
	}
	var mldsaSigner *mldsa65.PrivateKey
	var mldsaPub []byte
	if hasMldsa {
		mldsaSigner = core.MLDSA65KeyFromSeed(mldsaSeed)
		mldsaPub = core.MLDSA65PublicFromSeed(mldsaSeed)
	}
	receiptLog, rlerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: &core.MemorySink{}, LogSigner: logPriv, Suite: core.DefaultSuitePolicy(),
		WitnessSigners: witnessPrivs, WitnessPubs: witnessPubs, WitnessQuorum: witnessQuorum,
		AllowLocalWitnesses: true, MLDSASigner: mldsaSigner,
	})
	if rlerr != nil {
		return nil, rlerr
	}
	escrowApprover, eaErr := loadServeEscrowApprover(baseDir, cfg)
	if eaErr != nil {
		return nil, eaErr
	}
	credentialHeader := strings.ToLower(strings.TrimSpace(cfg.HeaderName))
	if credentialHeader == "" {
		credentialHeader = core.ClearingCredentialHeader
	}
	escrowRequired := false
	for _, t := range cfg.ServeTools {
		if core.PolicyRequiresEscrow(snap, t.ResourceID) {
			escrowRequired = true
			break
		}
	}
	pipeline, _, pipeErr := core.OpenEgressPipeline(core.EgressPipelineConfig{
		Log: receiptLog, WAL: wal, Injector: cust, Sender: sender, StreamSender: streamSender, Tick: tickSource,
		AllowPrivateHosts: cfg.AllowPrivateHosts,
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

	// In-memory authority enforces policy amount, cumulative spend, escrow
	// threshold, and rate limits on every MCP and proxy mutation. Egress
	// receipts remain durable in serve.wal; authority state is per process.
	authLog, alerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: &core.MemorySink{}, LogSigner: logPriv, Suite: core.DefaultSuitePolicy(),
		CheckpointEntries: 1 << 30, MaxBytes: 64 << 20,
	})
	if alerr != nil {
		return nil, alerr
	}
	approvers := map[[16]byte]ed25519.PublicKey{}
	if len(escrowApprover) == ed25519.PublicKeySize {
		var aid [16]byte
		if rawID, idErr := parseHex(strings.TrimSpace(cfg.ApproverID), 16); idErr == nil {
			copy(aid[:], rawID)
		}
		approvers[aid] = escrowApprover
	}
	var rtRef *serveRuntime
	auth, auerr := core.NewMutationAuthority(core.AuthorityConfig{
		Tick: tickSource, Log: authLog, Approvers: approvers,
		MaxIdempotency: 4096, MaxEscrows: 4096,
		StatePath: filepath.Join(receiptsDir, "serve-auth.state"),
		OnCircuitTripped: func(scope [16]byte, resourceID uint64, calls, spend uint64) {
			if rtRef != nil {
				rtRef.onCircuitTripped(scope, resourceID, calls, spend)
			}
		},
	})
	if auerr != nil {
		return nil, auerr
	}
	if aerr := auth.ApplyPolicy(policyBytes, tick); aerr != nil {
		return nil, aerr
	}

	var webhookSecret []byte
	if strings.TrimSpace(cfg.WebhookSecretFile) != "" {
		var werr *core.Error
		webhookSecret, werr = loadWebhookSecret(resolvePath(baseDir, cfg.WebhookSecretFile))
		if werr != nil {
			return nil, werr
		}
	}
	webhookSigner, wsErr := loadWebhookSigner(resolvePath(baseDir, cfg.WebhookSigningKeyFile))
	if wsErr != nil {
		return nil, wsErr
	}
	var webhookDisp *webhookDispatcher
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		var dwErr *core.Error
		webhookDisp, dwErr = newWebhookDispatcher(cfg.WebhookURL, webhookSecret, webhookSigner)
		if dwErr != nil {
			return nil, dwErr
		}
	}
	rt := &serveRuntime{
		cfg: cfg, baseDir: baseDir, custodian: cust, wal: wal, log: receiptLog, pipeline: pipeline,
		tools: cfg.ServeTools, workloadID: workload, secretID: secretID, measurement: measurement,
		attestKey: attestPriv, verifier: verifier, policyHash: snap.PolicyHash,
		policyBytes: policyBytes, logPriv: logPriv,
		mldsaSigner: mldsaSigner, mldsaPub: mldsaPub, credentialHeader: credentialHeader,
		escrowApprover: escrowApprover, escrowRequired: escrowRequired, auth: auth,
		clock:    tickSource,
		clearing: map[uint64]serveClearingProof{}, evidence: map[[32]byte][]byte{},
		ticketPath:     filepath.Join(baseDir, ".rail", "escrow-tickets.json"),
		delegationPath: filepath.Join(baseDir, ".rail", "delegations.json"),
		controlPath:    filepath.Join(baseDir, ".rail", "circuit-control.json"),
		webhook:        webhookDisp,
		metrics:        newMetricsRegistry(),
		seenVetoes:     map[string]bool{}, seenLeases: map[string]bool{}, seenReleased: map[string]bool{},
	}
	rtRef = rt
	if snap := auth.Snapshot(); snap != nil {
		var maxSeq uint64
		for i := 0; i < snap.WorkloadCount; i++ {
			if snap.Workloads[i].WorkloadID == workload && snap.Workloads[i].LastSequence > maxSeq {
				maxSeq = snap.Workloads[i].LastSequence
			}
		}
		rt.seq.Store(maxSeq)
	}
	approvals := loadApprovalsConfig(baseDir, cfg)
	OnEscrowRequired := func(t core.EscrowTicket) {
		rt.webhook.Enqueue(WebhookEventEscrowRequired, map[string]any{
			"escrow_id": t.EscrowID, "request_digest": t.RequestDigest,
			"release_at_unix_ms": t.ReleaseAtUnixMs, "status": t.Status,
		})
		if strings.TrimSpace(approvals.WebhookURL) != "" || approvals.DesktopNotify || cfg.DesktopNotify {
			var hash [32]byte
			if raw, derr := hex.DecodeString(strings.TrimSpace(t.RequestDigest)); derr == nil && len(raw) == 32 {
				copy(hash[:], raw)
			}
			if ch, cerr := newApprovalChallenge(cfg.WorkspaceID, t.EscrowID, hash, time.Now()); cerr == nil {
				ev := approvalWebhookEvent{
					Event: WebhookEventEscrowRequired, WorkspaceID: cfg.WorkspaceID, EscrowID: t.EscrowID,
					RequestHash: ch.RequestHash, ResourceID: t.ResourceID, AmountMinor: t.AmountMinor,
					ExpiresAt: ch.ExpiresAt, ApproveURI: ch.URI(), Timestamp: time.Now().Unix(),
				}
				asyncApprovalWebhook(baseDir, cfg, approvals, ev, cfg.AllowLocalWebhook)
				if approvals.DesktopNotify || cfg.DesktopNotify {
					dispatchDesktopNotify(notifyGOOS, "Rail escrow approval required", approvalWebhookMessage(&ev))
				}
			}
		}
	}
	agentCfg := core.AgentEgressConfig{
		Pipeline: pipeline, Custodian: cust, AttestationSource: rt.attest,
		WorkloadID: workload, FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		Tick: tickSource, Policy: snap,
		CredentialHeader: credentialHeader, EscrowApprover: escrowApprover,
		OnClearing: rt.recordClearing, AllowPrivateHosts: cfg.AllowPrivateHosts,
		CompactReceiptPointers: cfg.CompactReceiptPointers,
		Authority:              auth, NextSequence: rt.nextSequence, AuthorityMu: &rt.authMu,
		EscrowTicketPath:     rt.ticketPath,
		ScrubResponseSecrets: cfg.ScrubResponseSecrets,
		CanaryTokens:         cfg.CanaryTokens,
		OnEgressGuardBlocked: func(resourceID uint64, detail string) {
			rt.webhook.Enqueue(WebhookEventEgressGuardBlocked, map[string]any{
				"resource_id": resourceID, "detail": detail, "reason": core.ErrEgressGuardBlocked,
			})
		},
		OnDecision: func(decision uint8, reason core.ReasonCode, latency time.Duration) {
			rt.observeDecision(decision, reason, latency)
		},
		OnEscrowRequired: OnEscrowRequired,
		OnDeny: func(resourceID uint64, code string) {
			if code == core.ErrEscrowPending || code == core.ErrVelocityTripped {
				return
			}
			rt.webhook.Enqueue(WebhookEventDeny, map[string]any{
				"resource_id": resourceID, "error": code,
			})
		},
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
		if t.AmountField != "" && t.Amount != nil {
			return nil, serveErr(core.ErrInvalidArgument, "serve tool amount and amount_field are mutually exclusive")
		}
		if t.Amount != nil && *t.Amount < 0 {
			return nil, serveErr(core.ErrInvalidArgument, "serve tool amount must be non-negative")
		}
		bindings = append(bindings, core.MCPToolBinding{
			Name: t.Name, ResourceID: t.ResourceID, Host: t.Host, Port: t.Port,
			Method: em, Path: t.Path, SecretID: secretID, IdempotencyClass: class, ArgumentsSchema: schema,
			AmountField: t.AmountField, Amount: t.Amount,
		})
	}
	gateway, gerr := core.NewMCPGateway(core.MCPGatewayConfig{
		Agent: agentCfg, Tools: bindings, AllowPrivateHosts: cfg.AllowPrivateHosts,
	})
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
		AllowPrivateHosts: cfg.AllowPrivateHosts, DefaultAmountMinor: cfg.DefaultAmountMinor,
	})
	if perr2 != nil {
		return nil, perr2
	}
	rt.mcp = gateway
	rt.proxy = proxy
	rt.startLeaseRenewal()
	rt.startBackgroundWorker()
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
	trustDigest := ""
	if raw, _, terr := rt.trustBundle(); terr == nil {
		d := core.TrustBundleDigest(raw)
		trustDigest = hex.EncodeToString(d[:])
	}
	doc := map[string]any{
		"$schema":     "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
		"name":        "rail-gateway",
		"version":     "1.0.0",
		"description": "Rail mediated MCP gateway and egress proxy",
		"license":     "Apache-2.0",
		"author":      map[string]any{"name": "Rail Contributors"},
		"extensions": map[string]any{
			"org.rail": map[string]any{
				"mcp_endpoint":            base + serveMCPPath,
				"protocol_version":        core.MCPProtocolVersion,
				"proxy_url":               base,
				"tools":                   tools,
				"trust_bundle_url":        base + serveTrustPath,
				"trust_bundle_sha256":     trustDigest,
				"clearing_version":        1,
				"clearing_receipt_header": core.ClearingHeaderReceipt,
				"content_digest_header":   core.ClearingHeaderContentDigest,
				"escrow_approval_header":  core.ClearingHeaderApproval,
				"attestation_level":       "software",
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
	rt        *serveRuntime
	loop      *core.LoopDetector
}

func (h *serveHandler) checkLoop(w http.ResponseWriter, r *http.Request) bool {
	if h.loop == nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	host := r.Host
	path := "/"
	if r.URL != nil {
		if r.URL.Host != "" {
			host = r.URL.Host
		}
		if r.URL.Path != "" {
			path = r.URL.Path
		}
	}
	key := core.NewLoopKey(r.Method, host, path, body)
	if h.loop.Observe(time.Now(), key) {
		if h.rt != nil {
			bumpStat(h.rt.baseDir, "loop_blocks", 1)
		}
		writeServeError(w, http.StatusTooManyRequests, "LOOP_DETECTED")
		return true
	}
	return false
}

func writeServeError(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(map[string]string{"error": code})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h *serveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || (r.URL != nil && r.URL.Host != "") {
		if h.checkLoop(w, r) {
			return
		}
		h.proxy.ServeHTTP(w, r)
		return
	}
	path := "/"
	if r.URL != nil && r.URL.Path != "" {
		path = r.URL.Path
	}
	if strings.HasPrefix(path, serveProofPrefix) {
		h.handleProof(w, r, strings.TrimPrefix(path, serveProofPrefix))
		return
	}
	if strings.HasPrefix(path, serveReceiptPrefix) {
		h.handleReceipt(w, r, strings.TrimPrefix(path, serveReceiptPrefix))
		return
	}
	switch path {
	case serveTrustPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		if h.rt == nil {
			writeServeError(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		raw, etag, terr := h.rt.trustBundle()
		if terr != nil {
			writeServeError(w, http.StatusServiceUnavailable, terr.Code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=30")
		w.Header().Set("ETag", etag)
		if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(raw)
		}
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
	case serveReadyPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		if h.rt != nil {
			if herr := h.rt.readyError(); herr != nil {
				writeServeError(w, http.StatusServiceUnavailable, herr.Code)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"status":"ready"}` + "\n"))
		}
	case serveMetricsPath:
		h.rt.handleMetrics(w, r)
	case serveMCPPath:
		h.mcp.ServeHTTP(w, r)
	case serveIPCDelegatePath:
		if h.rt == nil {
			writeServeError(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		h.rt.handleDelegateIPC(w, r)
	default:
		writeServeError(w, http.StatusNotFound, "NOT_FOUND")
	}
}

func (h *serveHandler) handleReceipt(w http.ResponseWriter, r *http.Request, tail string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	if h.rt == nil {
		writeServeError(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	idHex := strings.Trim(tail, "/")
	if len(idHex) != 64 {
		writeServeError(w, http.StatusBadRequest, core.ErrReceiptRefInvalid)
		return
	}
	for i := 0; i < len(idHex); i++ {
		c := idHex[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			writeServeError(w, http.StatusBadRequest, core.ErrReceiptRefInvalid)
			return
		}
	}
	rawID, derr := hex.DecodeString(idHex)
	if derr != nil || len(rawID) != 32 {
		writeServeError(w, http.StatusBadRequest, core.ErrReceiptRefInvalid)
		return
	}
	var id [32]byte
	copy(id[:], rawID)
	h.rt.proofMu.Lock()
	ent, ok := h.rt.receiptIndex[id]
	if ok && !time.Now().Before(ent.expires) {
		delete(h.rt.receiptIndex, id)
		ok = false
	}
	var receipt []byte
	if ok {
		receipt = append([]byte(nil), ent.receipt...)
	}
	h.rt.proofMu.Unlock()
	if !ok {
		writeServeError(w, http.StatusNotFound, core.ErrReceiptUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(receipt)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(receipt)
	}
}

func (h *serveHandler) handleProof(w http.ResponseWriter, r *http.Request, tail string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeServeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	if h.rt == nil {
		writeServeError(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	seq, err := strconv.ParseUint(strings.Trim(tail, "/"), 10, 64)
	if err != nil || seq == 0 {
		writeServeError(w, http.StatusBadRequest, core.ErrInvalidArgument)
		return
	}
	raw, perr := h.rt.exportProof(seq)
	if perr != nil {
		status := http.StatusInternalServerError
		switch perr.Code {
		case core.ErrReceiptUnavailable:
			status = http.StatusNotFound
		case core.ErrCheckpointInvalid, core.ErrCheckpointNoQuorum, core.ErrReceiptTooLarge:
			status = http.StatusConflict
		case core.ErrInvalidArgument:
			status = http.StatusBadRequest
		}
		writeServeError(w, status, perr.Code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(raw)
	}
}

// serveStreamingSender adapts a synchronous EgressSender to the
// StreamingSender interface by buffering at most MaxStreamBodyBytes.
type serveStreamingSender struct{ s core.EgressSender }

func (w serveStreamingSender) Send(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error) {
	return w.s.Send(req)
}

func (w serveStreamingSender) SendStream(req core.UpstreamRequest, body io.Reader, bodyLen int64) (core.UpstreamResponse, *core.Error) {
	if body == nil || bodyLen <= 0 || bodyLen > core.MaxStreamBodyBytes {
		return core.UpstreamResponse{}, serveErr(core.ErrEgressRequestInvalid, "stream sender body length")
	}
	if ss, ok := w.s.(interface {
		SendStream(core.UpstreamRequest, io.Reader, int64) (core.UpstreamResponse, *core.Error)
	}); ok {
		return ss.SendStream(req, body, bodyLen)
	}
	var out core.UpstreamResponse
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
	workspaceFlag := fs.String("workspace", "", "workspace directory (resolves rail.workspace.json)")
	listenFlag := fs.String("listen", "", "listen address (overrides serve_addr)")
	allowPrivate := fs.Bool("allow-private-hosts", false, "allow loopback and private upstream hosts for local development")
	webhookURL := fs.String("webhook-url", "", "signed outbound webhook URL (SPEC-026)")
	webhookSecretFile := fs.String("webhook-secret-file", "", "file containing webhook HMAC secret (hex or text)")
	webhookSigningKeyFile := fs.String("webhook-signing-key-file", "", "file containing Ed25519 webhook signing seed (hex)")
	allowLocalWebhook := fs.Bool("allow-local-webhook", false, "allow loopback approval webhooks (local testing)")
	notifyFlag := fs.Bool("notify", false, "send native desktop notification on escrow hold")
	metricsAddrFlag := fs.String("metrics-addr", "", "optional separate listen address for OpenMetrics /metrics (SPEC-027)")
	jsonOut := fs.Bool("json", false, "emit JSON startup diagnostics")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "USAGE: serve [--workspace D] [--config F] [--listen ADDR] [--allow-private-hosts] [--webhook-url URL] [--webhook-secret-file F] [--webhook-signing-key-file F] [--metrics-addr ADDR] [--json]")
		return exitUsage
	}
	workspaceDir := strings.TrimSpace(*workspaceFlag)
	if workspaceDir != "" && strings.TrimSpace(*cfgPath) != "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --workspace and --config are mutually exclusive")
		return exitUsage
	}
	configPath := strings.TrimSpace(*cfgPath)
	if configPath == "" && workspaceDir != "" {
		configPath = filepath.Join(workspaceDir, "rail.workspace.json")
	}
	if configPath == "" {
		if _, err := os.Stat("rail.workspace.json"); err == nil {
			configPath = "rail.workspace.json"
		}
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "USAGE: serve [--workspace D] [--config F] [--listen ADDR] [--allow-private-hosts] [--webhook-url URL] [--webhook-secret-file F] [--webhook-signing-key-file F] [--metrics-addr ADDR] [--json]")
		return exitUsage
	}
	cfg, cerr := loadWorkspaceConfig(configPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	baseDir := filepath.Dir(configPath)
	if *allowPrivate {
		cfg.AllowPrivateHosts = true
	}
	if *allowLocalWebhook {
		cfg.AllowLocalWebhook = true
	}
	if *notifyFlag {
		cfg.DesktopNotify = true
	}
	if strings.TrimSpace(*webhookURL) != "" {
		cfg.WebhookURL = *webhookURL
	}
	if strings.TrimSpace(*webhookSecretFile) != "" {
		cfg.WebhookSecretFile = *webhookSecretFile
	}
	if strings.TrimSpace(*webhookSigningKeyFile) != "" {
		cfg.WebhookSigningKeyFile = *webhookSigningKeyFile
	}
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
	ports := []uint16{443}
	if cfg.AllowPrivateHosts {
		seenPort := map[uint16]bool{443: true}
		for _, t := range cfg.ServeTools {
			p := t.Port
			if p == 0 {
				p = 443
			}
			if !seenPort[p] {
				seenPort[p] = true
				ports = append(ports, p)
			}
		}
	}
	sender, terr := transport.New(transport.Config{
		RootCAs: roots, AllowPrivateHosts: cfg.AllowPrivateHosts, AllowPorts: ports,
	})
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
	meta := loadPolicyMeta(baseDir, cfg)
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
	var metricsSrv *http.Server
	if strings.TrimSpace(*metricsAddrFlag) != "" {
		mln, merr := net.Listen("tcp", strings.TrimSpace(*metricsAddrFlag))
		if merr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: metrics listen failed")
			return exitUsage
		}
		mux := http.NewServeMux()
		mux.HandleFunc(serveMetricsPath, rt.handleMetrics)
		mux.HandleFunc(serveHealthPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
		})
		metricsSrv = &http.Server{
			Handler: mux, ReadHeaderTimeout: serveReadHeaderLimit,
			ReadTimeout: serveReadLimit, WriteTimeout: serveWriteLimit, IdleTimeout: serveIdleLimit,
		}
		go func() { _ = metricsSrv.Serve(mln) }()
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
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(shutdownCtx)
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
