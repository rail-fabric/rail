// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"rail/core"
	"rail/core/policyfile"
)

const initStarterTOML = `# Rail starter policy (SPEC-006). Edit and run ` + "`rail policy compile --file rail.toml`" + `.
# Every key below is validated; unknown or duplicate keys are rejected.
policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
# Lease lifetime and maximum escrow hold in logical milliseconds.
lease_ttl = 5000
max_escrow_ticks = 900000
# Global op mask; each rule is ANDed with this list. There is no implicit allow.
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
# Resource 1 is the starter resource used by ` + "`rail exec`" + ` launch authorization.
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
# Amounts are in minor currency units (for example cents).
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 100
# Amounts at or above this threshold are held in escrow until ` + "`rail approve`" + `.
escrow_threshold_minor = 500
require_escrow = false
label = "starter"
`

// wrapStarterTOML is the zero-config policy written by `rail wrap` when a
// workspace has no rail.toml yet. It adds conservative runaway-loop
// circuit-breaker defaults (60 requests/minute) and an escrow threshold.
const wrapStarterTOML = `# Rail zero-config wrap policy (SPEC-043). Edit and run ` + "`rail policy compile --file rail.toml`" + `.
policy_epoch = 1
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
# max_requests_per_minute = 60 expressed as a sliding-window velocity cap.
rate_limit = 60
max_calls_per_window = 60
window_ms = 60000
escrow_threshold_minor = 500
require_escrow = false
label = "wrap-zero-config"
`

const codingStarterTOML = initStarterTOML + `
[autonomous]
preset = "coding"
baseline = true
loop_threshold = 15
loop_window_seconds = 10

[receipts]
max_local_mb = 250
retain_days = 14
`

type initOutput struct {
	Initialized            bool     `json:"initialized"`
	Dir                    string   `json:"dir"`
	Files                  []string `json:"files"`
	PolicyHash             string   `json:"policy_hash"`
	WorkloadID             string   `json:"workload_id"`
	OperatorApprovalPubkey string   `json:"operator_approval_pubkey,omitempty"`
	Next                   []string `json:"next"`
}

func nonZeroID(sum [32]byte) [16]byte {
	var id [16]byte
	copy(id[:], sum[:16])
	if isZero16(id) {
		id[0] = 1
	}
	return id
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "workspace directory")
	workspace := fs.String("workspace", "", "workspace directory (alias for --dir)")
	force := fs.Bool("force", false, "overwrite starter files (keys are preserved)")
	approvalKey := fs.String("approval-key", "", "operator approval private key path (default: RAIL_APPROVAL_KEY or ~/.rail-operator/approval.key)")
	preset := fs.String("preset", "", "policy preset (coding)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	dirSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "dir" {
			dirSet = true
		}
	})
	if dirSet && strings.TrimSpace(*workspace) != "" {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --dir and --workspace are mutually exclusive")
		return exitUsage
	}
	if strings.TrimSpace(*workspace) != "" {
		*dir = *workspace
	}
	base := *dir
	if base == "" {
		base = "."
	}
	starter := initStarterTOML
	switch strings.ToLower(strings.TrimSpace(*preset)) {
	case "":
	case "coding":
		starter = codingStarterTOML
	default:
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --preset must be coding")
		return exitUsage
	}
	out, code := initWorkspace(base, *force, *approvalKey, starter, *jsonOut)
	if code != exitOK {
		return code
	}
	if *jsonOut {
		emitJSON(out)
		return exitOK
	}
	fmt.Printf("initialized Rail workspace in %s\n", sanitizeTerminal(out.Dir))
	for _, f := range out.Files {
		fmt.Printf("  created %s\n", sanitizeTerminal(f))
	}
	fmt.Printf("  policy_hash %s\n", out.PolicyHash)
	fmt.Printf("  workload_id %s\n", out.WorkloadID)
	fmt.Printf("  operator_approval_pubkey %s\n", out.OperatorApprovalPubkey)
	fmt.Println("next:")
	for _, n := range out.Next {
		fmt.Printf("  %s\n", sanitizeTerminal(n))
	}
	return exitOK
}

// initWorkspace creates or completes a Rail workspace without printing
// success output, so internal callers (rail wrap) can initialize silently.
func initWorkspace(base string, force bool, approvalKey, starterTOML string, jsonOut bool) (initOutput, int) {
	if starterTOML == "" {
		starterTOML = initStarterTOML
	}
	if fi, err := os.Stat(base); err == nil && !fi.IsDir() {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": target is not a directory")
		return initOutput{}, exitUsage
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot create workspace directory")
		return initOutput{}, exitUsage
	}
	// Refuse before any write when a target exists and --force is absent.
	existingTargets := []string{"rail.toml", "rail.workspace.json", "rail.secret", filepath.Join(".rail", "approver.key")}
	if !force {
		for _, rel := range existingTargets {
			if _, err := os.Stat(filepath.Join(base, rel)); err == nil {
				if jsonOut {
					emitJSON(map[string]any{"initialized": false, "error": "FILE_EXISTS: " + sanitizeTerminal(rel)})
				}
				fmt.Fprintln(os.Stderr, "FILE_EXISTS: "+sanitizeTerminal(rel)+" already exists (use --force to overwrite)")
				return initOutput{}, exitVerify
			}
		}
	}
	// Approver key: generate once and preserve across --force.
	approverKeyPath := filepath.Join(base, ".rail", "approver.key")
	approverPriv, approverPub, kerr := ensureHexKey(approverKeyPath)
	if kerr != nil {
		fmt.Fprintln(os.Stderr, kerr.Code+": "+kerr.Detail)
		return initOutput{}, exitUsage
	}
	_ = approverPriv
	var approverHash [32]byte
	{
		h := sha256.New()
		h.Write([]byte("RAIL-INIT-APPROVER-V1"))
		h.Write(approverPub)
		copy(approverHash[:], h.Sum(nil))
	}
	approverID := nonZeroID(approverHash)
	workloadID := nonZeroID(sha256.Sum256(append([]byte("RAIL-INIT-WORKLOAD-V1"), approverPub...)))
	// Development attestation key (SPEC-006 §10.2): software level only.
	attestKeyPath := filepath.Join(base, ".rail", "attest.key")
	_, attestPub, aerr := ensureHexKey(attestKeyPath)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, aerr.Code+": "+aerr.Detail)
		return initOutput{}, exitUsage
	}
	measurement := sha256.Sum256(attestPub)
	mldsaSeed, mserr := ensureSeed32(filepath.Join(base, ".rail", "mldsa.key"))
	if mserr != nil {
		fmt.Fprintln(os.Stderr, mserr.Code+": "+mserr.Detail)
		return initOutput{}, exitUsage
	}
	mldsaPub := core.MLDSA65PublicFromSeed(mldsaSeed)
	// Operator approval keypair (SPEC-042 R2): public key is pinned in
	// rail.workspace.json; private key stays outside the workspace .rail
	// directory with owner-only permissions.
	workspaceID := ""
	var prevCfg workspaceConfig
	if rawPrev, rerr := os.ReadFile(filepath.Join(base, "rail.workspace.json")); rerr == nil {
		if jerr := json.Unmarshal(rawPrev, &prevCfg); jerr == nil {
			workspaceID = strings.TrimSpace(prevCfg.WorkspaceID)
		}
	}
	if workspaceID == "" {
		var werr *core.Error
		workspaceID, werr = newWorkspaceID()
		if werr != nil {
			fmt.Fprintln(os.Stderr, werr.Code+": "+sanitizeTerminal(werr.Detail))
			return initOutput{}, exitUsage
		}
	}
	approvalKeyPath := resolveOperatorApprovalKeyPath(approvalKey)
	_, operatorPub, oerr := loadOperatorApprovalKey(approvalKeyPath, true)
	if oerr != nil {
		fmt.Fprintln(os.Stderr, oerr.Code+": "+sanitizeTerminal(oerr.Detail))
		return initOutput{}, exitUsage
	}
	operatorPubHex := hex.EncodeToString(operatorPub)
	cfg := workspaceConfig{
		Version:                 1,
		WorkspaceID:             workspaceID,
		WorkloadID:              hex.EncodeToString(workloadID[:]),
		OperatorApprovalPubkey:  operatorPubHex,
		Policy:                  "rail.toml",
		SecretFile:              "rail.secret",
		HeaderName:              "X-API-Key",
		Prefix:                  "Bearer ",
		Hosts:                   []string{"api.example.com"},
		VerifierPubHex:          hex.EncodeToString(attestPub),
		ReferenceMeasurementHex: hex.EncodeToString(measurement[:]),
		AttestKeyFile:           ".rail/attest.key",
		ReceiptsDir:             ".rail/receipts",
		PendingDir:              ".rail/pending",
		ApproverKeyFile:         ".rail/approver.key",
		ApproverPubFile:         ".rail/approver.pub",
		ApproverID:              hex.EncodeToString(approverID[:]),
		ResourceID:              1,
		AmountMinor:             0,
		ServeAddr:               "127.0.0.1:8787",
		ServeTools: []serveToolConfig{{
			Name: "echo", ResourceID: 1, Host: "api.example.com", Port: 443, Method: "POST", Path: "/v1/echo",
			Amount: int64Ptr(0),
		}},
	}
	cfgBytes, jerr := json.MarshalIndent(cfg, "", "  ")
	if jerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: workspace config encode failed")
		return initOutput{}, exitUsage
	}
	cfgBytes = append(cfgBytes, '\n')
	files := []string{}
	writeIf := func(rel string, data []byte, perm os.FileMode) bool {
		path := filepath.Join(base, rel)
		if !force {
			if _, err := os.Stat(path); err == nil {
				return true
			}
		}
		if err := writeFileAtomic(path, data, perm); err != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write "+sanitizeTerminal(rel))
			return false
		}
		files = append(files, filepath.ToSlash(rel))
		return true
	}
	if !writeIf("rail.toml", []byte(starterTOML), 0o644) {
		return initOutput{}, exitUsage
	}
	if !writeIf("rail.workspace.json", cfgBytes, 0o644) {
		return initOutput{}, exitUsage
	}
	secretPath := filepath.Join(base, "rail.secret")
	if _, err := os.Stat(secretPath); os.IsNotExist(err) {
		token := make([]byte, 32)
		if _, rerr := rand.Read(token); rerr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: random source unavailable")
			return initOutput{}, exitUsage
		}
		if !writeIf("rail.secret", []byte(hex.EncodeToString(token)+"\n"), 0o600) {
			return initOutput{}, exitUsage
		}
		for i := range token {
			token[i] = 0
		}
	} else {
		files = append(files, "rail.secret")
	}
	if !writeIf(filepath.Join(".rail", "approver.pub"), []byte(hex.EncodeToString(approverPub)+"\n"), 0o644) {
		return initOutput{}, exitUsage
	}
	if !writeIf(filepath.Join(".rail", "attest.pub"), []byte(hex.EncodeToString(attestPub)+"\n"), 0o644) {
		return initOutput{}, exitUsage
	}
	if !writeIf(filepath.Join(".rail", "mldsa.pub"), []byte(hex.EncodeToString(mldsaPub)+"\n"), 0o644) {
		return initOutput{}, exitUsage
	}
	if !writeIf(filepath.Join(".rail", ".gitignore"), []byte("*\n"), 0o644) {
		return initOutput{}, exitUsage
	}
	for _, d := range []string{filepath.Join(".rail", "receipts"), filepath.Join(".rail", "pending")} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot create workspace directory")
			return initOutput{}, exitUsage
		}
	}
	compiled := policyfile.CompileTOML([]byte(starterTOML))
	policyHash := ""
	if len(compiled.Diagnostics) == 0 {
		policyHash = hex.EncodeToString(compiled.PolicyHash[:])
	}
	execHint := "rail exec -- echo hello"
	escrowHint := "rail exec --amount 600 -- echo escrow-demo"
	if runtime.GOOS == "windows" {
		execHint = "rail exec -- cmd /c echo hello"
		escrowHint = "rail exec --amount 600 -- cmd /c echo escrow-demo"
	}
	next := []string{
		"rail policy check --file rail.toml",
		"rail serve --config rail.workspace.json --json",
		execHint,
		"rail verify receipt --receipt .rail/receipts/receipt.bin --entry .rail/receipts/entry.bin --pub-file .rail/receipts/log.pub --mldsa-pub-file .rail/receipts/mldsa.pub --pretty",
		escrowHint,
	}
	out := initOutput{
		Initialized: true, Dir: filepath.ToSlash(base), Files: files, PolicyHash: policyHash,
		WorkloadID: cfg.WorkloadID, OperatorApprovalPubkey: operatorPubHex, Next: next,
	}
	return out, exitOK
}

func int64Ptr(v int64) *int64 { return &v }
