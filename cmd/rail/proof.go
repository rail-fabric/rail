// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rail/core"
)

type trustBundleResult struct {
	Verified          bool     `json:"verified"`
	Error             string   `json:"error,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	LogPublicKey      string   `json:"log_public_key,omitempty"`
	MLDSA65PublicKey  string   `json:"mldsa65_public_key,omitempty"`
	PolicyHash        string   `json:"policy_hash,omitempty"`
	CredentialHeader  string   `json:"credential_header,omitempty"`
	WitnessEpochs     int      `json:"witness_epochs,omitempty"`
	EscrowRequired    bool     `json:"escrow_required"`
	AttestationLevels []string `json:"attestation_levels,omitempty"`
}

func verifyTrustBundle(args []string) int {
	fs := flag.NewFlagSet("verify trust-bundle", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bundlePath := fs.String("bundle", "", "trust bundle JSON file")
	pubHex := fs.String("pub", "", "pinned Ed25519 log public key hex")
	pubFile := fs.String("pub-file", "", "file containing pinned Ed25519 log public key hex")
	mldsaPubHex := fs.String("mldsa-pub", "", "pinned ML-DSA-65 public key hex (optional)")
	mldsaPubFile := fs.String("mldsa-pub-file", "", "file containing pinned ML-DSA-65 public key hex (optional)")
	allowEmbedded := fs.Bool("allow-embedded-keys", false, "development only: trust keys embedded in the bundle")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	pubVal, keyErr, keyCode := resolveKeyFlag("pub", "pub-file", *pubHex, *pubFile)
	if keyCode != exitOK {
		return failUsageKey(keyErr)
	}
	mlVal, mlErr, mlCode := resolveKeyFlag("mldsa-pub", "mldsa-pub-file", *mldsaPubHex, *mldsaPubFile)
	if mlCode != exitOK {
		return failUsageKey(mlErr)
	}
	fail := func(code, detail string) int {
		if *jsonOut {
			emitJSON(trustBundleResult{Verified: false, Error: code})
		} else {
			fmt.Fprintln(os.Stderr, code+": "+detail)
		}
		return exitVerify
	}
	if *bundlePath == "" {
		return fail(core.ErrInvalidArgument, "missing bundle")
	}
	if pubVal == "" && !*allowEmbedded {
		return fail(core.ErrInvalidArgument, "missing --pub/--pub-file (or explicit --allow-embedded-keys)")
	}
	var pubRaw []byte
	if pubVal != "" {
		var perr *core.Error
		pubRaw, perr = parseHex(pubVal, ed25519.PublicKeySize)
		if perr != nil {
			return fail(perr.Code, perr.Detail)
		}
	}
	var mlPub []byte
	if mlVal != "" {
		raw, merr := parseHex(mlVal, 1952)
		if merr != nil {
			return fail(merr.Code, merr.Detail)
		}
		mlPub = raw
	}
	raw, rerr := readLimited(*bundlePath, core.TrustBundleMaxBytes)
	if rerr != nil {
		return fail(rerr.Code, rerr.Detail)
	}
	b, verr := core.VerifyTrustBundle(raw, ed25519.PublicKey(pubRaw), mlPub, core.DefaultSuitePolicy())
	if verr != nil {
		return fail(verr.Code, verr.Detail)
	}
	res := trustBundleResult{
		Verified: true, Issuer: b.Issuer, LogPublicKey: b.LogPublicKey,
		MLDSA65PublicKey: b.MLDSA65PublicKey, PolicyHash: b.PolicyHash,
		CredentialHeader: b.CredentialHeader, WitnessEpochs: len(b.WitnessEpochs),
		EscrowRequired: b.Escrow.Required, AttestationLevels: b.Attestation.Levels,
	}
	if *jsonOut {
		emitJSON(res)
	} else {
		fmt.Printf("verified trust-bundle issuer=%s policy_hash=%s witness_epochs=%d\n", res.Issuer, res.PolicyHash, res.WitnessEpochs)
	}
	return exitOK
}

func verifyBundle(args []string) int {
	fs := flag.NewFlagSet("verify bundle", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bundlePath := fs.String("bundle", "", "clearing proof bundle JSON file")
	pubHex := fs.String("pub", "", "pinned Ed25519 log public key hex (required unless --allow-embedded-keys)")
	pubFile := fs.String("pub-file", "", "file containing pinned Ed25519 log public key hex")
	mldsaPubHex := fs.String("mldsa-pub", "", "pinned ML-DSA-65 public key hex (optional)")
	mldsaPubFile := fs.String("mldsa-pub-file", "", "file containing pinned ML-DSA-65 public key hex (optional)")
	requireHardware := fs.Bool("require-hardware", false, "require hardware-rooted attestation")
	allowEmbedded := fs.Bool("allow-embedded-keys", false, "development only: trust keys embedded in the bundle")
	allowPrivate := fs.Bool("allow-private-hosts", false, "allow loopback/private hosts recorded in a development bundle")
	jsonOut := fs.Bool("json", false, "emit JSON")
	pretty := fs.Bool("pretty", false, "human-friendly output")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	if *jsonOut && *pretty {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --json and --pretty are mutually exclusive")
		return exitUsage
	}
	pubVal, keyErr, keyCode := resolveKeyFlag("pub", "pub-file", *pubHex, *pubFile)
	if keyCode != exitOK {
		return failUsageKey(keyErr)
	}
	mlVal, mlErr, mlCode := resolveKeyFlag("mldsa-pub", "mldsa-pub-file", *mldsaPubHex, *mldsaPubFile)
	if mlCode != exitOK {
		return failUsageKey(mlErr)
	}
	fail := func(code, detail string) int {
		if *jsonOut {
			emitJSON(core.ProofBundleResult{Verified: false})
			fmt.Fprintln(os.Stderr, code+": "+detail)
		} else {
			fmt.Fprintln(os.Stderr, code+": "+detail)
		}
		return exitVerify
	}
	if *bundlePath == "" {
		return fail(core.ErrInvalidArgument, "missing bundle")
	}
	if pubVal == "" && !*allowEmbedded {
		return fail(core.ErrInvalidArgument, "missing --pub/--pub-file (or explicit --allow-embedded-keys)")
	}
	opts := core.ProofBundleVerifyOptions{RequireHardware: *requireHardware, AllowPrivateHosts: *allowPrivate}
	if pubVal != "" {
		raw, perr := parseHex(pubVal, ed25519.PublicKeySize)
		if perr != nil {
			return fail(perr.Code, perr.Detail)
		}
		opts.PinnedLogPub = ed25519.PublicKey(raw)
	}
	if mlVal != "" {
		raw, merr := parseHex(mlVal, 1952)
		if merr != nil {
			return fail(merr.Code, merr.Detail)
		}
		opts.PinnedMLDSAPub = raw
	}
	raw, rerr := readLimited(*bundlePath, core.ProofBundleMaxBytes)
	if rerr != nil {
		return fail(rerr.Code, rerr.Detail)
	}
	res, verr := core.VerifyProofBundle(raw, opts)
	if verr != nil {
		return fail(verr.Code, verr.Detail)
	}
	if *jsonOut {
		emitJSON(res)
	} else if *pretty {
		fmt.Printf("verified proof bundle\n  sequence: %d\n  root: %s\n  policy_hash: %s\n  resource_id: %d\n  method: %d\n  path: %s\n  content_digest: %s\n  witness_epoch: %d\n  witness_quorum: %d\n  attestation_level: %d\n  escrow_required: %v\n  escrow_approved: %v\n",
			res.Sequence, res.Root, res.PolicyHash, res.ResourceID, res.Method, res.Path, res.ContentDigest,
			res.WitnessEpoch, res.WitnessQuorum, res.AttestationLevel, res.EscrowRequired, res.EscrowApproved)
	} else {
		fmt.Printf("verified proof sequence=%d root=%s witness_quorum=%d attestation_level=%d\n", res.Sequence, res.Root, res.WitnessQuorum, res.AttestationLevel)
	}
	return exitOK
}

func runProof(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: proof export --url URL --sequence N --out F [--json]")
		return exitUsage
	}
	switch args[0] {
	case "export":
		return proofExport(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: proof export --url URL --sequence N --out F [--json]")
		return exitUsage
	}
}

func proofExport(args []string) int {
	fs := flag.NewFlagSet("proof export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	baseURL := fs.String("url", "", "rail serve base URL")
	seq := fs.Uint64("sequence", 0, "receipt sequence")
	outPath := fs.String("out", "", "output proof bundle path")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	fail := func(code, detail string) int {
		if *jsonOut {
			emitJSON(map[string]any{"exported": false, "error": code})
		} else {
			fmt.Fprintln(os.Stderr, code+": "+detail)
		}
		return exitVerify
	}
	if strings.TrimSpace(*baseURL) == "" || *seq == 0 || strings.TrimSpace(*outPath) == "" {
		return fail(core.ErrInvalidArgument, "missing url, sequence, or out")
	}
	u := strings.TrimRight(strings.TrimSpace(*baseURL), "/") + "/rail/proof/" + fmt.Sprintf("%d", *seq)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return fail("TRANSPORT_ERROR", "proof export request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail("PROOF_UNAVAILABLE", "serve returned status "+fmt.Sprintf("%d", resp.StatusCode))
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, core.ProofBundleMaxBytes+1))
	if rerr != nil || len(raw) == 0 || len(raw) > core.ProofBundleMaxBytes {
		return fail(core.ErrReceiptTooLarge, "proof bundle response bounds")
	}
	if werr := writeFileAtomic(*outPath, raw, 0o644); werr != nil {
		return fail("IO_ERROR", "cannot write proof bundle")
	}
	if *jsonOut {
		emitJSON(map[string]any{"exported": true, "file": filepath.ToSlash(*outPath), "sequence": *seq, "bytes": len(raw)})
	} else {
		fmt.Printf("exported proof bundle sequence=%d bytes=%d file=%s\n", *seq, len(raw), *outPath)
	}
	return exitOK
}
