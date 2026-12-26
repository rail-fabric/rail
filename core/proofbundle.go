// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

// SPEC-009 self-contained clearing proof bundles.
//
// A proof bundle packages every artifact an enterprise, auditor, or
// cyber-insurer needs to verify one clearing action offline: the signed trust
// bundle, the policy bytes, the receipt entry, the hybrid inclusion receipt,
// the witness checkpoint, the request-bound clearing receipt, attestation
// metadata/evidence, and optional escrow approval bytes.
const (
	ProofBundleVersion  = 1
	ProofBundleMaxBytes = 32 * 1024 * 1024
)

type ProofAttestation struct {
	Level          uint8  `json:"level"`
	Measurement    string `json:"measurement"`
	Nonce          string `json:"nonce"`
	VerifiedTick   uint64 `json:"verified_tick"`
	ExpiresTick    uint64 `json:"expires_tick"`
	EvidenceDigest string `json:"evidence_digest"`
	ResultDigest   string `json:"result_digest"`
	Evidence       string `json:"evidence,omitempty"`
	PublicKey      string `json:"public_key,omitempty"`
	Provider       string `json:"provider,omitempty"`
}

type ProofBundle struct {
	Version          int               `json:"version"`
	TrustBundle      json.RawMessage   `json:"trust_bundle"`
	Policy           string            `json:"policy"`
	Entry            string            `json:"entry"`
	InclusionReceipt string            `json:"inclusion_receipt"`
	ClearingReceipt  string            `json:"clearing_receipt"`
	CheckpointBody   string            `json:"checkpoint_body"`
	CheckpointBundle string            `json:"checkpoint_bundle"`
	Attestation      *ProofAttestation `json:"attestation,omitempty"`
	EscrowApproval   string            `json:"escrow_approval,omitempty"`
	// AllowPrivateHosts records that this development proof bundle was
	// exported by a rail serve instance started with --allow-private-hosts.
	AllowPrivateHosts bool `json:"allow_private_hosts,omitempty"`
}

// ProofBundleInput carries the raw artifacts used to build a proof bundle.
type ProofBundleInput struct {
	TrustBundleRaw       []byte
	PolicyBytes          []byte
	Entry                []byte
	InclusionReceipt     []byte
	ClearingReceipt      []byte
	CheckpointBody       []byte
	CheckpointBundle     []byte
	Attestation          *AttestationResult
	AttestationEvidence  []byte
	AttestationPublicKey ed25519.PublicKey
	AttestationProvider  string
	EscrowApproval       []byte
	AllowPrivateHosts    bool
}

// BuildProofBundle validates the artifact sizes and encodes a canonical JSON
// proof bundle. Cryptographic verification is performed by VerifyProofBundle.
func BuildProofBundle(in ProofBundleInput) ([]byte, *Error) {
	if len(in.TrustBundleRaw) == 0 || len(in.PolicyBytes) == 0 || len(in.Entry) == 0 ||
		len(in.InclusionReceipt) == 0 || len(in.ClearingReceipt) == 0 ||
		len(in.CheckpointBody) == 0 || len(in.CheckpointBundle) == 0 {
		return nil, errCode(ErrInvalidArgument, "proof bundle missing artifact")
	}
	if len(in.Entry) > ReceiptEntryMaxBytes || len(in.InclusionReceipt) > ReceiptHardCapBytes ||
		len(in.ClearingReceipt) > ClearingReceiptMaxBytes || len(in.CheckpointBody) > MaxCheckpointBodySize ||
		len(in.CheckpointBundle) > ReceiptHardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "proof bundle artifact too large")
	}
	if len(in.PolicyBytes) > Policy2HardCapBytes {
		return nil, errCode(ErrReceiptTooLarge, "proof bundle policy too large")
	}
	pb := &ProofBundle{
		Version:           ProofBundleVersion,
		TrustBundle:       json.RawMessage(bytes.TrimSpace(in.TrustBundleRaw)),
		Policy:            hex.EncodeToString(in.PolicyBytes),
		Entry:             hex.EncodeToString(in.Entry),
		InclusionReceipt:  hex.EncodeToString(in.InclusionReceipt),
		ClearingReceipt:   hex.EncodeToString(in.ClearingReceipt),
		CheckpointBody:    hex.EncodeToString(in.CheckpointBody),
		CheckpointBundle:  hex.EncodeToString(in.CheckpointBundle),
		AllowPrivateHosts: in.AllowPrivateHosts,
	}
	if len(in.EscrowApproval) > 0 {
		if len(in.EscrowApproval) != ApprovalSize {
			return nil, errCode(ErrEscrowInvalid, "proof bundle approval size")
		}
		pb.EscrowApproval = hex.EncodeToString(in.EscrowApproval)
	}
	if in.Attestation != nil {
		a := in.Attestation
		pb.Attestation = &ProofAttestation{
			Level:          uint8(a.Level),
			Measurement:    hex.EncodeToString(a.Measurement[:]),
			Nonce:          hex.EncodeToString(a.Nonce[:]),
			VerifiedTick:   a.VerifiedTick,
			ExpiresTick:    a.ExpiresTick,
			EvidenceDigest: hex.EncodeToString(a.EvidenceDigest[:]),
			ResultDigest:   hex.EncodeToString(a.ResultDigest[:]),
		}
		if len(in.AttestationEvidence) > 0 {
			pb.Attestation.Evidence = hex.EncodeToString(in.AttestationEvidence)
		}
		if len(in.AttestationPublicKey) > 0 {
			pb.Attestation.PublicKey = hex.EncodeToString(in.AttestationPublicKey)
		}
		pb.Attestation.Provider = in.AttestationProvider
	}
	raw, err := json.MarshalIndent(pb, "", "  ")
	if err != nil {
		return nil, errCode(ErrInvalidArgument, "proof bundle encode")
	}
	raw = append(raw, '\n')
	if len(raw) > ProofBundleMaxBytes {
		return nil, errCode(ErrReceiptTooLarge, "proof bundle too large")
	}
	return raw, nil
}

// ProofBundleVerifyOptions pins optional trust roots for verification.
type ProofBundleVerifyOptions struct {
	PinnedLogPub    ed25519.PublicKey
	PinnedMLDSAPub  []byte
	RequireHardware bool
	// AllowPrivateHosts permits loopback/private host statements that were
	// recorded in a development bundle exported with allow_private_hosts.
	AllowPrivateHosts bool
}

// ProofBundleResult summarizes a verified proof bundle.
type ProofBundleResult struct {
	Verified         bool   `json:"verified"`
	Sequence         uint64 `json:"sequence"`
	Root             string `json:"root"`
	PolicyHash       string `json:"policy_hash"`
	ResourceID       uint64 `json:"resource_id"`
	Method           uint8  `json:"method"`
	Path             string `json:"path"`
	ContentDigest    string `json:"content_digest"`
	WitnessEpoch     uint64 `json:"witness_epoch"`
	WitnessQuorum    int    `json:"witness_quorum"`
	AttestationLevel uint8  `json:"attestation_level"`
	EscrowApproved   bool   `json:"escrow_approved"`
	EscrowRequired   bool   `json:"escrow_required"`
}

func decodeProofHex(s string, maxBytes int, detail string) ([]byte, *Error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s)%2 != 0 || len(s)/2 > maxBytes {
		return nil, errCode(ErrReceiptMalformed, detail)
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, errCode(ErrReceiptMalformed, detail)
	}
	return raw, nil
}

func inclusionReceiptMeta(receipt []byte) (treeSize, leafIndex uint64, hybrid bool, err *Error) {
	if len(receipt) == 0 || len(receipt) > ReceiptHardCapBytes {
		return 0, 0, false, errCode(ErrReceiptMalformed, "inclusion receipt length")
	}
	d := &cborDecoder{b: receipt}
	if tagErr := d.Tag(HybridReceiptTag); tagErr == nil {
		edRaw, _, herr := decodeHybridReceipt(receipt)
		if herr != nil {
			return 0, 0, false, herr
		}
		pr, derr := decodeReceipt(edRaw, DefaultSuitePolicy())
		if derr != nil {
			return 0, 0, false, derr
		}
		if pr.ProofType != VDPInclusion || pr.Inclusion.TreeSize == 0 {
			return 0, 0, false, errCode(ErrReceiptMalformed, "inclusion proof missing")
		}
		return pr.Inclusion.TreeSize, pr.Inclusion.LeafIndex, true, nil
	}
	pr, derr := decodeReceipt(receipt, DefaultSuitePolicy())
	if derr != nil {
		return 0, 0, false, derr
	}
	if pr.ProofType != VDPInclusion || pr.Inclusion.TreeSize == 0 {
		return 0, 0, false, errCode(ErrReceiptMalformed, "inclusion proof missing")
	}
	return pr.Inclusion.TreeSize, pr.Inclusion.LeafIndex, false, nil
}

func verifyProofPolicy(policyBytes []byte, entryHash [32]byte, stmt *ClearingStatement) (bool, *Error) {
	var p *CompiledPolicy
	if len(policyBytes) >= 8 && string(policyBytes[:8]) == "RAILPOL2" {
		p2, err := ParsePolicy2(policyBytes)
		if err != nil {
			return false, err
		}
		p = &CompiledPolicy{V2: p2, Hash: p2.Hash, RuleCount: p2.RuleCount, PolicyEpoch: p2.PolicyEpoch, AuthorityEpoch: p2.AuthorityEpoch, MinPolicyEpoch: p2.MinPolicyEpoch, LeaseTTL: p2.LeaseTTL, MaxEscrowTicks: p2.MaxEscrowTicks, DefaultAllowedOps: p2.DefaultAllowedOps}
	} else {
		p1, err := ParsePolicy(policyBytes)
		if err != nil {
			return false, err
		}
		p = p1
	}
	if p.Hash != entryHash || p.Hash != stmt.PolicyHash {
		return false, errCode(ErrPolicyHashMismatch, "proof bundle policy hash mismatch")
	}
	snap := NewSnapshot(p, 1)
	rule, _, _, ok := snap.lookupRule(stmt.ResourceID)
	if !ok {
		return false, errCode(ErrCapabilityDenied, "proof bundle policy resource not allowed")
	}
	opBit := uint16(0x0002) // read
	if stmt.Method != EgressMethodGET {
		opBit = 0x0001 // authorize_mutation
	}
	if rule.AllowedOps&opBit == 0 || snap.DefaultAllowedOps&opBit == 0 {
		return false, errCode(ErrCapabilityDenied, "proof bundle policy op not allowed")
	}
	if code := CheckRuleConstraints(snap, stmt.ResourceID, stmt.Method, stmt.Path, int(stmt.BodyLen)); code != ReasonOK {
		return false, errCode(ErrCapabilityDenied, "proof bundle policy constraint denied")
	}
	return PolicyRequiresEscrow(snap, stmt.ResourceID), nil
}

// VerifyProofBundle verifies every binding in a self-contained proof bundle
// offline. It requires a witness checkpoint whose tree size and root match the
// inclusion receipt and whose cosignatures meet the trust-bundle epoch quorum.
func VerifyProofBundle(raw []byte, opts ProofBundleVerifyOptions) (*ProofBundleResult, *Error) {
	if len(raw) == 0 || len(raw) > ProofBundleMaxBytes {
		return nil, errCode(ErrReceiptTooLarge, "proof bundle length")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pb ProofBundle
	if err := dec.Decode(&pb); err != nil {
		return nil, errCode(ErrReceiptMalformed, "proof bundle JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errCode(ErrReceiptMalformed, "proof bundle trailing data")
	}
	if pb.Version != ProofBundleVersion {
		return nil, errCode(ErrMalformed, "proof bundle version")
	}
	if len(pb.TrustBundle) == 0 || len(pb.TrustBundle) > TrustBundleMaxBytes {
		return nil, errCode(ErrReceiptMalformed, "proof bundle trust bundle")
	}
	trust, terr := VerifyTrustBundle(pb.TrustBundle, opts.PinnedLogPub, opts.PinnedMLDSAPub, DefaultSuitePolicy())
	if terr != nil {
		return nil, terr
	}
	ks, kerr := trust.Keys()
	if kerr != nil {
		return nil, kerr
	}
	policyBytes, perr := decodeProofHex(pb.Policy, Policy2HardCapBytes, "proof bundle policy")
	if perr != nil {
		return nil, perr
	}
	entryRaw, eerr := decodeProofHex(pb.Entry, ReceiptEntryMaxBytes, "proof bundle entry")
	if eerr != nil {
		return nil, eerr
	}
	incRaw, ierr := decodeProofHex(pb.InclusionReceipt, ReceiptHardCapBytes, "proof bundle inclusion receipt")
	if ierr != nil {
		return nil, ierr
	}
	clrRaw, cerr := decodeProofHex(pb.ClearingReceipt, ClearingReceiptMaxBytes, "proof bundle clearing receipt")
	if cerr != nil {
		return nil, cerr
	}
	cpBody, cberr := decodeProofHex(pb.CheckpointBody, MaxCheckpointBodySize, "proof bundle checkpoint body")
	if cberr != nil {
		return nil, cberr
	}
	cpBundle, cbunerr := decodeProofHex(pb.CheckpointBundle, ReceiptHardCapBytes, "proof bundle checkpoint bundle")
	if cbunerr != nil {
		return nil, cbunerr
	}
	suite := DefaultSuitePolicy()
	if ks.MLDSAPub != nil {
		suite.RequireHybrid = true
	}
	// Private/loopback host statements require both an explicit verifier
	// opt-in and the bundle's recorded development flag.
	stmt, _, verr := VerifyClearingReceiptWithMode(clrRaw, ks.LogPub, ks.MLDSAPub, suite, true)
	if verr != nil {
		return nil, verr
	}
	if validateEgressHostWithMode(stmt.Host, false) != nil {
		if !pb.AllowPrivateHosts {
			return nil, errCode(ErrEgressHostDenied, "proof bundle private host flag missing")
		}
		if !opts.AllowPrivateHosts {
			return nil, errCode(ErrEgressHostDenied, "proof bundle requires --allow-private-hosts")
		}
	}
	if stmt.CredentialHeader != ks.Credential {
		return nil, errCode(ErrClearingDenied, "proof bundle credential header mismatch")
	}
	entry, derr := DecodeReceiptEntry(entryRaw)
	if derr != nil {
		return nil, derr
	}
	if entry.ActionDigest != stmt.ActionDigest || entry.IdempotencyKey != stmt.IdempotencyKey ||
		entry.FencingToken != stmt.FencingToken || entry.PolicyHash != stmt.PolicyHash ||
		entry.AuthorityEpoch != stmt.AuthorityEpoch {
		return nil, errCode(ErrReceiptRoot, "proof bundle entry/statement binding mismatch")
	}
	if ks.PolicyHash != entry.PolicyHash || ks.PolicyHash != stmt.PolicyHash {
		return nil, errCode(ErrPolicyHashMismatch, "proof bundle trust policy hash mismatch")
	}
	var root [32]byte
	if ks.MLDSAPub != nil {
		root, verr = VerifyHybridInclusionReceipt(incRaw, entryRaw, ks.LogPub, ks.MLDSAPub, suite)
	} else {
		root, verr = VerifyInclusionReceipt(incRaw, entryRaw, ks.LogPub, suite)
	}
	if verr != nil {
		return nil, verr
	}
	treeSize, leafIndex, _, merr := inclusionReceiptMeta(incRaw)
	if merr != nil {
		return nil, merr
	}
	if leafIndex+1 != entry.Sequence || treeSize < entry.Sequence {
		return nil, errCode(ErrReceiptRoot, "proof bundle inclusion index mismatch")
	}
	body, bderr := DecodeCheckpointBody(cpBody)
	if bderr != nil {
		return nil, bderr
	}
	if body.TreeSize != treeSize || body.RootHash != root {
		return nil, errCode(ErrCheckpointInvalid, "proof bundle checkpoint does not match inclusion")
	}
	epoch := body.Epoch
	if epoch == 0 {
		epoch = 1
	}
	params, ok := ks.Epochs[epoch]
	if !ok {
		return nil, errCode(ErrCheckpointInvalid, "proof bundle unknown witness epoch")
	}
	if verr := VerifyCheckpointBundleQuorum(cpBundle, cpBody, ks.LogPub, params.WitnessPubs, params.Quorum, suite); verr != nil {
		return nil, verr
	}
	escrowRequired, polErr := verifyProofPolicy(policyBytes, entry.PolicyHash, stmt)
	if polErr != nil {
		return nil, polErr
	}
	// Attestation binding.
	level := stmt.AttestationLevel
	if opts.RequireHardware && level < uint8(AttestationLevelHardware) {
		return nil, errCode(ErrAttestationRequired, "proof bundle hardware attestation required")
	}
	if len(ks.AttestationLevels) > 0 && !ks.AttestationLevels[level] {
		return nil, errCode(ErrAttestationRequired, "proof bundle attestation level not trusted")
	}
	if len(ks.Measurements) > 0 {
		found := false
		for _, m := range ks.Measurements {
			if m == stmt.AttestationMeasurement {
				found = true
				break
			}
		}
		if !found {
			return nil, errCode(ErrAttestationInvalid, "proof bundle measurement not trusted")
		}
	}
	if pb.Attestation != nil {
		a := pb.Attestation
		if a.Level != level || a.Measurement != hex.EncodeToString(stmt.AttestationMeasurement[:]) {
			return nil, errCode(ErrAttestationInvalid, "proof bundle attestation metadata mismatch")
		}
		nonce, nerr := decodeProofHex(a.Nonce, 16, "proof bundle attestation nonce")
		if nerr != nil || len(nonce) != 16 {
			return nil, errCode(ErrAttestationInvalid, "proof bundle attestation nonce")
		}
		ed, ederr := decodeProofHex(a.EvidenceDigest, 32, "proof bundle evidence digest")
		if ederr != nil || len(ed) != 32 {
			return nil, errCode(ErrAttestationInvalid, "proof bundle evidence digest")
		}
		rd, rderr := decodeProofHex(a.ResultDigest, 32, "proof bundle result digest")
		if rderr != nil || len(rd) != 32 {
			return nil, errCode(ErrAttestationInvalid, "proof bundle result digest")
		}
		var ar AttestationResult
		ar.WorkloadID = stmt.WorkloadID
		ar.Measurement = stmt.AttestationMeasurement
		copy(ar.Nonce[:], nonce)
		ar.VerifiedTick = a.VerifiedTick
		ar.ExpiresTick = a.ExpiresTick
		copy(ar.EvidenceDigest[:], ed)
		ar.Level = AttestationLevel(level)
		ar.ResultDigest = computeAttestationResultDigest(&ar)
		if ar.ResultDigest != stmt.AttestationResultDigest || !bytes.Equal(ar.ResultDigest[:], rd) {
			return nil, errCode(ErrAttestationInvalid, "proof bundle attestation result digest mismatch")
		}
		if a.Evidence != "" {
			ev, everr := decodeProofHex(a.Evidence, MaxHardwareEvidenceBytes, "proof bundle attestation evidence")
			if everr != nil {
				return nil, everr
			}
			sum := sha256.Sum256(ev)
			if !bytes.Equal(sum[:], ed) {
				return nil, errCode(ErrAttestationInvalid, "proof bundle evidence digest mismatch")
			}
			if level == uint8(AttestationLevelSoftwareDev) {
				if a.PublicKey == "" {
					return nil, errCode(ErrAttestationInvalid, "proof bundle attestation public key missing")
				}
				pub, pkerr := decodeProofHex(a.PublicKey, ed25519.PublicKeySize, "proof bundle attestation public key")
				if pkerr != nil || len(pub) != ed25519.PublicKeySize {
					return nil, errCode(ErrAttestationInvalid, "proof bundle attestation public key")
				}
				if serr := VerifyAttestationEvidenceSignature(ev, ed25519.PublicKey(pub)); serr != nil {
					return nil, serr
				}
				decoded, devErr := DecodeAttestationEvidence(ev)
				if devErr != nil {
					return nil, devErr
				}
				if decoded.WorkloadID != stmt.WorkloadID || decoded.Measurement != stmt.AttestationMeasurement ||
					decoded.Nonce != ar.Nonce || decoded.IssuedTick != ar.VerifiedTick || decoded.ExpiresTick != ar.ExpiresTick {
					return nil, errCode(ErrAttestationInvalid, "proof bundle evidence binding mismatch")
				}
			}
		} else if level == uint8(AttestationLevelSoftwareDev) {
			return nil, errCode(ErrAttestationInvalid, "proof bundle software attestation evidence missing")
		}
	} else if level == uint8(AttestationLevelSoftwareDev) {
		return nil, errCode(ErrAttestationInvalid, "proof bundle attestation block missing")
	}
	// Escrow approval binding.
	escrowApproved := false
	if pb.EscrowApproval != "" {
		apprRaw, aerr := decodeProofHex(pb.EscrowApproval, ApprovalSize, "proof bundle approval")
		if aerr != nil || len(apprRaw) != ApprovalSize {
			return nil, errCode(ErrEscrowInvalid, "proof bundle approval length")
		}
		if len(ks.EscrowApprovers) == 0 {
			return nil, errCode(ErrEscrowInvalid, "proof bundle no escrow approvers trusted")
		}
		var approved bool
		for _, pub := range ks.EscrowApprovers {
			a, verr := VerifyApproval(apprRaw, pub)
			if verr != nil {
				continue
			}
			if a.RequestDigest != stmt.RequestDigest || a.IdempotencyKey != stmt.IdempotencyKey ||
				a.FencingToken != stmt.FencingToken || a.PolicyEpoch != stmt.PolicyEpoch ||
				a.AuthorityEpoch != stmt.AuthorityEpoch {
				return nil, errCode(ErrApprovalInvalid, "proof bundle approval binding mismatch")
			}
			if ApprovalDigest(apprRaw) != stmt.EscrowApprovalDigest {
				return nil, errCode(ErrApprovalInvalid, "proof bundle approval digest mismatch")
			}
			approved = true
			break
		}
		if !approved {
			return nil, errCode(ErrApprovalInvalid, "proof bundle approval signature invalid")
		}
		escrowApproved = true
	} else if !isZero32(stmt.EscrowApprovalDigest) {
		return nil, errCode(ErrEscrowInvalid, "proof bundle approval missing")
	}
	if escrowRequired && !escrowApproved {
		return nil, errCode(ErrEscrowRequired, "proof bundle escrow approval required")
	}
	res := &ProofBundleResult{
		Verified: true, Sequence: entry.Sequence, Root: hex.EncodeToString(root[:]),
		PolicyHash: hex.EncodeToString(entry.PolicyHash[:]), ResourceID: stmt.ResourceID,
		Method: stmt.Method, Path: stmt.Path, ContentDigest: hex.EncodeToString(stmt.ContentDigest[:]),
		WitnessEpoch: epoch, WitnessQuorum: params.Quorum, AttestationLevel: level,
		EscrowApproved: escrowApproved, EscrowRequired: escrowRequired,
	}
	return res, nil
}
