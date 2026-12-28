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
	"sort"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// SPEC-009 public trust-bundle discovery.
//
// A trust bundle is a JSON document signed with the Rail log key (Ed25519 and
// optionally ML-DSA-65) over the canonical JSON of its payload (all fields
// except signature and mldsa_signature). It publishes the log keys, witness
// epoch key history, policy hash, attestation root policy, and escrow
// approvers so any downstream verifier or external auditor can verify
// receipts offline with no coupling to the live Rail node.
const (
	TrustBundleVersion       = 1
	TrustBundleMaxBytes      = 64 * 1024
	TrustBundleDomain        = "RAIL-TRUST-BUNDLE-V1"
	TrustBundleIssuerDefault = "rail-gateway"
)

type TrustBundleWitnessEpoch struct {
	Epoch             uint64   `json:"epoch"`
	Quorum            int      `json:"quorum"`
	ConfigHash        string   `json:"config_hash"`
	StartSequence     uint64   `json:"start_sequence"`
	WitnessPublicKeys []string `json:"witness_public_keys"`
}

type TrustBundleAttestation struct {
	Levels       []string `json:"levels"`
	Measurements []string `json:"measurements"`
	Providers    []string `json:"providers"`
}

type TrustBundleEscrow struct {
	Required  bool     `json:"required"`
	Approvers []string `json:"approvers"`
}

type TrustBundlePreviousKey struct {
	LogPublicKey     string `json:"log_public_key"`
	MLDSA65PublicKey string `json:"mldsa65_public_key,omitempty"`
	ValidUntilMs     uint64 `json:"valid_until_ms"`
}

type TrustBundle struct {
	Version          int                       `json:"version"`
	Issuer           string                    `json:"issuer"`
	LogPublicKey     string                    `json:"log_public_key"`
	MLDSA65PublicKey string                    `json:"mldsa65_public_key"`
	PolicyHash       string                    `json:"policy_hash"`
	CredentialHeader string                    `json:"credential_header"`
	WitnessEpochs    []TrustBundleWitnessEpoch `json:"witness_epochs"`
	Attestation      TrustBundleAttestation    `json:"attestation"`
	Escrow           TrustBundleEscrow         `json:"escrow"`
	UpdatedTick      uint64                    `json:"updated_tick"`
	NextUpdateTick   uint64                    `json:"next_update_tick"`
	PreviousKeys     []TrustBundlePreviousKey  `json:"previous_keys,omitempty"`
	RevokedKeyIDs    []string                  `json:"revoked_key_ids,omitempty"`
	Signature        string                    `json:"signature"`
	MLDSA65Signature string                    `json:"mldsa65_signature,omitempty"`
}

// TrustKeyID derives the stable key identifier for an Ed25519 log public key.
func TrustKeyID(logPub []byte) string {
	h := sha256.New()
	h.Write([]byte("RAIL-KEY-ID-V1"))
	h.Write(logPub)
	return hex.EncodeToString(h.Sum(nil))
}

// TrustBundleInput carries the fields required to build and sign a bundle.
type TrustBundleInput struct {
	Issuer           string
	LogPublicKey     ed25519.PublicKey
	MLDSA65PublicKey []byte
	PolicyHash       [32]byte
	CredentialHeader string
	WitnessEpochs    []WitnessEpoch
	Attestation      TrustBundleAttestation
	Escrow           TrustBundleEscrow
	UpdatedTick      uint64
	NextUpdateTick   uint64
	PreviousKeys     []TrustBundlePreviousKey
	RevokedKeyIDs    []string
}

func appendCanonicalJSON(b *bytes.Buffer, v any) {
	switch tv := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if tv {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		enc, _ := json.Marshal(tv)
		b.Write(enc)
	case int:
		b.WriteString(strconv.Itoa(tv))
	case int64:
		b.WriteString(strconv.FormatInt(tv, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(tv, 10))
	case json.Number:
		b.WriteString(string(tv))
	case []string:
		b.WriteByte('[')
		for i, item := range tv {
			if i > 0 {
				b.WriteByte(',')
			}
			appendCanonicalJSON(b, item)
		}
		b.WriteByte(']')
	case []any:
		b.WriteByte('[')
		for i, item := range tv {
			if i > 0 {
				b.WriteByte(',')
			}
			appendCanonicalJSON(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			appendCanonicalJSON(b, k)
			b.WriteByte(':')
			appendCanonicalJSON(b, tv[k])
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

func trustBundlePayload(b *TrustBundle) map[string]any {
	epochs := make([]any, 0, len(b.WitnessEpochs))
	for _, e := range b.WitnessEpochs {
		keys := make([]any, 0, len(e.WitnessPublicKeys))
		for _, k := range e.WitnessPublicKeys {
			keys = append(keys, k)
		}
		epochs = append(epochs, map[string]any{
			"epoch":               json.Number(strconv.FormatUint(e.Epoch, 10)),
			"quorum":              json.Number(strconv.Itoa(e.Quorum)),
			"config_hash":         e.ConfigHash,
			"start_sequence":      json.Number(strconv.FormatUint(e.StartSequence, 10)),
			"witness_public_keys": keys,
		})
	}
	levels := make([]any, 0, len(b.Attestation.Levels))
	for _, l := range b.Attestation.Levels {
		levels = append(levels, l)
	}
	measurements := make([]any, 0, len(b.Attestation.Measurements))
	for _, m := range b.Attestation.Measurements {
		measurements = append(measurements, m)
	}
	providers := make([]any, 0, len(b.Attestation.Providers))
	for _, p := range b.Attestation.Providers {
		providers = append(providers, p)
	}
	approvers := make([]any, 0, len(b.Escrow.Approvers))
	for _, a := range b.Escrow.Approvers {
		approvers = append(approvers, a)
	}
	payload := map[string]any{
		"version":            json.Number(strconv.Itoa(b.Version)),
		"issuer":             b.Issuer,
		"log_public_key":     b.LogPublicKey,
		"mldsa65_public_key": b.MLDSA65PublicKey,
		"policy_hash":        b.PolicyHash,
		"credential_header":  b.CredentialHeader,
		"witness_epochs":     epochs,
		"attestation": map[string]any{
			"levels":       levels,
			"measurements": measurements,
			"providers":    providers,
		},
		"escrow": map[string]any{
			"required":  b.Escrow.Required,
			"approvers": approvers,
		},
		"updated_tick":     json.Number(strconv.FormatUint(b.UpdatedTick, 10)),
		"next_update_tick": json.Number(strconv.FormatUint(b.NextUpdateTick, 10)),
	}
	if len(b.PreviousKeys) > 0 {
		prev := make([]any, 0, len(b.PreviousKeys))
		for _, pk := range b.PreviousKeys {
			m := map[string]any{
				"log_public_key": pk.LogPublicKey,
				"valid_until_ms": json.Number(strconv.FormatUint(pk.ValidUntilMs, 10)),
			}
			if pk.MLDSA65PublicKey != "" {
				m["mldsa65_public_key"] = pk.MLDSA65PublicKey
			}
			prev = append(prev, m)
		}
		payload["previous_keys"] = prev
	}
	if len(b.RevokedKeyIDs) > 0 {
		rev := make([]any, 0, len(b.RevokedKeyIDs))
		for _, id := range b.RevokedKeyIDs {
			rev = append(rev, id)
		}
		payload["revoked_key_ids"] = rev
	}
	return payload
}

// TrustBundleSigningBytes returns the domain-separated canonical bytes signed
// by the log key.
func TrustBundleSigningBytes(b *TrustBundle) []byte {
	var buf bytes.Buffer
	buf.WriteString(TrustBundleDomain)
	appendCanonicalJSON(&buf, trustBundlePayload(b))
	return buf.Bytes()
}

// BuildTrustBundle constructs and signs a trust bundle.
func BuildTrustBundle(in TrustBundleInput, edSigner ed25519.PrivateKey, mldsaSigner *mldsa65.PrivateKey) (*TrustBundle, []byte, *Error) {
	if len(edSigner) != ed25519.PrivateKeySize || len(in.LogPublicKey) != ed25519.PublicKeySize {
		return nil, nil, errCode(ErrInvalidArgument, "trust bundle signer")
	}
	derived := edSigner.Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, in.LogPublicKey) {
		return nil, nil, errCode(ErrInvalidArgument, "trust bundle signer mismatch")
	}
	issuer := strings.TrimSpace(in.Issuer)
	if issuer == "" {
		issuer = TrustBundleIssuerDefault
	}
	cred := strings.ToLower(strings.TrimSpace(in.CredentialHeader))
	if cred == "" {
		cred = ClearingCredentialHeader
	}
	b := &TrustBundle{
		Version: TrustBundleVersion, Issuer: issuer,
		LogPublicKey:     hex.EncodeToString(in.LogPublicKey),
		PolicyHash:       hex.EncodeToString(in.PolicyHash[:]),
		CredentialHeader: cred,
		UpdatedTick:      in.UpdatedTick,
		NextUpdateTick:   in.NextUpdateTick,
		Attestation: TrustBundleAttestation{
			Levels:       nonNilStrings(in.Attestation.Levels),
			Measurements: nonNilStrings(in.Attestation.Measurements),
			Providers:    nonNilStrings(in.Attestation.Providers),
		},
		Escrow: TrustBundleEscrow{Required: in.Escrow.Required, Approvers: nonNilStrings(in.Escrow.Approvers)},
	}
	if len(in.MLDSA65PublicKey) > 0 {
		if len(in.MLDSA65PublicKey) != mldsa65.PublicKeySize {
			return nil, nil, errCode(ErrInvalidArgument, "trust bundle mldsa key size")
		}
		b.MLDSA65PublicKey = hex.EncodeToString(in.MLDSA65PublicKey)
	}
	if mldsaSigner != nil && b.MLDSA65PublicKey == "" {
		return nil, nil, errCode(ErrInvalidArgument, "trust bundle mldsa signer without public key")
	}
	for _, e := range in.WitnessEpochs {
		keys := make([]string, 0, len(e.WitnessPubs))
		for _, p := range e.WitnessPubs {
			keys = append(keys, hex.EncodeToString(p))
		}
		b.WitnessEpochs = append(b.WitnessEpochs, TrustBundleWitnessEpoch{
			Epoch: e.Epoch, Quorum: e.Quorum,
			ConfigHash:        hex.EncodeToString(e.ConfigHash[:]),
			StartSequence:     e.StartSeq,
			WitnessPublicKeys: keys,
		})
	}
	if len(in.PreviousKeys) > 0 {
		b.PreviousKeys = append([]TrustBundlePreviousKey(nil), in.PreviousKeys...)
	}
	if len(in.RevokedKeyIDs) > 0 {
		b.RevokedKeyIDs = append([]string(nil), in.RevokedKeyIDs...)
	}
	if err := validateTrustBundle(b); err != nil {
		return nil, nil, err
	}
	msg := TrustBundleSigningBytes(b)
	b.Signature = hex.EncodeToString(ed25519.Sign(edSigner, msg))
	if mldsaSigner != nil {
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(mldsaSigner, msg, nil, false, sig); err != nil {
			return nil, nil, errCode(ErrReceiptSignature, "trust bundle mldsa sign failed")
		}
		b.MLDSA65Signature = hex.EncodeToString(sig)
	}
	raw, jerr := json.MarshalIndent(b, "", "  ")
	if jerr != nil {
		return nil, nil, errCode(ErrInvalidArgument, "trust bundle encode")
	}
	raw = append(raw, '\n')
	if len(raw) > TrustBundleMaxBytes {
		return nil, nil, errCode(ErrReceiptTooLarge, "trust bundle too large")
	}
	return b, raw, nil
}

func validateTrustBundle(b *TrustBundle) *Error {
	if b == nil || b.Version != TrustBundleVersion {
		return errCode(ErrInvalidArgument, "trust bundle version")
	}
	if len(b.Issuer) == 0 || len(b.Issuer) > 128 {
		return errCode(ErrInvalidArgument, "trust bundle issuer")
	}
	if _, err := HexKey(b.LogPublicKey, ed25519.PublicKeySize); err != nil {
		return errCode(ErrInvalidArgument, "trust bundle log key")
	}
	if b.MLDSA65PublicKey != "" {
		if _, err := HexKey(b.MLDSA65PublicKey, mldsa65.PublicKeySize); err != nil {
			return errCode(ErrInvalidArgument, "trust bundle mldsa key")
		}
	}
	if _, err := HexKey(b.PolicyHash, 32); err != nil {
		return errCode(ErrInvalidArgument, "trust bundle policy hash")
	}
	if len(b.CredentialHeader) == 0 || len(b.CredentialHeader) > EgressMaxHeaderNameLen || !validHeaderName(b.CredentialHeader) {
		return errCode(ErrInvalidArgument, "trust bundle credential header")
	}
	if len(b.WitnessEpochs) == 0 || len(b.WitnessEpochs) > 64 {
		return errCode(ErrInvalidArgument, "trust bundle witness epochs")
	}
	var prevEpoch uint64
	for _, e := range b.WitnessEpochs {
		if e.Epoch == 0 || e.Epoch <= prevEpoch || e.Epoch > 1<<32 {
			return errCode(ErrInvalidArgument, "trust bundle epoch order")
		}
		prevEpoch = e.Epoch
		if len(e.WitnessPublicKeys) < 2 || len(e.WitnessPublicKeys) > 3 || e.Quorum < 2 || e.Quorum > len(e.WitnessPublicKeys) {
			return errCode(ErrInvalidArgument, "trust bundle epoch quorum")
		}
		seen := map[string]bool{}
		pubs := make([]ed25519.PublicKey, 0, len(e.WitnessPublicKeys))
		for _, k := range e.WitnessPublicKeys {
			raw, err := HexKey(k, ed25519.PublicKeySize)
			if err != nil {
				return errCode(ErrInvalidArgument, "trust bundle witness key")
			}
			if seen[string(raw)] {
				return errCode(ErrInvalidArgument, "trust bundle duplicate witness")
			}
			seen[string(raw)] = true
			pubs = append(pubs, ed25519.PublicKey(raw))
		}
		want := witnessConfigHash(e.Epoch, pubs)
		if strings.ToLower(e.ConfigHash) != hex.EncodeToString(want[:]) {
			return errCode(ErrInvalidArgument, "trust bundle epoch config hash")
		}
		if e.StartSequence == 0 {
			return errCode(ErrInvalidArgument, "trust bundle epoch start sequence")
		}
	}
	if len(b.Attestation.Levels) > 2 {
		return errCode(ErrInvalidArgument, "trust bundle attestation levels")
	}
	for _, l := range b.Attestation.Levels {
		if l != "software" && l != "hardware" {
			return errCode(ErrInvalidArgument, "trust bundle attestation level")
		}
	}
	if len(b.Attestation.Measurements) > 16 {
		return errCode(ErrInvalidArgument, "trust bundle measurements")
	}
	for _, m := range b.Attestation.Measurements {
		if _, err := HexKey(m, 32); err != nil {
			return errCode(ErrInvalidArgument, "trust bundle measurement")
		}
	}
	if len(b.Attestation.Providers) > 16 {
		return errCode(ErrInvalidArgument, "trust bundle providers")
	}
	if len(b.Escrow.Approvers) > 8 {
		return errCode(ErrInvalidArgument, "trust bundle escrow approvers")
	}
	for _, a := range b.Escrow.Approvers {
		if _, err := HexKey(a, ed25519.PublicKeySize); err != nil {
			return errCode(ErrInvalidArgument, "trust bundle escrow approver")
		}
	}
	if b.NextUpdateTick != 0 && b.NextUpdateTick <= b.UpdatedTick {
		return errCode(ErrInvalidArgument, "trust bundle update window")
	}
	if len(b.PreviousKeys) > 8 {
		return errCode(ErrInvalidArgument, "trust bundle previous keys")
	}
	seenPrev := map[string]bool{strings.ToLower(b.LogPublicKey): true}
	for _, pk := range b.PreviousKeys {
		raw, err := HexKey(pk.LogPublicKey, ed25519.PublicKeySize)
		if err != nil {
			return errCode(ErrInvalidArgument, "trust bundle previous key")
		}
		low := strings.ToLower(pk.LogPublicKey)
		if seenPrev[low] {
			return errCode(ErrInvalidArgument, "trust bundle duplicate previous key")
		}
		seenPrev[low] = true
		if pk.ValidUntilMs == 0 {
			return errCode(ErrInvalidArgument, "trust bundle previous key grace window")
		}
		if pk.MLDSA65PublicKey != "" {
			if _, err := HexKey(pk.MLDSA65PublicKey, mldsa65.PublicKeySize); err != nil {
				return errCode(ErrInvalidArgument, "trust bundle previous mldsa key")
			}
		}
		_ = raw
	}
	if len(b.RevokedKeyIDs) > 32 {
		return errCode(ErrInvalidArgument, "trust bundle revoked keys")
	}
	revoked := map[string]bool{}
	for _, id := range b.RevokedKeyIDs {
		if len(id) != 64 || strings.ToLower(id) != id {
			return errCode(ErrInvalidArgument, "trust bundle revoked key id")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return errCode(ErrInvalidArgument, "trust bundle revoked key id")
		}
		if revoked[id] {
			return errCode(ErrInvalidArgument, "trust bundle duplicate revoked key id")
		}
		revoked[id] = true
	}
	return nil
}

// ParseTrustBundle strictly parses and validates a trust bundle without
// verifying its signature.
func ParseTrustBundle(raw []byte) (*TrustBundle, *Error) {
	if len(raw) == 0 || len(raw) > TrustBundleMaxBytes {
		return nil, errCode(ErrInvalidArgument, "trust bundle length")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b TrustBundle
	if err := dec.Decode(&b); err != nil {
		return nil, errCode(ErrInvalidArgument, "trust bundle JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errCode(ErrInvalidArgument, "trust bundle trailing data")
	}
	if err := validateTrustBundle(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// VerifyTrustBundle parses a trust bundle and verifies its Ed25519 (and
// optional ML-DSA-65) signature. expectedEd may be nil to trust the bundle's
// self-declared log key; callers that pin a key MUST pass it.
func VerifyTrustBundle(raw []byte, expectedEd ed25519.PublicKey, expectedMLDSA []byte, policy SuitePolicy) (*TrustBundle, *Error) {
	b, err := ParseTrustBundle(raw)
	if err != nil {
		return nil, err
	}
	logPub, herr := HexKey(b.LogPublicKey, ed25519.PublicKeySize)
	if herr != nil {
		return nil, herr
	}
	for _, id := range b.RevokedKeyIDs {
		if id == TrustKeyID(logPub) {
			return nil, errCode(ErrKeyRevoked, "trust bundle current key revoked")
		}
	}
	if len(expectedEd) > 0 && !bytes.Equal(expectedEd, logPub) {
		return nil, errCode(ErrReceiptSignature, "trust bundle log key mismatch")
	}
	sig, serr := HexKey(b.Signature, ed25519.SignatureSize)
	if serr != nil {
		return nil, errCode(ErrReceiptSignature, "trust bundle signature")
	}
	msg := TrustBundleSigningBytes(b)
	if !ed25519.Verify(ed25519.PublicKey(logPub), msg, sig) {
		return nil, errCode(ErrReceiptSignature, "trust bundle signature invalid")
	}
	if b.MLDSA65PublicKey != "" {
		mlPubRaw, merr := HexKey(b.MLDSA65PublicKey, mldsa65.PublicKeySize)
		if merr != nil {
			return nil, merr
		}
		if len(expectedMLDSA) > 0 && !bytes.Equal(expectedMLDSA, mlPubRaw) {
			return nil, errCode(ErrReceiptSignature, "trust bundle mldsa key mismatch")
		}
		if b.MLDSA65Signature == "" {
			if policy.RequireHybrid {
				return nil, errCode(ErrHybridRequired, "trust bundle hybrid signature required")
			}
			return nil, errCode(ErrReceiptSignature, "trust bundle mldsa signature missing")
		}
		mlSig, mserr := HexKey(b.MLDSA65Signature, mldsa65.SignatureSize)
		if mserr != nil {
			return nil, errCode(ErrReceiptSignature, "trust bundle mldsa signature")
		}
		mlPub, kerr := MLDSA65PublicKeyFromBytes(mlPubRaw)
		if kerr != nil {
			return nil, kerr
		}
		if !mldsa65.Verify(mlPub, msg, nil, mlSig) {
			return nil, errCode(ErrReceiptSignature, "trust bundle mldsa signature invalid")
		}
	} else if len(expectedMLDSA) > 0 {
		return nil, errCode(ErrReceiptSignature, "trust bundle mldsa key missing")
	}
	return b, nil
}

// TrustBundleKeySet extracts the verified public keys and epoch parameters.
type TrustPreviousKey struct {
	LogPub       ed25519.PublicKey
	MLDSAPub     *mldsa65.PublicKey
	MLDSARaw     []byte
	ValidUntilMs uint64
	KeyID        string
}

type TrustBundleKeySet struct {
	LogPub            ed25519.PublicKey
	MLDSAPub          *mldsa65.PublicKey
	MLDSARaw          []byte
	PolicyHash        [32]byte
	Credential        string
	Epochs            map[uint64]TrustEpochParams
	EscrowApprovers   []ed25519.PublicKey
	EscrowRequired    bool
	AttestationLevels map[uint8]bool
	Measurements      [][32]byte
	PreviousKeys      []TrustPreviousKey
	RevokedKeyIDs     map[string]bool
}

type TrustEpochParams struct {
	WitnessPubs []ed25519.PublicKey
	Quorum      int
}

// Keys extracts verified key material from a parsed trust bundle.
func (b *TrustBundle) Keys() (*TrustBundleKeySet, *Error) {
	ks := &TrustBundleKeySet{Epochs: map[uint64]TrustEpochParams{}, AttestationLevels: map[uint8]bool{}, RevokedKeyIDs: map[string]bool{}}
	logRaw, err := HexKey(b.LogPublicKey, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	ks.LogPub = ed25519.PublicKey(logRaw)
	for _, id := range b.RevokedKeyIDs {
		ks.RevokedKeyIDs[id] = true
	}
	for _, pk := range b.PreviousKeys {
		praw, perr := HexKey(pk.LogPublicKey, ed25519.PublicKeySize)
		if perr != nil {
			return nil, perr
		}
		prev := TrustPreviousKey{
			LogPub: ed25519.PublicKey(praw), ValidUntilMs: pk.ValidUntilMs, KeyID: TrustKeyID(praw),
		}
		if pk.MLDSA65PublicKey != "" {
			mlRaw, merr := HexKey(pk.MLDSA65PublicKey, mldsa65.PublicKeySize)
			if merr != nil {
				return nil, merr
			}
			pkPub, kerr := MLDSA65PublicKeyFromBytes(mlRaw)
			if kerr != nil {
				return nil, kerr
			}
			prev.MLDSAPub = pkPub
			prev.MLDSARaw = mlRaw
		}
		ks.PreviousKeys = append(ks.PreviousKeys, prev)
	}
	ph, err := HexKey(b.PolicyHash, 32)
	if err != nil {
		return nil, err
	}
	copy(ks.PolicyHash[:], ph)
	ks.Credential = strings.ToLower(b.CredentialHeader)
	if b.MLDSA65PublicKey != "" {
		mlRaw, merr := HexKey(b.MLDSA65PublicKey, mldsa65.PublicKeySize)
		if merr != nil {
			return nil, merr
		}
		pk, kerr := MLDSA65PublicKeyFromBytes(mlRaw)
		if kerr != nil {
			return nil, kerr
		}
		ks.MLDSAPub = pk
		ks.MLDSARaw = mlRaw
	}
	for _, e := range b.WitnessEpochs {
		pubs := make([]ed25519.PublicKey, 0, len(e.WitnessPublicKeys))
		for _, k := range e.WitnessPublicKeys {
			raw, kerr := HexKey(k, ed25519.PublicKeySize)
			if kerr != nil {
				return nil, kerr
			}
			pubs = append(pubs, ed25519.PublicKey(raw))
		}
		ks.Epochs[e.Epoch] = TrustEpochParams{WitnessPubs: pubs, Quorum: e.Quorum}
	}
	for _, a := range b.Escrow.Approvers {
		raw, aerr := HexKey(a, ed25519.PublicKeySize)
		if aerr != nil {
			return nil, aerr
		}
		ks.EscrowApprovers = append(ks.EscrowApprovers, ed25519.PublicKey(raw))
	}
	ks.EscrowRequired = b.Escrow.Required
	for _, l := range b.Attestation.Levels {
		switch l {
		case "software":
			ks.AttestationLevels[uint8(AttestationLevelSoftwareDev)] = true
		case "hardware":
			ks.AttestationLevels[uint8(AttestationLevelHardware)] = true
		}
	}
	for _, m := range b.Attestation.Measurements {
		raw, merr := HexKey(m, 32)
		if merr != nil {
			return nil, merr
		}
		var m32 [32]byte
		copy(m32[:], raw)
		ks.Measurements = append(ks.Measurements, m32)
	}
	return ks, nil
}

// TrustBundleDigest returns SHA-256 of the canonical bundle bytes for ETag and
// pinning.
func TrustBundleDigest(raw []byte) [32]byte { return sha256.Sum256(raw) }

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
