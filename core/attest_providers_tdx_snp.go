// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"time"
)

// Intel TDX DCAP Quote v4 and AMD SEV-SNP attestation report verifiers
// (SPEC-007 §3.2, SPEC-008 §11).

const (
	tdxQuoteVersionV4     = 4
	tdxAttKeyTypeECDSA256 = 2
	tdxTeeType            = 0x00000081
	tdxHeaderSize         = 48
	tdxBodySize           = 584
	tdxSignedSizeEnd      = tdxHeaderSize + tdxBodySize + 4
	tdxReportDataOff      = 0x208
	tdxMrTdOff            = 0x88
	tdxRtmrsOff           = 0x148
	tdxEnclaveReportSize  = 384
	tdxQeReportDataOff    = 0x140
	tdxQuoteMinSize       = tdxSignedSizeEnd + 0x80 + 6
)

var tdxQEVendorID = [16]byte{0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07}

// IntelTDXConfig configures the Intel TDX DCAP quote verifier. At least one
// of AttestationKeys (pinned P-256 attestation keys) or TrustAnchors (Intel
// PCK root certificates for full chain verification) MUST be provided.
type IntelTDXConfig struct {
	AttestationKeys []*ecdsa.PublicKey
	TrustAnchors    *x509.CertPool
	Now             func() time.Time
}

// IntelTDXProvider verifies Intel TDX DCAP Quote v4 evidence.
type IntelTDXProvider struct {
	keys  []*ecdsa.PublicKey
	roots *x509.CertPool
	now   func() time.Time
}

// NewIntelTDXProvider validates configuration.
func NewIntelTDXProvider(cfg IntelTDXConfig) (*IntelTDXProvider, *Error) {
	if len(cfg.AttestationKeys) == 0 && cfg.TrustAnchors == nil {
		return nil, errCode(ErrInvalidArgument, "tdx provider requires attestation keys or trust anchors")
	}
	for _, k := range cfg.AttestationKeys {
		if k == nil || k.Curve != elliptic.P256() {
			return nil, errCode(ErrInvalidArgument, "tdx attestation key must be P-256")
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &IntelTDXProvider{keys: cfg.AttestationKeys, roots: cfg.TrustAnchors, now: now}, nil
}

// Name implements AttestationProvider.
func (p *IntelTDXProvider) Name() string { return ProviderIntelTDX }

type tdxParsedQuote struct {
	body      []byte
	signature []byte
	attKeyRaw []byte
	qeReport  []byte
	qeSig     []byte
	qeAuth    []byte
	pckPEM    []byte
}

// parseTDXQuote performs strict structural parsing of a DCAP Quote v4 without
// cryptographic verification. It is shared by Verify and FuzzTDXQuote.
func parseTDXQuote(evidence []byte) (*tdxParsedQuote, *Error) {
	if len(evidence) < tdxQuoteMinSize || len(evidence) > MaxHardwareEvidenceBytes {
		return nil, errCode(ErrAttestationInvalid, "tdx quote length")
	}
	if binary.LittleEndian.Uint16(evidence[0:2]) != tdxQuoteVersionV4 {
		return nil, errCode(ErrAttestationInvalid, "tdx quote version")
	}
	if binary.LittleEndian.Uint16(evidence[2:4]) != tdxAttKeyTypeECDSA256 {
		return nil, errCode(ErrAttestationInvalid, "tdx attestation key type")
	}
	if binary.LittleEndian.Uint32(evidence[4:8]) != tdxTeeType {
		return nil, errCode(ErrAttestationInvalid, "tdx tee type")
	}
	if !bytes.Equal(evidence[12:28], tdxQEVendorID[:]) {
		return nil, errCode(ErrAttestationInvalid, "tdx qe vendor id")
	}
	signedDataSize := binary.LittleEndian.Uint32(evidence[632:636])
	if int(signedDataSize) < 0x86 || 636+int(signedDataSize) != len(evidence) {
		return nil, errCode(ErrAttestationInvalid, "tdx signed data size")
	}
	sd := evidence[636:]
	if binary.LittleEndian.Uint16(sd[128:130]) != 0x6 {
		return nil, errCode(ErrAttestationInvalid, "tdx certification data type")
	}
	certDataSize := binary.LittleEndian.Uint32(sd[130:134])
	if int(certDataSize) != len(sd)-134 {
		return nil, errCode(ErrAttestationInvalid, "tdx certification data size")
	}
	qe := sd[134:]
	if len(qe) < tdxEnclaveReportSize+64+2+6 {
		return nil, errCode(ErrAttestationInvalid, "tdx qe certification data")
	}
	qeReport := qe[0:tdxEnclaveReportSize]
	qeSig := qe[384:448]
	qeAuthLen := int(binary.LittleEndian.Uint16(qe[448:450]))
	off := 450
	if off+qeAuthLen+6 > len(qe) {
		return nil, errCode(ErrAttestationInvalid, "tdx qe auth data")
	}
	qeAuth := qe[off : off+qeAuthLen]
	off += qeAuthLen
	if binary.LittleEndian.Uint16(qe[off:off+2]) != 0x5 {
		return nil, errCode(ErrAttestationInvalid, "tdx pck cert chain type")
	}
	pckSize := binary.LittleEndian.Uint32(qe[off+2 : off+6])
	off += 6
	if int(pckSize) != len(qe)-off {
		return nil, errCode(ErrAttestationInvalid, "tdx pck cert chain size")
	}
	pckPEM := qe[off:]
	return &tdxParsedQuote{
		body:      evidence[tdxHeaderSize : tdxHeaderSize+tdxBodySize],
		signature: sd[0:64], attKeyRaw: sd[64:128],
		qeReport: qeReport, qeSig: qeSig, qeAuth: qeAuth, pckPEM: pckPEM,
	}, nil
}

func tdxBindingData(w [16]byte, nonce [16]byte) (binding [32]byte, reportData [64]byte) {
	binding = attestationBinding(w, nonce)
	h := sha256.New()
	h.Write([]byte("RAIL-TDX-BIND-V1"))
	h.Write(binding[:])
	copy(reportData[0:32], binding[:])
	copy(reportData[32:64], h.Sum(nil))
	return binding, reportData
}

func parseECDSAPublicKey(raw []byte, curve elliptic.Curve) (*ecdsa.PublicKey, bool) {
	if len(raw) != 64 {
		return nil, false
	}
	x := new(big.Int).SetBytes(raw[0:32])
	y := new(big.Int).SetBytes(raw[32:64])
	if x.Sign() <= 0 || y.Sign() <= 0 || !curve.IsOnCurve(x, y) {
		return nil, false
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, true
}

func ecdsaKeyEqual(a, b *ecdsa.PublicKey) bool {
	if a == nil || b == nil || a.Curve != b.Curve {
		return false
	}
	return a.X.Cmp(b.X) == 0 && a.Y.Cmp(b.Y) == 0
}

// Verify parses a raw Intel TDX DCAP Quote v4 and verifies the ECDSA quote
// signature, QE/PCK binding (or pinned attestation key), report_data binding,
// and derives the measurement from MR_TD and RTMR0..3.
func (p *IntelTDXProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if isZero16(expectedWorkload) || isZero16(nonce) {
		return nil, errCode(ErrAttestationInvalid, "tdx expected binding")
	}
	parsed, perr := parseTDXQuote(evidence)
	if perr != nil {
		return nil, perr
	}
	attKey, ok := parseECDSAPublicKey(parsed.attKeyRaw, elliptic.P256())
	if !ok {
		return nil, errCode(ErrAttestationInvalid, "tdx attestation key")
	}
	// Quote signature covers the 48-byte header and 584-byte TD report body.
	digest := sha256.Sum256(evidence[0:632])
	r := new(big.Int).SetBytes(parsed.signature[0:32])
	s := new(big.Int).SetBytes(parsed.signature[32:64])
	if r.Sign() <= 0 || s.Sign() <= 0 || !ecdsa.Verify(attKey, digest[:], r, s) {
		return nil, errCode(ErrAttestationInvalid, "tdx quote signature")
	}
	// QE report binds the attestation key and QE auth data.
	qeHash := sha256.New()
	qeHash.Write(parsed.attKeyRaw)
	qeHash.Write(parsed.qeAuth)
	wantQE := make([]byte, 64)
	copy(wantQE[0:32], qeHash.Sum(nil))
	if !bytes.Equal(parsed.qeReport[tdxQeReportDataOff:tdxQeReportDataOff+64], wantQE) {
		return nil, errCode(ErrAttestationInvalid, "tdx qe report binding")
	}
	// Report data binds workload and nonce.
	_, wantReport := tdxBindingData(expectedWorkload, nonce)
	if !bytes.Equal(parsed.body[tdxReportDataOff:tdxReportDataOff+64], wantReport[:]) {
		return nil, errCode(ErrAttestationInvalid, "tdx report data binding")
	}
	// PCK certificate chain: leaf -> intermediate -> root, all P-256.
	chain, cerr := parsePCKChain(parsed.pckPEM)
	if cerr != nil {
		return nil, cerr
	}
	leaf, inter, root := chain[0], chain[1], chain[2]
	if leaf.Subject.CommonName != "Intel SGX PCK Certificate" ||
		(inter.Subject.CommonName != "Intel SGX PCK Platform CA" && inter.Subject.CommonName != "Intel SGX PCK Processor CA") ||
		root.Subject.CommonName != "Intel SGX Root CA" {
		return nil, errCode(ErrAttestationInvalid, "tdx pck certificate names")
	}
	if err := leaf.CheckSignatureFrom(inter); err != nil {
		return nil, errCode(ErrAttestationInvalid, "tdx pck leaf signature")
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		return nil, errCode(ErrAttestationInvalid, "tdx pck intermediate signature")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return nil, errCode(ErrAttestationInvalid, "tdx pck root signature")
	}
	// QE report signature is by the PCK leaf key over the 384-byte QE report.
	leafKey, lok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !lok || leafKey.Curve != elliptic.P256() {
		return nil, errCode(ErrAttestationInvalid, "tdx pck leaf key")
	}
	qeDigest := sha256.Sum256(parsed.qeReport)
	qr := new(big.Int).SetBytes(parsed.qeSig[0:32])
	qs := new(big.Int).SetBytes(parsed.qeSig[32:64])
	if qr.Sign() <= 0 || qs.Sign() <= 0 || !ecdsa.Verify(leafKey, qeDigest[:], qr, qs) {
		return nil, errCode(ErrAttestationInvalid, "tdx qe report signature")
	}
	trusted := false
	if len(p.keys) > 0 {
		for _, k := range p.keys {
			if ecdsaKeyEqual(k, attKey) {
				trusted = true
				break
			}
		}
	}
	if p.roots != nil {
		interPool := x509.NewCertPool()
		interPool.AddCert(inter)
		interPool.AddCert(root)
		if _, verr := leaf.Verify(x509.VerifyOptions{
			Roots:         p.roots,
			Intermediates: interPool,
			CurrentTime:   p.now(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); verr != nil {
			return nil, errCode(ErrAttestationInvalid, "tdx pck certificate chain")
		}
		trusted = true
	}
	if !trusted {
		return nil, errCode(ErrAttestationInvalid, "tdx attestation key not trusted")
	}
	h := sha256.New()
	h.Write([]byte("RAIL-TDX-MR-V1"))
	h.Write(parsed.body[tdxMrTdOff : tdxMrTdOff+48])
	h.Write(parsed.body[tdxRtmrsOff : tdxRtmrsOff+4*48])
	var measurement [32]byte
	copy(measurement[:], h.Sum(nil))
	return hardwareResult(expectedWorkload, measurement, nonce, sha256.Sum256(evidence), nowTick), nil
}

func parsePCKChain(pemBytes []byte) ([]*x509.Certificate, *Error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for len(certs) < 3 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errCode(ErrAttestationInvalid, "tdx pck pem")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errCode(ErrAttestationInvalid, "tdx pck certificate")
		}
		certs = append(certs, c)
	}
	for _, b := range rest {
		if b != 0 && b != '\n' && b != '\r' && b != ' ' && b != '\t' {
			return nil, errCode(ErrAttestationInvalid, "tdx pck pem trailing bytes")
		}
	}
	return certs, nil
}

// --- AMD SEV-SNP attestation report ---------------------------------------

const (
	snpReportSize        = 0x4A0
	snpBodySize          = 0x2A0
	snpSignatureSize     = 0x200
	snpReportDataOff     = 0x50
	snpMeasurementOff    = 0x90
	snpSignerInfoOff     = 0x48
	snpVersionMin        = 2
	snpVersionMax        = 5
	snpSignatureAlgoP384 = 1
)

// AMDSEVSNPConfig configures the AMD SEV-SNP attestation report verifier.
// At least one pinned P-384 endorsement key or endorsement certificate MUST be
// provided. TrustAnchors, when set, additionally verifies endorsement
// certificates chain to the configured AMD root/intermediate pool.
type AMDSEVSNPConfig struct {
	AttestationKeys  []*ecdsa.PublicKey
	EndorsementCerts [][]byte
	TrustAnchors     *x509.CertPool
	Intermediates    *x509.CertPool
	Now              func() time.Time
}

// AMDSEVSNPProvider verifies AMD SEV-SNP attestation reports.
type AMDSEVSNPProvider struct {
	keys     []*ecdsa.PublicKey
	certDERs [][]byte
	roots    *x509.CertPool
	inter    *x509.CertPool
	now      func() time.Time
}

// NewAMDSEVSNPProvider validates configuration.
func NewAMDSEVSNPProvider(cfg AMDSEVSNPConfig) (*AMDSEVSNPProvider, *Error) {
	if len(cfg.AttestationKeys) == 0 && len(cfg.EndorsementCerts) == 0 {
		return nil, errCode(ErrInvalidArgument, "snp provider requires attestation keys or endorsement certificates")
	}
	if cfg.TrustAnchors != nil && len(cfg.EndorsementCerts) == 0 {
		return nil, errCode(ErrInvalidArgument, "snp trust anchors require endorsement certificates")
	}
	keys := make([]*ecdsa.PublicKey, 0, len(cfg.AttestationKeys)+len(cfg.EndorsementCerts))
	for _, k := range cfg.AttestationKeys {
		if k == nil || k.Curve != elliptic.P384() {
			return nil, errCode(ErrInvalidArgument, "snp attestation key must be P-384")
		}
		keys = append(keys, k)
	}
	for _, der := range cfg.EndorsementCerts {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errCode(ErrInvalidArgument, "snp endorsement certificate")
		}
		k, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P384() {
			return nil, errCode(ErrInvalidArgument, "snp endorsement certificate key")
		}
		keys = append(keys, k)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	certDERs := make([][]byte, len(cfg.EndorsementCerts))
	for i, der := range cfg.EndorsementCerts {
		certDERs[i] = append([]byte(nil), der...)
	}
	return &AMDSEVSNPProvider{keys: keys, certDERs: certDERs, roots: cfg.TrustAnchors, inter: cfg.Intermediates, now: now}, nil
}

// Name implements AttestationProvider.
func (p *AMDSEVSNPProvider) Name() string { return ProviderAMDSEVSNP }

func snpBindingData(w [16]byte, nonce [16]byte) (binding [32]byte, reportData [64]byte) {
	binding = attestationBinding(w, nonce)
	h := sha256.New()
	h.Write([]byte("RAIL-SNP-BIND-V1"))
	h.Write(binding[:])
	copy(reportData[0:32], binding[:])
	copy(reportData[32:64], h.Sum(nil))
	return binding, reportData
}

func snpMBZ(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// parseSNPReport performs strict structural validation of a raw 1184-byte
// SEV-SNP attestation report without cryptographic verification. It is shared
// by Verify and FuzzSNPReport.
func parseSNPReport(evidence []byte) (uint32, *Error) {
	if len(evidence) != snpReportSize {
		return 0, errCode(ErrAttestationInvalid, "snp report length")
	}
	version := binary.LittleEndian.Uint32(evidence[0:4])
	if version < snpVersionMin || version > snpVersionMax {
		return 0, errCode(ErrAttestationInvalid, "snp report version")
	}
	if binary.LittleEndian.Uint32(evidence[0x34:0x38]) != snpSignatureAlgoP384 {
		return 0, errCode(ErrAttestationInvalid, "snp signature algorithm")
	}
	signerInfo := binary.LittleEndian.Uint32(evidence[snpSignerInfoOff : snpSignerInfoOff+4])
	if signerInfo&^uint32(0x1f) != 0 {
		return 0, errCode(ErrAttestationInvalid, "snp signer info")
	}
	if (signerInfo>>2)&0x7 == 7 {
		return 0, errCode(ErrAttestationInvalid, "snp signing key none")
	}
	// Reserved/MBZ regions required to be zero by the SEV-SNP ABI.
	if !snpMBZ(evidence[0x4c:0x50]) {
		return 0, errCode(ErrAttestationInvalid, "snp reserved bytes")
	}
	if version >= 3 {
		if !snpMBZ(evidence[0x18b:0x1a0]) {
			return 0, errCode(ErrAttestationInvalid, "snp reserved bytes")
		}
	} else if !snpMBZ(evidence[0x188:0x1a0]) {
		return 0, errCode(ErrAttestationInvalid, "snp reserved bytes")
	}
	if !snpMBZ(evidence[0x1eb:0x1ec]) || !snpMBZ(evidence[0x1ef:0x1f0]) || !snpMBZ(evidence[0x208:0x2a0]) {
		return 0, errCode(ErrAttestationInvalid, "snp reserved bytes")
	}
	if !snpMBZ(evidence[0x330:snpReportSize]) {
		return 0, errCode(ErrAttestationInvalid, "snp signature padding")
	}
	return version, nil
}

func (p *AMDSEVSNPProvider) certs() [][]byte { return p.certDERs }

// Verify parses a raw 1184-byte AMD SEV-SNP attestation report and verifies
// its ECDSA P-384/SHA-384 signature, reserved-byte constraints, report_data
// binding, and derives the measurement from the 48-byte launch measurement.
func (p *AMDSEVSNPProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if isZero16(expectedWorkload) || isZero16(nonce) {
		return nil, errCode(ErrAttestationInvalid, "snp expected binding")
	}
	if _, perr := parseSNPReport(evidence); perr != nil {
		return nil, perr
	}
	_, wantReport := snpBindingData(expectedWorkload, nonce)
	if !bytes.Equal(evidence[snpReportDataOff:snpReportDataOff+64], wantReport[:]) {
		return nil, errCode(ErrAttestationInvalid, "snp report data binding")
	}
	// R and S are 72-byte little-endian integers at 0x2A0 and 0x2E8.
	rRaw := evidence[0x2a0:0x2e8]
	sRaw := evidence[0x2e8:0x330]
	r := new(big.Int).SetBytes(reverseBytes(rRaw))
	s := new(big.Int).SetBytes(reverseBytes(sRaw))
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, errCode(ErrAttestationInvalid, "snp signature values")
	}
	bodyDigest := sha512.Sum384(evidence[0:snpBodySize])
	valid := false
	for _, k := range p.keys {
		if ecdsa.Verify(k, bodyDigest[:], r, s) {
			valid = true
			break
		}
	}
	if !valid {
		return nil, errCode(ErrAttestationInvalid, "snp report signature")
	}
	if p.roots != nil {
		// When trust anchors are configured, at least one endorsement
		// certificate MUST chain to them.
		chained := false
		for _, der := range p.certs() {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			if _, verr := c.Verify(x509.VerifyOptions{
				Roots:         p.roots,
				Intermediates: p.inter,
				CurrentTime:   p.now(),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			}); verr == nil {
				chained = true
				break
			}
		}
		if !chained {
			return nil, errCode(ErrAttestationInvalid, "snp endorsement chain")
		}
	}
	h := sha256.New()
	h.Write([]byte("RAIL-SNP-MEASUREMENT-V1"))
	h.Write(evidence[snpMeasurementOff : snpMeasurementOff+48])
	var measurement [32]byte
	copy(measurement[:], h.Sum(nil))
	return hardwareResult(expectedWorkload, measurement, nonce, sha256.Sum256(evidence), nowTick), nil
}

func reverseBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	return out
}
