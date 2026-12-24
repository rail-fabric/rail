// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"strings"
	"time"
)

// Concrete hardware-rooted attestation providers (SPEC-007 §3.2, §3.2.1).
//
// Each provider implements AttestationProvider over a wire format defined by
// the underlying hardware/standards ecosystem:
//
//   - AWS Nitro NSM attestation document: COSE_Sign1 (ES384) over a CBOR map
//     with a certificate chain (leaf -> cabundle -> pinned root), PCR map and
//     caller binding fields.
//   - TPM 2.0 quote: TPMS_ATTEST (TPM_ST_ATTEST_QUOTE) carrying a signed
//     PCR digest and extraData, plus a TPMT_SIGNATURE over the attestation.
//   - SPIFFE/SPIRE X.509-SVID: certificate chain to a trust bundle, a
//     spiffe:// URI SAN, and a proof-of-possession signature over the nonce.
//
// Evidence is parsed strictly and fails closed on any malformed input. The
// nonce is bound into every evidence format so a captured attestation cannot
// be replayed against a fresh challenge.

const (
	ProviderAWSNSM    = "aws-nitro-nsm"
	ProviderTPM20     = "tpm2-quote"
	ProviderSPIFFE    = "spiffe-x509-svid"
	ProviderIntelTDX  = "intel-tdx"
	ProviderAMDSEVSNP = "amd-sev-snp"
)

// MaxHardwareEvidenceBytes bounds provider evidence accepted from untrusted
// workloads.
const MaxHardwareEvidenceBytes = 65536

// AttestationProvider is the frozen hardware provider interface (SPEC-007 §3.2).
type AttestationProvider interface {
	Name() string
	Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error)
}

func attestationBinding(w [16]byte, nonce [16]byte) [32]byte {
	var out [32]byte
	copy(out[0:16], w[:])
	copy(out[16:32], nonce[:])
	return out
}

func hardwareResult(w [16]byte, measurement [32]byte, nonce [16]byte, evidenceDigest [32]byte, nowTick uint64) *AttestationResult {
	expires := nowTick + MaxAttestationFreshness
	if expires < nowTick {
		expires = nowTick
	}
	r := &AttestationResult{
		WorkloadID:     w,
		Measurement:    measurement,
		Nonce:          nonce,
		VerifiedTick:   nowTick,
		ExpiresTick:    expires,
		EvidenceDigest: evidenceDigest,
		Level:          AttestationLevelHardware,
	}
	r.ResultDigest = computeAttestationResultDigest(r)
	return r
}

// --- AWS Nitro NSM ---------------------------------------------------------

// NitroNSMConfig configures the AWS Nitro NSM attestation document verifier.
type NitroNSMConfig struct {
	// Roots is the pinned Nitro root certificate pool. It MUST be non-empty.
	Roots *x509.CertPool
	// Now is the wall clock used for X.509 validity checks; nil uses time.Now.
	Now func() time.Time
}

// NitroNSMProvider verifies AWS Nitro Enclaves NSM attestation documents.
type NitroNSMProvider struct {
	roots *x509.CertPool
	now   func() time.Time
}

// NewNitroNSMProvider validates configuration and returns a provider.
func NewNitroNSMProvider(cfg NitroNSMConfig) (*NitroNSMProvider, *Error) {
	if cfg.Roots == nil {
		return nil, errCode(ErrInvalidArgument, "nitro provider requires root certificates")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &NitroNSMProvider{roots: cfg.Roots, now: now}, nil
}

// Name implements AttestationProvider.
func (p *NitroNSMProvider) Name() string { return ProviderAWSNSM }

// Verify parses a COSE_Sign1-wrapped Nitro attestation document and checks the
// ES384 signature, the X.509 chain to the pinned root, PCR0..PCR2, the
// workload/nonce binding in user_data (and nonce when present).
func (p *NitroNSMProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if len(evidence) == 0 || len(evidence) > MaxHardwareEvidenceBytes {
		return nil, errCode(ErrAttestationInvalid, "nitro document length")
	}
	if isZero16(expectedWorkload) || isZero16(nonce) {
		return nil, errCode(ErrAttestationInvalid, "nitro expected binding")
	}
	d := &cborDecoder{b: evidence}
	if err := d.Tag(18); err != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro cose tag")
	}
	n, err := d.ArrayLen(4)
	if err != nil || n != 4 {
		return nil, errCode(ErrAttestationInvalid, "nitro cose array")
	}
	protected, err := d.Bstr(1024)
	if err != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro protected")
	}
	un, err := d.MapLen(16)
	if err != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro unprotected")
	}
	for i := 0; i < un; i++ {
		if serr := d.skipItem(0); serr != nil {
			return nil, errCode(ErrAttestationInvalid, "nitro unprotected key")
		}
		if serr := d.skipItem(0); serr != nil {
			return nil, errCode(ErrAttestationInvalid, "nitro unprotected value")
		}
	}
	payload, err := d.Bstr(MaxHardwareEvidenceBytes)
	if err != nil || len(payload) == 0 {
		return nil, errCode(ErrAttestationInvalid, "nitro payload")
	}
	sig, err := d.Bstr(128)
	if err != nil || len(sig) != 96 {
		return nil, errCode(ErrAttestationInvalid, "nitro signature length")
	}
	if ferr := d.Finish(); ferr != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro trailing bytes")
	}
	// Protected header: {1: -35} (ES384).
	pd := &cborDecoder{b: protected}
	pn, perr := pd.MapLen(2)
	if perr != nil || pn != 1 {
		return nil, errCode(ErrAttestationInvalid, "nitro protected map")
	}
	algKey, aerr := pd.Int()
	if aerr != nil || algKey != 1 {
		return nil, errCode(ErrAttestationInvalid, "nitro protected alg key")
	}
	alg, aerr := pd.Int()
	if aerr != nil || alg != -35 {
		return nil, errCode(ErrAttestationInvalid, "nitro protected alg")
	}
	if ferr := pd.Finish(); ferr != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro protected trailing bytes")
	}
	// Signature1 structure.
	sigStruct := encodeCOSEProtectedSigStructure(protected, payload)
	digest384 := sha512.Sum384(sigStruct)

	// Document map.
	doc := &cborDecoder{b: payload}
	dn, derr := doc.MapLen(16)
	if derr != nil || dn < 5 {
		return nil, errCode(ErrAttestationInvalid, "nitro document map")
	}
	var (
		havePCRs   bool
		haveCert   bool
		haveBundle bool
		haveUser   bool
		haveDigest bool
		haveTS     bool
		userData   []byte
		nonceField []byte
		haveNonce  bool
		pcrs       = map[uint64][]byte{}
		certDER    []byte
		cabundle   [][]byte
	)
	for i := 0; i < dn; i++ {
		key, kerr := doc.Int()
		if kerr != nil {
			return nil, errCode(ErrAttestationInvalid, "nitro document key")
		}
		switch key {
		case 1: // module_id
			if _, terr := doc.Text(1024); terr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro module_id")
			}
		case 2: // digest
			v, terr := doc.Text(32)
			if terr != nil || (v != "SHA384") {
				return nil, errCode(ErrAttestationInvalid, "nitro digest")
			}
			haveDigest = true
		case 3: // timestamp (ms since Unix epoch)
			if _, terr := doc.Uint(); terr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro timestamp")
			}
			haveTS = true
		case 4: // PCRs
			pn, terr := doc.MapLen(64)
			if terr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro pcrs")
			}
			for j := 0; j < pn; j++ {
				idx, ierr := doc.Uint()
				if ierr != nil {
					return nil, errCode(ErrAttestationInvalid, "nitro pcr index")
				}
				val, verr := doc.Bstr(128)
				if verr != nil {
					return nil, errCode(ErrAttestationInvalid, "nitro pcr value")
				}
				pcrs[idx] = val
			}
			havePCRs = true
		case 5: // certificate
			v, cerr := doc.Bstr(8192)
			if cerr != nil || len(v) == 0 {
				return nil, errCode(ErrAttestationInvalid, "nitro certificate")
			}
			certDER = v
			haveCert = true
		case 6: // cabundle
			cn, cerr := doc.ArrayLen(16)
			if cerr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro cabundle")
			}
			for j := 0; j < cn; j++ {
				v, berr := doc.Bstr(8192)
				if berr != nil || len(v) == 0 {
					return nil, errCode(ErrAttestationInvalid, "nitro cabundle cert")
				}
				cabundle = append(cabundle, v)
			}
			haveBundle = true
		case 7: // public_key (optional)
			if _, perr := doc.Bstr(4096); perr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro public_key")
			}
		case 8: // user_data (optional)
			v, uerr := doc.Bstr(1024)
			if uerr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro user_data")
			}
			userData = v
			haveUser = true
		case 9: // nonce (optional)
			v, nerr := doc.Bstr(1024)
			if nerr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro nonce")
			}
			nonceField = v
			haveNonce = true
		default:
			if serr := doc.skipItem(0); serr != nil {
				return nil, errCode(ErrAttestationInvalid, "nitro unknown field")
			}
		}
	}
	if ferr := doc.Finish(); ferr != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro document trailing bytes")
	}
	if !havePCRs || !haveCert || !haveBundle || !haveTS || !haveDigest {
		return nil, errCode(ErrAttestationInvalid, "nitro document missing fields")
	}
	if !haveUser {
		return nil, errCode(ErrAttestationInvalid, "nitro user_data required")
	}
	binding := attestationBinding(expectedWorkload, nonce)
	if !bytes.Equal(userData, binding[:]) {
		return nil, errCode(ErrAttestationInvalid, "nitro user_data binding")
	}
	if haveNonce && !bytes.Equal(nonceField, nonce[:]) {
		return nil, errCode(ErrAttestationInvalid, "nitro nonce binding")
	}
	pcr0, ok0 := pcrs[0]
	pcr1, ok1 := pcrs[1]
	pcr2, ok2 := pcrs[2]
	if !ok0 || !ok1 || !ok2 || len(pcr0) != 48 || len(pcr1) != 48 || len(pcr2) != 48 {
		return nil, errCode(ErrAttestationInvalid, "nitro PCR0..PCR2 required")
	}
	leaf, cerr := x509.ParseCertificate(certDER)
	if cerr != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro leaf certificate")
	}
	inter := x509.NewCertPool()
	for _, der := range cabundle {
		c, perr := x509.ParseCertificate(der)
		if perr != nil {
			return nil, errCode(ErrAttestationInvalid, "nitro cabundle certificate")
		}
		inter.AddCert(c)
	}
	if _, verr := leaf.Verify(x509.VerifyOptions{
		Roots:         p.roots,
		Intermediates: inter,
		CurrentTime:   p.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); verr != nil {
		return nil, errCode(ErrAttestationInvalid, "nitro certificate chain")
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, errCode(ErrAttestationInvalid, "nitro leaf key type")
	}
	r := new(big.Int).SetBytes(sig[0:48])
	s := new(big.Int).SetBytes(sig[48:96])
	if r.Sign() <= 0 || s.Sign() <= 0 || !ecdsa.Verify(pub, digest384[:], r, s) {
		return nil, errCode(ErrAttestationInvalid, "nitro cose signature")
	}
	h := sha256.New()
	h.Write(pcr0)
	h.Write(pcr1)
	h.Write(pcr2)
	var measurement [32]byte
	copy(measurement[:], h.Sum(nil))
	return hardwareResult(expectedWorkload, measurement, nonce, sha256.Sum256(evidence), nowTick), nil
}

// encodeCOSEProtectedSigStructure builds the COSE Sig_structure for a
// detached-payload Signature1 with empty external AAD.
func encodeCOSEProtectedSigStructure(protected, payload []byte) []byte {
	buf := make([]byte, 0, len(protected)+len(payload)+32)
	buf = append(buf, 0x84)
	buf = appendCBORText(buf, "Signature1")
	buf = appendCBORBstr(buf, protected)
	buf = appendCBORBstr(buf, nil)
	buf = appendCBORBstr(buf, payload)
	return buf
}

func appendCBORHead(buf []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(buf, m|byte(n))
	case n <= 0xff:
		return append(buf, m|24, byte(n))
	case n <= 0xffff:
		return append(buf, m|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		return append(buf, m|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(buf, m|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

func appendCBORText(buf []byte, s string) []byte {
	buf = appendCBORHead(buf, 3, uint64(len(s)))
	return append(buf, s...)
}

func appendCBORBstr(buf []byte, b []byte) []byte {
	buf = appendCBORHead(buf, 2, uint64(len(b)))
	return append(buf, b...)
}

// --- TPM 2.0 quote ---------------------------------------------------------

const (
	tpmQuoteEvidenceMagic = "RAILTPM1"
	tpmQuoteEvidenceSize  = 28
	tpmGeneratedValue     = 0xFF544347
	tpmSTAttestQuote      = 0x8018
	tpmAlgSHA256          = 0x000B
	tpmAlgSHA384          = 0x000C
	tpmAlgECDSA           = 0x0018
)

// TPMQuoteConfig configures the TPM 2.0 quote verifier. At least one of
// AttestationKeys or TrustAnchors must be provided.
type TPMQuoteConfig struct {
	AttestationKeys []*ecdsa.PublicKey
	TrustAnchors    *x509.CertPool
	Intermediates   *x509.CertPool
	Now             func() time.Time
}

// TPMQuoteProvider verifies TPM 2.0 quote evidence.
type TPMQuoteProvider struct {
	keys  []*ecdsa.PublicKey
	roots *x509.CertPool
	inter *x509.CertPool
	now   func() time.Time
}

// NewTPMQuoteProvider validates configuration.
func NewTPMQuoteProvider(cfg TPMQuoteConfig) (*TPMQuoteProvider, *Error) {
	if len(cfg.AttestationKeys) == 0 && cfg.TrustAnchors == nil {
		return nil, errCode(ErrInvalidArgument, "tpm provider requires attestation keys or trust anchors")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &TPMQuoteProvider{keys: cfg.AttestationKeys, roots: cfg.TrustAnchors, inter: cfg.Intermediates, now: now}, nil
}

// Name implements AttestationProvider.
func (p *TPMQuoteProvider) Name() string { return ProviderTPM20 }

// Verify parses RAILTPM1 evidence carrying a TPMS_ATTEST quote, a
// TPMT_SIGNATURE, and an optional AK certificate, verifies the ECDSA
// signature over the attestation, checks extraData binding, PCR selection,
// and returns the signed PCR digest as the measurement.
func (p *TPMQuoteProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if len(evidence) < tpmQuoteEvidenceSize || len(evidence) > MaxHardwareEvidenceBytes {
		return nil, errCode(ErrAttestationInvalid, "tpm evidence length")
	}
	if string(evidence[0:8]) != tpmQuoteEvidenceMagic || evidence[8] != 1 || evidence[9] != 1 {
		return nil, errCode(ErrAttestationInvalid, "tpm evidence magic")
	}
	if binary.BigEndian.Uint16(evidence[10:12]) != 0 || binary.BigEndian.Uint32(evidence[24:28]) != 0 {
		return nil, errCode(ErrAttestationInvalid, "tpm evidence flags")
	}
	attLen := binary.BigEndian.Uint32(evidence[12:16])
	sigLen := binary.BigEndian.Uint32(evidence[16:20])
	certLen := binary.BigEndian.Uint32(evidence[20:24])
	if attLen == 0 || attLen > 4096 || sigLen == 0 || sigLen > 2048 || certLen > 8192 {
		return nil, errCode(ErrAttestationInvalid, "tpm evidence bounds")
	}
	total := uint64(tpmQuoteEvidenceSize) + uint64(attLen) + uint64(sigLen) + uint64(certLen)
	if total != uint64(len(evidence)) {
		return nil, errCode(ErrAttestationInvalid, "tpm evidence size")
	}
	att := evidence[tpmQuoteEvidenceSize : tpmQuoteEvidenceSize+int(attLen)]
	sig := evidence[tpmQuoteEvidenceSize+int(attLen) : tpmQuoteEvidenceSize+int(attLen)+int(sigLen)]
	certDER := evidence[tpmQuoteEvidenceSize+int(attLen)+int(sigLen):]

	// Parse TPMS_ATTEST.
	off := 0
	need := func(n int) bool { return off+n <= len(att) }
	u16 := func() (uint16, bool) {
		if !need(2) {
			return 0, false
		}
		v := binary.BigEndian.Uint16(att[off : off+2])
		off += 2
		return v, true
	}
	u32 := func() (uint32, bool) {
		if !need(4) {
			return 0, false
		}
		v := binary.BigEndian.Uint32(att[off : off+4])
		off += 4
		return v, true
	}
	u64 := func() (uint64, bool) {
		if !need(8) {
			return 0, false
		}
		v := binary.BigEndian.Uint64(att[off : off+8])
		off += 8
		return v, true
	}
	magic, ok := u32()
	if !ok || magic != tpmGeneratedValue {
		return nil, errCode(ErrAttestationInvalid, "tpm attest magic")
	}
	typ, ok := u32()
	if !ok || typ != tpmSTAttestQuote {
		return nil, errCode(ErrAttestationInvalid, "tpm attest type")
	}
	qlen, ok := u16()
	if !ok || !need(int(qlen)) {
		return nil, errCode(ErrAttestationInvalid, "tpm qualified signer")
	}
	off += int(qlen)
	elen, ok := u16()
	if !ok || !need(int(elen)) {
		return nil, errCode(ErrAttestationInvalid, "tpm extraData")
	}
	extra := att[off : off+int(elen)]
	off += int(elen)
	binding := attestationBinding(expectedWorkload, nonce)
	if !bytes.Equal(extra, binding[:]) {
		return nil, errCode(ErrAttestationInvalid, "tpm extraData binding")
	}
	if !need(17 + 8) {
		return nil, errCode(ErrAttestationInvalid, "tpm clockInfo")
	}
	off += 17
	if _, ok := u64(); !ok {
		return nil, errCode(ErrAttestationInvalid, "tpm firmware")
	}
	selCount, ok := u32()
	if !ok || selCount == 0 || selCount > 8 {
		return nil, errCode(ErrAttestationInvalid, "tpm pcr selection count")
	}
	pcr0Selected := false
	for i := uint32(0); i < selCount; i++ {
		alg, ok := u16()
		if !ok || alg != tpmAlgSHA256 {
			return nil, errCode(ErrAttestationInvalid, "tpm pcr selection alg")
		}
		if !need(1) {
			return nil, errCode(ErrAttestationInvalid, "tpm pcr selection size")
		}
		size := int(att[off])
		off++
		if size < 1 || size > 4 || !need(size) {
			return nil, errCode(ErrAttestationInvalid, "tpm pcr select bytes")
		}
		if att[off]&0x01 != 0 {
			pcr0Selected = true
		}
		off += size
	}
	if !pcr0Selected {
		return nil, errCode(ErrAttestationInvalid, "tpm pcr0 not selected")
	}
	dlen, ok := u16()
	if !ok || dlen != 32 || !need(32) {
		return nil, errCode(ErrAttestationInvalid, "tpm pcr digest")
	}
	var measurement [32]byte
	copy(measurement[:], att[off:off+32])
	off += 32
	if off != len(att) {
		return nil, errCode(ErrAttestationInvalid, "tpm attest trailing bytes")
	}

	// Parse TPMT_SIGNATURE (ECDSA).
	soff := 0
	sneed := func(n int) bool { return soff+n <= len(sig) }
	if !sneed(4) {
		return nil, errCode(ErrAttestationInvalid, "tpm signature")
	}
	sigAlg := binary.BigEndian.Uint16(sig[soff : soff+2])
	hashAlg := binary.BigEndian.Uint16(sig[soff+2 : soff+4])
	soff += 4
	if sigAlg != tpmAlgECDSA {
		return nil, errCode(ErrAttestationInvalid, "tpm signature alg")
	}
	var digest []byte
	switch hashAlg {
	case tpmAlgSHA256:
		d := sha256.Sum256(att)
		digest = d[:]
	case tpmAlgSHA384:
		d := sha512.Sum384(att)
		digest = d[:]
	default:
		return nil, errCode(ErrAttestationInvalid, "tpm signature hash")
	}
	readECC := func() ([]byte, bool) {
		if !sneed(2) {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(sig[soff : soff+2]))
		soff += 2
		if n == 0 || n > 80 || !sneed(n) {
			return nil, false
		}
		v := sig[soff : soff+n]
		soff += n
		return v, true
	}
	rb, ok1 := readECC()
	sb, ok2 := readECC()
	if !ok1 || !ok2 || soff != len(sig) {
		return nil, errCode(ErrAttestationInvalid, "tpm ecdsa signature")
	}
	r := new(big.Int).SetBytes(rb)
	s := new(big.Int).SetBytes(sb)

	var pub *ecdsa.PublicKey
	if len(certDER) > 0 {
		if p.roots == nil {
			return nil, errCode(ErrAttestationInvalid, "tpm ak cert without trust anchor")
		}
		leaf, cerr := x509.ParseCertificate(certDER)
		if cerr != nil {
			return nil, errCode(ErrAttestationInvalid, "tpm ak certificate")
		}
		if _, verr := leaf.Verify(x509.VerifyOptions{
			Roots:         p.roots,
			Intermediates: p.inter,
			CurrentTime:   p.now(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); verr != nil {
			return nil, errCode(ErrAttestationInvalid, "tpm ak certificate chain")
		}
		k, kok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !kok {
			return nil, errCode(ErrAttestationInvalid, "tpm ak key type")
		}
		pub = k
	} else {
		if len(p.keys) == 0 {
			return nil, errCode(ErrAttestationInvalid, "tpm ak key missing")
		}
		for _, k := range p.keys {
			if k != nil && ecdsa.Verify(k, digest, r, s) {
				pub = k
				break
			}
		}
		if pub == nil {
			return nil, errCode(ErrAttestationInvalid, "tpm signature invalid")
		}
	}
	if !ecdsa.Verify(pub, digest, r, s) {
		return nil, errCode(ErrAttestationInvalid, "tpm signature invalid")
	}
	return hardwareResult(expectedWorkload, measurement, nonce, sha256.Sum256(evidence), nowTick), nil
}

// --- SPIFFE / SPIRE X.509-SVID --------------------------------------------

const spiffeEvidenceMagic = "RAILSPF1"

// SPIFFESVIDConfig configures the SPIFFE X.509-SVID verifier.
type SPIFFESVIDConfig struct {
	TrustBundle *x509.CertPool
	TrustDomain string
	Now         func() time.Time
}

// SPIFFESVIDProvider verifies SPIFFE/SPIRE X.509-SVID chains plus a
// proof-of-possession signature over the challenge nonce.
type SPIFFESVIDProvider struct {
	bundle      *x509.CertPool
	trustDomain string
	now         func() time.Time
}

// NewSPIFFESVIDProvider validates configuration.
func NewSPIFFESVIDProvider(cfg SPIFFESVIDConfig) (*SPIFFESVIDProvider, *Error) {
	if cfg.TrustBundle == nil || cfg.TrustDomain == "" {
		return nil, errCode(ErrInvalidArgument, "spiffe provider requires trust bundle and trust domain")
	}
	if strings.ContainsAny(cfg.TrustDomain, "/ \t\r\n") {
		return nil, errCode(ErrInvalidArgument, "spiffe trust domain")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &SPIFFESVIDProvider{bundle: cfg.TrustBundle, trustDomain: cfg.TrustDomain, now: now}, nil
}

// Name implements AttestationProvider.
func (p *SPIFFESVIDProvider) Name() string { return ProviderSPIFFE }

// Verify parses RAILSPF1 evidence: header, certificate chain, proof
// signature. The SPIFFE ID's SHA-256 prefix must equal expectedWorkload.
func (p *SPIFFESVIDProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	if len(evidence) < 24 || len(evidence) > MaxHardwareEvidenceBytes {
		return nil, errCode(ErrAttestationInvalid, "spiffe evidence length")
	}
	if string(evidence[0:8]) != spiffeEvidenceMagic || evidence[8] != 1 || evidence[9] != 1 {
		return nil, errCode(ErrAttestationInvalid, "spiffe evidence magic")
	}
	if binary.BigEndian.Uint16(evidence[10:12]) != 0 || binary.BigEndian.Uint32(evidence[20:24]) != 0 {
		return nil, errCode(ErrAttestationInvalid, "spiffe evidence flags")
	}
	count := binary.BigEndian.Uint32(evidence[12:16])
	sigLen := binary.BigEndian.Uint32(evidence[16:20])
	if count == 0 || count > 4 || sigLen == 0 || sigLen > 512 {
		return nil, errCode(ErrAttestationInvalid, "spiffe evidence bounds")
	}
	off := 24
	var leaf *x509.Certificate
	inter := x509.NewCertPool()
	for i := uint32(0); i < count; i++ {
		if off+4 > len(evidence) {
			return nil, errCode(ErrAttestationInvalid, "spiffe cert length")
		}
		n := int(binary.BigEndian.Uint32(evidence[off : off+4]))
		off += 4
		if n == 0 || n > 8192 || off+n > len(evidence) {
			return nil, errCode(ErrAttestationInvalid, "spiffe cert bounds")
		}
		c, cerr := x509.ParseCertificate(evidence[off : off+n])
		if cerr != nil {
			return nil, errCode(ErrAttestationInvalid, "spiffe certificate")
		}
		off += n
		if i == 0 {
			leaf = c
		} else {
			inter.AddCert(c)
		}
	}
	if off+int(sigLen) != len(evidence) {
		return nil, errCode(ErrAttestationInvalid, "spiffe evidence trailing bytes")
	}
	sig := evidence[off:]
	if leaf == nil {
		return nil, errCode(ErrAttestationInvalid, "spiffe leaf missing")
	}
	if _, verr := leaf.Verify(x509.VerifyOptions{
		Roots:         p.bundle,
		Intermediates: inter,
		CurrentTime:   p.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); verr != nil {
		return nil, errCode(ErrAttestationInvalid, "spiffe certificate chain")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].Scheme != "spiffe" || leaf.URIs[0].Host != p.trustDomain {
		return nil, errCode(ErrAttestationInvalid, "spiffe id")
	}
	idSum := sha256.Sum256([]byte(leaf.URIs[0].String()))
	var workload [16]byte
	copy(workload[:], idSum[0:16])
	if workload != expectedWorkload {
		return nil, errCode(ErrAttestationInvalid, "spiffe workload binding")
	}
	msg := make([]byte, 0, 20+16+16)
	msg = append(msg, "RAIL-SVID-PROOF-V1"...)
	msg = append(msg, expectedWorkload[:]...)
	msg = append(msg, nonce[:]...)
	switch k := leaf.PublicKey.(type) {
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, msg, sig) {
			return nil, errCode(ErrAttestationInvalid, "spiffe proof signature")
		}
	case *ecdsa.PublicKey:
		if len(sig)%2 != 0 || len(sig) < 64 || len(sig) > 132 {
			return nil, errCode(ErrAttestationInvalid, "spiffe proof signature")
		}
		d := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(k, d[:], r, s) {
			return nil, errCode(ErrAttestationInvalid, "spiffe proof signature")
		}
	default:
		return nil, errCode(ErrAttestationInvalid, "spiffe key type")
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hardwareResult(expectedWorkload, spki, nonce, sha256.Sum256(evidence), nowTick), nil
}
