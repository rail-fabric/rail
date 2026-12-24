// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func tdxTestCert(t testing.TB, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(len(cn) + 1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             apNow.Add(-time.Hour),
		NotAfter:              apNow.Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, cerr := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if cerr != nil {
		t.Fatal(cerr)
	}
	cert, perr := x509.ParseCertificate(der)
	if perr != nil {
		t.Fatal(perr)
	}
	return key, cert, der
}

func tdxTestQuote(t testing.TB, w, nonce [16]byte) ([]byte, *ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	return tdxTestQuoteWithKey(t, w, nonce, nil)
}

func tdxTestQuoteWithKey(t testing.TB, w, nonce [16]byte, attKey *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	rootKey, rootCert, rootDER := tdxTestCert(t, "Intel SGX Root CA", nil, nil, true)
	interKey, interCert, interDER := tdxTestCert(t, "Intel SGX PCK Platform CA", rootCert, rootKey, true)
	leafKey, _, leafDER := tdxTestCert(t, "Intel SGX PCK Certificate", interCert, interKey, false)
	if attKey == nil {
		var err error
		attKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	attKeyRaw := make([]byte, 64)
	attKey.PublicKey.X.FillBytes(attKeyRaw[0:32])
	attKey.PublicKey.Y.FillBytes(attKeyRaw[32:64])

	header := make([]byte, tdxHeaderSize)
	binary.LittleEndian.PutUint16(header[0:2], tdxQuoteVersionV4)
	binary.LittleEndian.PutUint16(header[2:4], tdxAttKeyTypeECDSA256)
	binary.LittleEndian.PutUint32(header[4:8], tdxTeeType)
	binary.LittleEndian.PutUint16(header[8:10], 1)
	binary.LittleEndian.PutUint16(header[10:12], 1)
	copy(header[12:28], tdxQEVendorID[:])
	body := make([]byte, tdxBodySize)
	for i := 0; i < 48; i++ {
		body[tdxMrTdOff+i] = byte(0x40 + i)
	}
	for i := 0; i < 4*48; i++ {
		body[tdxRtmrsOff+i] = byte(i * 3)
	}
	_, reportData := tdxBindingData(w, nonce)
	copy(body[tdxReportDataOff:tdxReportDataOff+64], reportData[:])
	digest := sha256.Sum256(append(append([]byte(nil), header...), body...))
	r, s, serr := ecdsa.Sign(rand.Reader, attKey, digest[:])
	if serr != nil {
		t.Fatal(serr)
	}
	quoteSig := make([]byte, 64)
	r.FillBytes(quoteSig[0:32])
	s.FillBytes(quoteSig[32:64])

	qeReport := make([]byte, tdxEnclaveReportSize)
	qeHash := sha256.New()
	qeHash.Write(attKeyRaw)
	copy(qeReport[tdxQeReportDataOff:tdxQeReportDataOff+32], qeHash.Sum(nil))
	qeDigest := sha256.Sum256(qeReport)
	qr, qs, qerr := ecdsa.Sign(rand.Reader, leafKey, qeDigest[:])
	if qerr != nil {
		t.Fatal(qerr)
	}
	qeSig := make([]byte, 64)
	qr.FillBytes(qeSig[0:32])
	qs.FillBytes(qeSig[32:64])

	var pckPEM []byte
	for _, der := range [][]byte{leafDER, interDER, rootDER} {
		pckPEM = append(pckPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	qeCert := make([]byte, 0, len(qeReport)+64+2+6+len(pckPEM))
	qeCert = append(qeCert, qeReport...)
	qeCert = append(qeCert, qeSig...)
	qeCert = binary.LittleEndian.AppendUint16(qeCert, 0)
	qeCert = binary.LittleEndian.AppendUint16(qeCert, 0x5)
	qeCert = binary.LittleEndian.AppendUint32(qeCert, uint32(len(pckPEM)))
	qeCert = append(qeCert, pckPEM...)

	auth := make([]byte, 0, 128+6+len(qeCert))
	auth = append(auth, quoteSig...)
	auth = append(auth, attKeyRaw...)
	auth = binary.LittleEndian.AppendUint16(auth, 0x6)
	auth = binary.LittleEndian.AppendUint32(auth, uint32(len(qeCert)))
	auth = append(auth, qeCert...)

	quote := make([]byte, 0, tdxSignedSizeEnd+len(auth))
	quote = append(quote, header...)
	quote = append(quote, body...)
	quote = binary.LittleEndian.AppendUint32(quote, uint32(len(auth)))
	quote = append(quote, auth...)
	return quote, attKey, rootCert, rootDER
}

func TestIntelTDXProvider(t *testing.T) {
	w, nonce := apWorkloadNonce()
	quote, attKey, rootCert, _ := tdxTestQuote(t, w, nonce)
	prov, err := NewIntelTDXProvider(IntelTDXConfig{AttestationKeys: []*ecdsa.PublicKey{&attKey.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	res, verr := prov.Verify(quote, w, nonce, 7000)
	if verr != nil {
		t.Fatalf("verify tdx: %v", verr)
	}
	if res.Level != AttestationLevelHardware || res.WorkloadID != w || res.Nonce != nonce {
		t.Fatalf("tdx result: %+v", res)
	}
	if err := ValidateAttestationResult(res, 7000); err != nil {
		t.Fatalf("validate result: %v", err)
	}
	h := sha256.New()
	h.Write([]byte("RAIL-TDX-MR-V1"))
	body := quote[tdxHeaderSize : tdxHeaderSize+tdxBodySize]
	h.Write(body[tdxMrTdOff : tdxMrTdOff+48])
	h.Write(body[tdxRtmrsOff : tdxRtmrsOff+4*48])
	var want [32]byte
	copy(want[:], h.Sum(nil))
	if res.Measurement != want {
		t.Fatal("tdx measurement mismatch")
	}
	// Wrong nonce / workload fails.
	badNonce := nonce
	badNonce[0] ^= 0xff
	if _, err := prov.Verify(quote, w, badNonce, 7000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong nonce: %v", err)
	}
	badW := w
	badW[0] ^= 0xff
	if _, err := prov.Verify(quote, badW, nonce, 7000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong workload: %v", err)
	}
	// Tampered quote body breaks the signature.
	bad := append([]byte(nil), quote...)
	bad[tdxHeaderSize+tdxMrTdOff] ^= 0x01
	if _, err := prov.Verify(bad, w, nonce, 7000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("tampered body: %v", err)
	}
	// Truncated and trailing data fail closed.
	if _, err := prov.Verify(quote[:len(quote)-1], w, nonce, 7000); err == nil {
		t.Fatal("truncated quote accepted")
	}
	if _, err := prov.Verify(append(append([]byte(nil), quote...), 0), w, nonce, 7000); err == nil {
		t.Fatal("trailing byte accepted")
	}
	// Untrusted pinned key fails.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	provOther, _ := NewIntelTDXProvider(IntelTDXConfig{AttestationKeys: []*ecdsa.PublicKey{&other.PublicKey}})
	if _, err := provOther.Verify(quote, w, nonce, 7000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("untrusted key: %v", err)
	}
	// Trust-anchor mode verifies the PCK chain.
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	provRoots, err := NewIntelTDXProvider(IntelTDXConfig{TrustAnchors: roots, Now: func() time.Time { return apNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provRoots.Verify(quote, w, nonce, 7000); err != nil {
		t.Fatalf("roots verify: %v", err)
	}
	_, otherRootCert, _ := tdxTestCert(t, "Intel SGX Root CA", nil, nil, true)
	otherPool := x509.NewCertPool()
	otherPool.AddCert(otherRootCert)
	provBadRoots, _ := NewIntelTDXProvider(IntelTDXConfig{TrustAnchors: otherPool, Now: func() time.Time { return apNow }})
	if _, err := provBadRoots.Verify(quote, w, nonce, 7000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("untrusted root: %v", err)
	}
	if _, err := NewIntelTDXProvider(IntelTDXConfig{}); err == nil {
		t.Fatal("expected config failure")
	}
}

func snpTestReport(t testing.TB, w, nonce [16]byte) ([]byte, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	return snpTestReportWithKey(t, w, nonce, nil)
}

func snpTestReportWithKey(t testing.TB, w, nonce [16]byte, key *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	report := make([]byte, snpReportSize)
	binary.LittleEndian.PutUint32(report[0:4], 3)
	binary.LittleEndian.PutUint32(report[4:8], 2)
	binary.LittleEndian.PutUint64(report[8:16], 0x0000000000000000)
	for i := 0; i < 16; i++ {
		report[0x10+i] = byte(0x10 + i)
		report[0x20+i] = byte(0x20 + i)
	}
	binary.LittleEndian.PutUint32(report[0x30:0x34], 0)
	binary.LittleEndian.PutUint32(report[0x34:0x38], snpSignatureAlgoP384)
	binary.LittleEndian.PutUint64(report[0x38:0x40], 0x0102030405060708)
	binary.LittleEndian.PutUint64(report[0x40:0x48], 0x0000000000000001)
	binary.LittleEndian.PutUint32(report[0x48:0x4c], 0) // VCEK
	_, rd := snpBindingData(w, nonce)
	copy(report[snpReportDataOff:snpReportDataOff+64], rd[:])
	for i := 0; i < 48; i++ {
		report[snpMeasurementOff+i] = byte(0x60 + i)
	}
	for i := 0; i < 32; i++ {
		report[0xc0+i] = byte(0x30 + i)
	}
	binary.LittleEndian.PutUint64(report[0x180:0x188], 0x0a0b0c0d0e0f1011)
	report[0x188] = 0x19
	report[0x189] = 0x0f
	report[0x18a] = 0x02
	for i := 0; i < 64; i++ {
		report[0x1a0+i] = byte(i)
	}
	binary.LittleEndian.PutUint64(report[0x1e0:0x1e8], 0x0102030405060708)
	report[0x1e8] = 1
	report[0x1e9] = 2
	report[0x1ea] = 3
	report[0x1ec] = 1
	report[0x1ed] = 2
	report[0x1ee] = 3
	binary.LittleEndian.PutUint64(report[0x1f0:0x1f8], 0x1112131415161718)
	digest := sha512.Sum384(report[0:snpBodySize])
	r, s, serr := ecdsa.Sign(rand.Reader, key, digest[:])
	if serr != nil {
		t.Fatal(serr)
	}
	var rb, sb [72]byte
	r.FillBytes(rb[:])
	s.FillBytes(sb[:])
	copy(report[0x2a0:0x2e8], reverseBytes(rb[:]))
	copy(report[0x2e8:0x330], reverseBytes(sb[:]))

	// Self-signed endorsement certificate for chain tests.
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SEV-VCEK", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             apNow.Add(-time.Hour),
		NotAfter:              apNow.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, cerr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if cerr != nil {
		t.Fatal(cerr)
	}
	return report, key, der
}

func TestAMDSEVSNPProvider(t *testing.T) {
	w, nonce := apWorkloadNonce()
	report, key, certDER := snpTestReport(t, w, nonce)
	prov, err := NewAMDSEVSNPProvider(AMDSEVSNPConfig{AttestationKeys: []*ecdsa.PublicKey{&key.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	res, verr := prov.Verify(report, w, nonce, 8000)
	if verr != nil {
		t.Fatalf("verify snp: %v", verr)
	}
	if res.Level != AttestationLevelHardware || res.WorkloadID != w || res.Nonce != nonce {
		t.Fatalf("snp result: %+v", res)
	}
	h := sha256.New()
	h.Write([]byte("RAIL-SNP-MEASUREMENT-V1"))
	h.Write(report[snpMeasurementOff : snpMeasurementOff+48])
	var want [32]byte
	copy(want[:], h.Sum(nil))
	if res.Measurement != want {
		t.Fatal("snp measurement mismatch")
	}
	// Tampered body breaks the signature.
	bad := append([]byte(nil), report...)
	bad[snpMeasurementOff] ^= 0x01
	if _, err := prov.Verify(bad, w, nonce, 8000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("tampered body: %v", err)
	}
	// Wrong binding fails.
	badNonce := nonce
	badNonce[0] ^= 0xff
	if _, err := prov.Verify(report, w, badNonce, 8000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong nonce: %v", err)
	}
	// Invalid version, MBZ violation, and signature padding fail closed.
	badVer := append([]byte(nil), report...)
	binary.LittleEndian.PutUint32(badVer[0:4], 6)
	if _, err := prov.Verify(badVer, w, nonce, 8000); err == nil {
		t.Fatal("bad version accepted")
	}
	badMBZ := append([]byte(nil), report...)
	badMBZ[0x4c] = 1
	if _, err := prov.Verify(badMBZ, w, nonce, 8000); err == nil {
		t.Fatal("reserved byte accepted")
	}
	badPad := append([]byte(nil), report...)
	badPad[0x330] = 1
	if _, err := prov.Verify(badPad, w, nonce, 8000); err == nil {
		t.Fatal("signature padding accepted")
	}
	// Wrong key fails.
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	provOther, _ := NewAMDSEVSNPProvider(AMDSEVSNPConfig{AttestationKeys: []*ecdsa.PublicKey{&other.PublicKey}})
	if _, err := provOther.Verify(report, w, nonce, 8000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("wrong key: %v", err)
	}
	// Certificate mode: pinned cert and trust-anchor chain.
	provCert, err := NewAMDSEVSNPProvider(AMDSEVSNPConfig{EndorsementCerts: [][]byte{certDER}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provCert.Verify(report, w, nonce, 8000); err != nil {
		t.Fatalf("cert verify: %v", err)
	}
	parsed, _ := x509.ParseCertificate(certDER)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	provChain, err := NewAMDSEVSNPProvider(AMDSEVSNPConfig{
		EndorsementCerts: [][]byte{certDER}, TrustAnchors: roots, Now: func() time.Time { return apNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provChain.Verify(report, w, nonce, 8000); err != nil {
		t.Fatalf("chain verify: %v", err)
	}
	otherPool := x509.NewCertPool()
	_, otherCert, _ := tdxTestCert(t, "other", nil, nil, true)
	otherPool.AddCert(otherCert)
	provBadChain, _ := NewAMDSEVSNPProvider(AMDSEVSNPConfig{
		EndorsementCerts: [][]byte{certDER}, TrustAnchors: otherPool, Now: func() time.Time { return apNow },
	})
	if _, err := provBadChain.Verify(report, w, nonce, 8000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("bad chain: %v", err)
	}
	if _, err := NewAMDSEVSNPProvider(AMDSEVSNPConfig{}); err == nil {
		t.Fatal("expected config failure")
	}
	if _, err := NewAMDSEVSNPProvider(AMDSEVSNPConfig{TrustAnchors: roots}); err == nil {
		t.Fatal("trust anchors without certs must fail")
	}
}

func TestTDXAndSNPProviderRegistration(t *testing.T) {
	w, _ := apWorkloadNonce()
	attKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snpKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tdxProv, terr := NewIntelTDXProvider(IntelTDXConfig{AttestationKeys: []*ecdsa.PublicKey{&attKey.PublicKey}})
	if terr != nil {
		t.Fatal(terr)
	}
	snpProv, serr := NewAMDSEVSNPProvider(AMDSEVSNPConfig{AttestationKeys: []*ecdsa.PublicKey{&snpKey.PublicKey}})
	if serr != nil {
		t.Fatal(serr)
	}
	v, verr := NewAttestationVerifier(AttestationVerifierConfig{Providers: []AttestationProvider{snpProv, tdxProv}})
	if verr != nil {
		t.Fatal(verr)
	}
	if got := v.Providers(); len(got) != 2 || got[0] != ProviderAMDSEVSNP || got[1] != ProviderIntelTDX {
		t.Fatalf("providers: %v", got)
	}
	n1, _, cerr := v.Challenge(w, 1000)
	if cerr != nil {
		t.Fatal(cerr)
	}
	quote2, _, _, _ := tdxTestQuoteWithKey(t, w, n1, attKey)
	res, rerr := v.VerifyProvider(ProviderIntelTDX, quote2, w, n1, 2000)
	if rerr != nil {
		t.Fatalf("verify tdx provider: %v", rerr)
	}
	if res.Level != AttestationLevelHardware {
		t.Fatalf("tdx provider level: %+v", res)
	}
	n2, _, cerr2 := v.Challenge(w, 1000)
	if cerr2 != nil {
		t.Fatal(cerr2)
	}
	snp2, _, _ := snpTestReportWithKey(t, w, n2, snpKey)
	if _, err := v.VerifyProvider(ProviderAMDSEVSNP, snp2, w, n2, 2000); err != nil {
		t.Fatalf("verify snp provider: %v", err)
	}
}
