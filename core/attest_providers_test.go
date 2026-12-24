// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net/url"
	"testing"
	"time"
)

var apNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func apCert(t *testing.T, template, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) []byte {
	t.Helper()
	var parentCert *x509.Certificate
	var parentKey any
	if parent == nil {
		parentCert = template
		parentKey = signer
	} else {
		parentCert = parent
		parentKey = signer
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parentCert, pub, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func apCA(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             apNow.Add(-time.Hour),
		NotAfter:              apNow.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der := apCert(t, tmpl, nil, &key.PublicKey, key)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return key, cert, pool
}

func apLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, pub any, uris []*url.URL) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if pub == nil {
		pub = &key.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "rail-leaf"},
		NotBefore:    apNow.Add(-time.Hour),
		NotAfter:     apNow.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		URIs:         uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	return key, der
}

func apWorkloadNonce() (w [16]byte, n [16]byte) {
	for i := range w {
		w[i] = byte(0x11 + i)
		n[i] = byte(0x71 + i)
	}
	return w, n
}

// --- Nitro NSM synthetic document ------------------------------------------

func nitroDoc(t *testing.T, leafDER, caDER []byte, pcr0, pcr1, pcr2, binding, nonce []byte, ts uint64) []byte {
	t.Helper()
	doc := make([]byte, 0, 1024)
	doc = appendCBORHead(doc, 5, 8)
	// 1: module_id
	doc = appendCBORHead(doc, 0, 1)
	doc = appendCBORText(doc, "i-0123456789abcdef-enc")
	// 2: digest
	doc = appendCBORHead(doc, 0, 2)
	doc = appendCBORText(doc, "SHA384")
	// 3: timestamp
	doc = appendCBORHead(doc, 0, 3)
	doc = appendCBORHead(doc, 0, ts)
	// 4: PCRs {0,1,2}
	doc = appendCBORHead(doc, 0, 4)
	doc = appendCBORHead(doc, 5, 3)
	for i, pcr := range [][]byte{pcr0, pcr1, pcr2} {
		doc = appendCBORHead(doc, 0, uint64(i))
		doc = appendCBORBstr(doc, pcr)
	}
	// 5: certificate
	doc = appendCBORHead(doc, 0, 5)
	doc = appendCBORBstr(doc, leafDER)
	// 6: cabundle [ca]
	doc = appendCBORHead(doc, 0, 6)
	doc = appendCBORHead(doc, 4, 1)
	doc = appendCBORBstr(doc, caDER)
	// 8: user_data
	doc = appendCBORHead(doc, 0, 8)
	doc = appendCBORBstr(doc, binding)
	// 9: nonce
	doc = appendCBORHead(doc, 0, 9)
	doc = appendCBORBstr(doc, nonce)
	return doc
}

func nitroEvidence(t *testing.T, leafKey *ecdsa.PrivateKey, leafDER, caDER, pcr0, pcr1, pcr2, binding, nonce []byte, ts uint64) []byte {
	t.Helper()
	doc := nitroDoc(t, leafDER, caDER, pcr0, pcr1, pcr2, binding, nonce, ts)
	// Protected header: {1: -35} = a1 01 38 22.
	protected := []byte{0xa1, 0x01, 0x38, 0x22}
	sigStruct := encodeCOSEProtectedSigStructure(protected, doc)
	digest := sha512.Sum384(sigStruct)
	r, s, err := ecdsa.Sign(rand.Reader, leafKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[0:48])
	s.FillBytes(sig[48:96])
	out := make([]byte, 0, len(doc)+160)
	out = appendCBORHead(out, 6, 18) // tag 18
	out = appendCBORHead(out, 4, 4)
	out = appendCBORBstr(out, protected)
	out = appendCBORHead(out, 5, 0) // empty unprotected map
	out = appendCBORBstr(out, doc)
	out = appendCBORBstr(out, sig)
	return out
}

func TestNitroNSMProvider(t *testing.T) {
	caKey, caCert, roots := apCA(t, "nitro-test-root")
	leafKey, leafDER := apLeaf(t, caCert, caKey, nil, nil)
	w, nonce := apWorkloadNonce()
	binding := attestationBinding(w, nonce)
	pcr0 := make([]byte, 48)
	pcr1 := make([]byte, 48)
	pcr2 := make([]byte, 48)
	for i := range pcr0 {
		pcr0[i] = byte(i)
		pcr1[i] = byte(i + 1)
		pcr2[i] = byte(i + 2)
	}
	ev := nitroEvidence(t, leafKey, leafDER, caCert.Raw, pcr0, pcr1, pcr2, binding[:], nonce[:], 1700000000000)
	prov, err := NewNitroNSMProvider(NitroNSMConfig{Roots: roots, Now: func() time.Time { return apNow }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := prov.Verify(ev, w, nonce, 5000)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Level != AttestationLevelHardware || res.WorkloadID != w || res.Nonce != nonce {
		t.Fatalf("unexpected result: %+v", res)
	}
	if err := ValidateAttestationResult(res, 5000); err != nil {
		t.Fatalf("validate result: %v", err)
	}
	h := sha256.New()
	h.Write(pcr0)
	h.Write(pcr1)
	h.Write(pcr2)
	var want [32]byte
	copy(want[:], h.Sum(nil))
	if res.Measurement != want {
		t.Fatal("nitro measurement mismatch")
	}
	// Wrong nonce binding fails.
	badNonce := nonce
	badNonce[0] ^= 0xff
	if _, err := prov.Verify(ev, w, badNonce, 5000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected binding failure, got %v", err)
	}
	// Tampered signature fails.
	bad := append([]byte(nil), ev...)
	bad[len(bad)-1] ^= 0x01
	if _, err := prov.Verify(bad, w, nonce, 5000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected signature failure, got %v", err)
	}
	// Untrusted root fails.
	_, _, otherRoots := apCA(t, "other-root")
	provOther, err := NewNitroNSMProvider(NitroNSMConfig{Roots: otherRoots, Now: func() time.Time { return apNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provOther.Verify(ev, w, nonce, 5000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected chain failure, got %v", err)
	}
	// Truncated / garbage evidence fails closed.
	if _, err := prov.Verify([]byte{0xd2, 0x84}, w, nonce, 5000); err == nil {
		t.Fatal("expected malformed evidence failure")
	}
}

// --- TPM 2.0 quote ---------------------------------------------------------

func tpmQuoteEvidence(t *testing.T, key *ecdsa.PrivateKey, binding []byte, pcrDigest []byte) []byte {
	t.Helper()
	att := make([]byte, 0, 256)
	be16 := func(v uint16) { att = binary.BigEndian.AppendUint16(att, v) }
	be32 := func(v uint32) { att = binary.BigEndian.AppendUint32(att, v) }
	be64 := func(v uint64) { att = binary.BigEndian.AppendUint64(att, v) }
	be32(tpmGeneratedValue)
	be32(tpmSTAttestQuote)
	be16(0) // qualifiedSigner empty
	be16(uint16(len(binding)))
	att = append(att, binding...)
	att = append(att, make([]byte, 17)...) // clockInfo
	be64(0)                                // firmwareVersion
	be32(1)                                // selection count
	be16(tpmAlgSHA256)
	att = append(att, 3, 0x01, 0x00, 0x00) // sizeofSelect=3, PCR0 selected
	be16(uint16(len(pcrDigest)))
	att = append(att, pcrDigest...)

	d := sha256.Sum256(att)
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	rb := r.Bytes()
	sb := s.Bytes()
	sig := make([]byte, 0, 4+4+len(rb)+len(sb))
	sig = binary.BigEndian.AppendUint16(sig, tpmAlgECDSA)
	sig = binary.BigEndian.AppendUint16(sig, tpmAlgSHA256)
	sig = binary.BigEndian.AppendUint16(sig, uint16(len(rb)))
	sig = append(sig, rb...)
	sig = binary.BigEndian.AppendUint16(sig, uint16(len(sb)))
	sig = append(sig, sb...)

	out := make([]byte, tpmQuoteEvidenceSize)
	copy(out[0:8], tpmQuoteEvidenceMagic)
	out[8] = 1
	out[9] = 1
	binary.BigEndian.PutUint16(out[10:12], 0)
	binary.BigEndian.PutUint32(out[12:16], uint32(len(att)))
	binary.BigEndian.PutUint32(out[16:20], uint32(len(sig)))
	binary.BigEndian.PutUint32(out[20:24], 0)
	binary.BigEndian.PutUint32(out[24:28], 0)
	out = append(out, att...)
	out = append(out, sig...)
	return out
}

func TestTPMQuoteProvider(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w, nonce := apWorkloadNonce()
	binding := attestationBinding(w, nonce)
	pcrDigest := make([]byte, 32)
	for i := range pcrDigest {
		pcrDigest[i] = byte(0xa0 + i)
	}
	ev := tpmQuoteEvidence(t, key, binding[:], pcrDigest)
	prov, perr := NewTPMQuoteProvider(TPMQuoteConfig{AttestationKeys: []*ecdsa.PublicKey{&key.PublicKey}})
	if perr != nil {
		t.Fatal(perr)
	}
	res, verr := prov.Verify(ev, w, nonce, 9000)
	if verr != nil {
		t.Fatalf("verify: %v", verr)
	}
	if res.Level != AttestationLevelHardware || string(res.Measurement[:]) != string(pcrDigest) {
		t.Fatalf("unexpected tpm result: %+v", res)
	}
	// Wrong extraData binding fails.
	badBinding := binding
	badBinding[0] ^= 0x55
	badEv := tpmQuoteEvidence(t, key, badBinding[:], pcrDigest)
	if _, err := prov.Verify(badEv, w, nonce, 9000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected binding failure, got %v", err)
	}
	// Wrong attestation key fails.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	provOther, perr2 := NewTPMQuoteProvider(TPMQuoteConfig{AttestationKeys: []*ecdsa.PublicKey{&otherKey.PublicKey}})
	if perr2 != nil {
		t.Fatal(perr2)
	}
	if _, err := provOther.Verify(ev, w, nonce, 9000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected signature failure, got %v", err)
	}
	// Tampered attestation fails.
	bad := append([]byte(nil), ev...)
	bad[tpmQuoteEvidenceSize+4] ^= 0x01
	if _, err := prov.Verify(bad, w, nonce, 9000); err == nil {
		t.Fatal("expected tampered attestation failure")
	}
	if _, err := NewTPMQuoteProvider(TPMQuoteConfig{}); err == nil {
		t.Fatal("expected config validation failure")
	}
}

// --- SPIFFE / SPIRE X.509-SVID ---------------------------------------------

func spiffeEvidence(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, leafPub any, leafSigner ed25519.PrivateKey, uri string, workload [16]byte, nonce [16]byte) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	_, leafDER := apLeaf(t, ca, caKey, leafPub, []*url.URL{u})
	msg := append([]byte("RAIL-SVID-PROOF-V1"), workload[:]...)
	msg = append(msg, nonce[:]...)
	sig := ed25519.Sign(leafSigner, msg)
	out := make([]byte, 24)
	copy(out[0:8], spiffeEvidenceMagic)
	out[8] = 1
	out[9] = 1
	binary.BigEndian.PutUint16(out[10:12], 0)
	binary.BigEndian.PutUint32(out[12:16], 1)
	binary.BigEndian.PutUint32(out[16:20], uint32(len(sig)))
	binary.BigEndian.PutUint32(out[20:24], 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(leafDER)))
	out = append(out, leafDER...)
	out = append(out, sig...)
	return out
}

func TestSPIFFESVIDProvider(t *testing.T) {
	caKey, caCert, bundle := apCA(t, "spiffe-test-ca")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri := "spiffe://example.org/ns/default/sa/agent"
	sum := sha256.Sum256([]byte(uri))
	var w [16]byte
	copy(w[:], sum[0:16])
	var nonce [16]byte
	for i := range nonce {
		nonce[i] = byte(0x33 + i)
	}
	ev := spiffeEvidence(t, caCert, caKey, pub, priv, uri, w, nonce)
	prov, perr := NewSPIFFESVIDProvider(SPIFFESVIDConfig{TrustBundle: bundle, TrustDomain: "example.org", Now: func() time.Time { return apNow }})
	if perr != nil {
		t.Fatal(perr)
	}
	res, verr := prov.Verify(ev, w, nonce, 4000)
	if verr != nil {
		t.Fatalf("verify: %v", verr)
	}
	if res.Level != AttestationLevelHardware || res.WorkloadID != w || res.Nonce != nonce {
		t.Fatalf("unexpected spiffe result: %+v", res)
	}
	// Wrong workload fails.
	badW := w
	badW[0] ^= 0xff
	if _, err := prov.Verify(ev, badW, nonce, 4000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected workload binding failure, got %v", err)
	}
	// Wrong nonce proof fails.
	badN := nonce
	badN[0] ^= 0xff
	if _, err := prov.Verify(ev, w, badN, 4000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected proof failure, got %v", err)
	}
	// Wrong trust domain fails.
	provOther, perr2 := NewSPIFFESVIDProvider(SPIFFESVIDConfig{TrustBundle: bundle, TrustDomain: "other.org", Now: func() time.Time { return apNow }})
	if perr2 != nil {
		t.Fatal(perr2)
	}
	if _, err := provOther.Verify(ev, w, nonce, 4000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected trust domain failure, got %v", err)
	}
	// Tampered proof fails.
	bad := append([]byte(nil), ev...)
	bad[len(bad)-1] ^= 0x01
	if _, err := prov.Verify(bad, w, nonce, 4000); err == nil || err.Code != ErrAttestationInvalid {
		t.Fatalf("expected proof failure, got %v", err)
	}
	if _, err := NewSPIFFESVIDProvider(SPIFFESVIDConfig{TrustDomain: "example.org"}); err == nil {
		t.Fatal("expected config validation failure")
	}
}

func TestAttestationVerifierProviders(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpm, perr := NewTPMQuoteProvider(TPMQuoteConfig{AttestationKeys: []*ecdsa.PublicKey{&key.PublicKey}})
	if perr != nil {
		t.Fatal(perr)
	}
	v, verr := NewAttestationVerifier(AttestationVerifierConfig{Providers: []AttestationProvider{tpm}})
	if verr != nil {
		t.Fatal(verr)
	}
	if len(v.Providers()) != 1 || v.Providers()[0] != ProviderTPM20 {
		t.Fatalf("providers: %v", v.Providers())
	}
	w, _ := apWorkloadNonce()
	nonce, _, cerr := v.Challenge(w, 1000)
	if cerr != nil {
		t.Fatal(cerr)
	}
	binding := attestationBinding(w, nonce)
	pcrDigest := make([]byte, 32)
	for i := range pcrDigest {
		pcrDigest[i] = byte(0x60 + i)
	}
	ev := tpmQuoteEvidence(t, key, binding[:], pcrDigest)
	res, rerr := v.VerifyProvider(ProviderTPM20, ev, w, nonce, 2000)
	if rerr != nil {
		t.Fatalf("verify provider: %v", rerr)
	}
	if err := ValidateAttestationResult(res, 2000); err != nil {
		t.Fatalf("validate result: %v", err)
	}
	// Replay of the same nonce fails.
	if _, err := v.VerifyProvider(ProviderTPM20, ev, w, nonce, 2000); err == nil || err.Code != ErrAttestationReplayed {
		t.Fatalf("expected replay failure, got %v", err)
	}
	// Unknown provider fails.
	if _, err := v.VerifyProvider("no-such-provider", ev, w, nonce, 2000); err == nil || err.Code != ErrUnsupportedSubstrate {
		t.Fatalf("expected unsupported provider, got %v", err)
	}
	// Empty providers rejected without keys/measurements.
	if _, err := NewAttestationVerifier(AttestationVerifierConfig{}); err == nil {
		t.Fatal("expected empty verifier config failure")
	}
}
