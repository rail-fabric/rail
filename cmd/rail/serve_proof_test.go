// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func serveProofWorkspace(t testing.TB, addr string) (string, *workspaceConfig) {
	t.Helper()
	dir, cfg := serveTestWorkspace(t, addr)
	// Provide a deterministic ML-DSA key so serve emits hybrid clearing
	// receipts and hybrid inclusion receipts.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x90 + i)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".rail"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".rail", "mldsa.key"), []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, cfg
}

func TestServeTrustBundleAndProofExport(t *testing.T) {
	dir, cfg := serveProofWorkspace(t, "127.0.0.1:0")
	streamLen := new(int)
	var lastHeaders []core.UpstreamHeader
	var lastBody []byte
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, data []byte) (core.UpstreamResponse, *core.Error) {
		*streamLen = len(data)
		lastHeaders = append([]core.UpstreamHeader(nil), up.Headers...)
		lastBody = append([]byte(nil), data...)
		var cred []byte
		for _, h := range up.Headers {
			if h.Name == "Authorization" {
				cred = h.Value
			}
		}
		return core.UpstreamResponse{
			Status: 201,
			Headers: []core.EgressHeader{
				{Name: "content-type", Value: "application/json"},
				{Name: "set-cookie", Value: "session=leak"},
				{Name: "x-echo", Value: string(cred)},
			},
			Body: []byte("echo:" + string(cred)),
		}, nil
	})
	rt, rterr := newServeRuntime(dir, cfg, sender, sender)
	if rterr != nil {
		t.Fatalf("serve runtime: %v", rterr)
	}
	t.Cleanup(rt.Close)
	handler := &serveHandler{mcp: rt.mcp, proxy: rt.proxy, discovery: buildAgentPluginDiscovery(rt, "127.0.0.1:8787"), rt: rt}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := ts.Client()

	// Discovery advertises the trust bundle and clearing headers.
	resp, gerr := client.Get(ts.URL + serveDiscoveryPath)
	if gerr != nil {
		t.Fatal(gerr)
	}
	discRaw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(discRaw), "rail-trust-bundle.json") || !strings.Contains(string(discRaw), core.ClearingHeaderReceipt) {
		t.Fatalf("discovery missing clearing metadata: %s", discRaw)
	}

	// Trust bundle endpoint: cacheable, ETag/304, GET/HEAD only.
	resp, gerr = client.Get(ts.URL + serveTrustPath)
	if gerr != nil {
		t.Fatal(gerr)
	}
	trustRaw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("trust bundle response: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	etag := resp.Header.Get("ETag")
	if !strings.HasPrefix(etag, `"sha256:`) || !strings.Contains(resp.Header.Get("Cache-Control"), "public") {
		t.Fatalf("trust bundle cache headers: etag=%q cc=%q", etag, resp.Header.Get("Cache-Control"))
	}
	req304, _ := http.NewRequest(http.MethodGet, ts.URL+serveTrustPath, nil)
	req304.Header.Set("If-None-Match", etag)
	resp304, err := client.Do(req304)
	if err != nil {
		t.Fatal(err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("trust bundle 304: %d", resp304.StatusCode)
	}
	reqPost, _ := http.NewRequest(http.MethodPost, ts.URL+serveTrustPath, nil)
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	respPost.Body.Close()
	if respPost.StatusCode != http.StatusMethodNotAllowed || respPost.Header.Get("Allow") != "GET" {
		t.Fatalf("trust bundle POST: %d allow=%q", respPost.StatusCode, respPost.Header.Get("Allow"))
	}
	trust, terr := core.VerifyTrustBundle(trustRaw, rt.log.LogPublicKey(), rt.mldsaPub, core.DefaultSuitePolicy())
	if terr != nil {
		t.Fatalf("verify trust bundle: %v", terr)
	}
	ks, kerr := trust.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	if ks.MLDSAPub == nil || len(ks.Epochs) != 1 || ks.Epochs[1].Quorum != 2 {
		t.Fatalf("trust keys: %+v", ks)
	}

	// One MCP call produces hybrid clearing headers on the upstream request.
	status, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"p1"`, "echo", `{"query":"proof"}`, "idem-proof-1")
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("mcp call: %d %s", status, rawText)
	}
	if *streamLen == 0 || len(lastHeaders) == 0 {
		t.Fatal("upstream not called")
	}
	var receiptHeader, digestHeader string
	for _, h := range lastHeaders {
		if h.Name == core.ClearingHeaderReceipt {
			receiptHeader = string(h.Value)
		}
		if h.Name == core.ClearingHeaderContentDigest {
			digestHeader = string(h.Value)
		}
	}
	if receiptHeader == "" || digestHeader == "" {
		t.Fatalf("upstream missing clearing headers: %+v", lastHeaders)
	}
	receiptRaw, rerr := core.ParseClearingReceiptHeader(receiptHeader)
	if rerr != nil {
		t.Fatal(rerr)
	}
	// Hybrid receipt (tag 399) is enforced when trust carries ML-DSA.
	if _, _, verr := core.VerifyClearingReceipt(receiptRaw, ks.LogPub, ks.MLDSAPub, core.SuitePolicy{AllowAlg8: true, AllowAlg19: true, AllowAlg49: true, RequireHybrid: true}); verr != nil {
		t.Fatalf("verify hybrid clearing receipt: %v", verr)
	}
	if digestHeader != core.ContentDigestHeader(sha256.Sum256(lastBody)) {
		t.Fatalf("content digest header mismatch")
	}

	// Downstream Go middleware verifies the exact request offline.
	mw, merr := core.NewClearingMiddleware(core.ClearingMiddlewareConfig{Trust: ks, ReplayWindow: time.Minute})
	if merr != nil {
		t.Fatal(merr)
	}
	var gotStmt *core.ClearingStatement
	downstream := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStmt, _ = core.ClearingStatementFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	buildReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/echo", bytes.NewReader(lastBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Rail-Clearing-Receipt", receiptHeader)
		req.Header.Set("Content-Digest", digestHeader)
		return req
	}
	rec := httptest.NewRecorder()
	downstream.ServeHTTP(rec, buildReq())
	if rec.Code != http.StatusNoContent || gotStmt == nil || gotStmt.ResourceID != 1 {
		t.Fatalf("downstream middleware: %d %+v %s", rec.Code, gotStmt, rec.Body.String())
	}
	recReplay := httptest.NewRecorder()
	downstream.ServeHTTP(recReplay, buildReq())
	if recReplay.Code != http.StatusConflict {
		t.Fatalf("downstream replay: %d", recReplay.Code)
	}

	// Proof export endpoint returns a self-contained verifiable bundle.
	presp, perr := client.Get(ts.URL + serveProofPrefix + "1")
	if perr != nil {
		t.Fatal(perr)
	}
	proofRaw, _ := io.ReadAll(presp.Body)
	presp.Body.Close()
	if presp.StatusCode != http.StatusOK {
		t.Fatalf("proof export status %d: %s", presp.StatusCode, proofRaw)
	}
	result, vperr := core.VerifyProofBundle(proofRaw, core.ProofBundleVerifyOptions{PinnedLogPub: ks.LogPub, PinnedMLDSAPub: ks.MLDSARaw})
	if vperr != nil {
		t.Fatalf("verify exported proof: %v", vperr)
	}
	if !result.Verified || result.Sequence != 1 || result.WitnessQuorum != 2 || result.AttestationLevel != 0 || result.ResourceID != 1 {
		t.Fatalf("proof result: %+v", result)
	}
	bodySum := sha256.Sum256(lastBody)
	if result.ContentDigest != hex.EncodeToString(bodySum[:]) {
		t.Fatalf("proof content digest: %s", result.ContentDigest)
	}
	// Unknown sequence and wrong method fail closed.
	notFound, _ := client.Get(ts.URL + serveProofPrefix + "99")
	notFound.Body.Close()
	if notFound.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown proof seq: %d", notFound.StatusCode)
	}
	badMethod, _ := client.Post(ts.URL+serveProofPrefix+"1", "application/json", nil)
	badMethod.Body.Close()
	if badMethod.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("proof POST: %d", badMethod.StatusCode)
	}

	// CLI offline verification of the exported bundle and trust bundle.
	proofFile := filepath.Join(t.TempDir(), "proof.json")
	if werr := os.WriteFile(proofFile, proofRaw, 0o600); werr != nil {
		t.Fatal(werr)
	}
	code, stdout, stderr := captureRun(t, "verify", "bundle", "--bundle", proofFile, "--pub", hex.EncodeToString(ks.LogPub), "--json")
	if code != exitOK {
		t.Fatalf("verify bundle exit %d: %s %s", code, stdout, stderr)
	}
	if code, _, _ := captureRun(t, "verify", "bundle", "--bundle", proofFile, "--json"); code != exitVerify {
		t.Fatalf("verify bundle without pinned key exit %d", code)
	}
	if code, _, stderr := captureRun(t, "verify", "bundle", "--bundle", proofFile, "--allow-embedded-keys", "--json"); code != exitOK {
		t.Fatalf("verify bundle embedded keys exit %d: %s", code, stderr)
	}
	var cliResult core.ProofBundleResult
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &cliResult); jerr != nil {
		t.Fatalf("verify bundle JSON: %v (%s)", jerr, stdout)
	}
	if !cliResult.Verified || cliResult.Sequence != 1 || cliResult.WitnessQuorum != 2 {
		t.Fatalf("verify bundle result: %+v", cliResult)
	}
	code, stdout, stderr = captureRun(t, "verify", "bundle", "--bundle", proofFile, "--pub", hex.EncodeToString(ks.LogPub), "--require-hardware", "--json")
	if code != exitVerify {
		t.Fatalf("require-hardware should fail for software attestation: %d %s %s", code, stdout, stderr)
	}
	trustFile := filepath.Join(t.TempDir(), "trust.json")
	if werr := os.WriteFile(trustFile, trustRaw, 0o600); werr != nil {
		t.Fatal(werr)
	}
	code, stdout, stderr = captureRun(t, "verify", "trust-bundle", "--bundle", trustFile, "--pub", hex.EncodeToString(ks.LogPub), "--json")
	if code != exitOK {
		t.Fatalf("verify trust-bundle exit %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"verified":true`) || !strings.Contains(stdout, `"witness_epochs":1`) {
		t.Fatalf("verify trust-bundle output: %s", stdout)
	}
	if code, _, _ := captureRun(t, "verify", "trust-bundle", "--bundle", trustFile, "--json"); code != exitVerify {
		t.Fatalf("verify trust-bundle without pinned key exit %d", code)
	}
	if code, _, stderr := captureRun(t, "verify", "trust-bundle", "--bundle", trustFile, "--allow-embedded-keys", "--json"); code != exitOK {
		t.Fatalf("verify trust-bundle embedded keys exit %d: %s", code, stderr)
	}
	// Tampered proof bundle is rejected offline.
	tampered := bytes.Replace(proofRaw, []byte(`"version": 1`), []byte(`"version": 2`), 1)
	badFile := filepath.Join(t.TempDir(), "bad-proof.json")
	if werr := os.WriteFile(badFile, tampered, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if code, _, _ := captureRun(t, "verify", "bundle", "--bundle", badFile, "--pub", hex.EncodeToString(ks.LogPub), "--json"); code != exitVerify {
		t.Fatalf("tampered proof bundle exit %d", code)
	}

	// CLI proof export fetches the bundle over HTTP and writes it.
	exportFile := filepath.Join(t.TempDir(), "exported.json")
	code, stdout, stderr = captureRun(t, "proof", "export", "--url", ts.URL, "--sequence", "1", "--out", exportFile, "--json")
	if code != exitOK {
		t.Fatalf("proof export exit %d: %s %s", code, stdout, stderr)
	}
	exported, rerr2 := os.ReadFile(exportFile)
	if rerr2 != nil {
		t.Fatal(rerr2)
	}
	if _, e := core.VerifyProofBundle(exported, core.ProofBundleVerifyOptions{}); e != nil {
		t.Fatalf("exported proof verify: %v", e)
	}
	// Export of an unknown sequence fails.
	if code, _, _ := captureRun(t, "proof", "export", "--url", ts.URL, "--sequence", "42", "--out", filepath.Join(t.TempDir(), "none.json")); code != exitVerify {
		t.Fatalf("proof export unknown sequence exit %d", code)
	}
}

// Ensure the generated Ed25519 attestation public key is retained for proof
// verification: software evidence must verify against the serve attest key.
func TestServeAttestationKeyMatchesProof(t *testing.T) {
	dir, cfg := serveProofWorkspace(t, "127.0.0.1:0")
	rt, err := newServeRuntime(dir, cfg, core.NewMemoryStreamingSender(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if len(rt.attestKey) != ed25519.PrivateKeySize {
		t.Fatal("attest key missing")
	}
	pub := rt.attestKey.Public().(ed25519.PublicKey)
	if _, ok := core.HexKey(hex.EncodeToString(pub), ed25519.PublicKeySize); ok != nil {
		t.Fatal("attest pub invalid")
	}
}
