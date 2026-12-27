// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rail/core"
)

func TestServeCompactReceiptPointers(t *testing.T) {
	dir, cfg := serveProofWorkspace(t, "127.0.0.1:0")
	cfg.CompactReceiptPointers = true
	var lastHeaders []core.UpstreamHeader
	sender := core.NewMemoryStreamingSender(func(up core.UpstreamRequest, data []byte) (core.UpstreamResponse, *core.Error) {
		lastHeaders = append([]core.UpstreamHeader(nil), up.Headers...)
		return core.UpstreamResponse{Status: 201, Headers: []core.EgressHeader{{Name: "content-type", Value: "application/json"}}, Body: []byte(`{"ok":true}`)}, nil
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

	status, decoded, rawText := serveMCPRequest(t, client, ts.URL, `"c1"`, "echo", `{"query":"compact"}`, "idem-compact-1")
	if status != http.StatusOK || decoded == nil {
		t.Fatalf("mcp call: %d %s", status, rawText)
	}
	var refVal string
	for _, h := range lastHeaders {
		if strings.EqualFold(h.Name, core.ClearingHeaderReceipt) {
			t.Fatalf("full clearing receipt header emitted in compact mode")
		}
		if strings.EqualFold(h.Name, core.ClearingHeaderReceiptRef) {
			refVal = string(h.Value)
		}
	}
	if refVal == "" || len(refVal) >= 256 {
		t.Fatalf("missing or oversized Rail-Receipt-Ref: %q", refVal)
	}
	id, digest, perr := core.ParseReceiptRef(refVal)
	if perr != nil {
		t.Fatal(perr)
	}
	resp, gerr := client.Get(ts.URL + core.ReceiptRefPathPrefix + hex.EncodeToString(id[:]))
	if gerr != nil {
		t.Fatal(gerr)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/cbor" {
		t.Fatalf("receipt endpoint: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if len(body) == 0 || len(body) > core.ClearingReceiptMaxBytes {
		t.Fatalf("receipt body size %d", len(body))
	}
	if sha256.Sum256(body) != digest || core.ClearingReceiptID(body) != id {
		t.Fatal("served receipt does not match Rail-Receipt-Ref digest/id")
	}
	trustRaw, _, terr := rt.trustBundle()
	if terr != nil {
		t.Fatal(terr)
	}
	trust, verr := core.VerifyTrustBundle(trustRaw, rt.log.LogPublicKey(), rt.mldsaPub, core.DefaultSuitePolicy())
	if verr != nil {
		t.Fatal(verr)
	}
	ks, kerr := trust.Keys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	policy := core.DefaultSuitePolicy()
	policy.RequireHybrid = true
	if _, _, rerr := core.VerifyClearingReceiptWithKeySet(body, ks, policy, true); rerr != nil {
		t.Fatalf("served receipt failed verification: %v", rerr)
	}
	// Bad ids are rejected strictly; unknown valid ids return 404; POST 405.
	for _, bad := range []string{"short", strings.Repeat("g", 64), strings.ToUpper(hex.EncodeToString(id[:]))} {
		r, err := client.Get(ts.URL + core.ReceiptRefPathPrefix + bad)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad id %q status %d", bad, r.StatusCode)
		}
	}
	unknown := strings.Repeat("a", 64)
	r, err := client.Get(ts.URL + core.ReceiptRefPathPrefix + unknown)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id status %d", r.StatusCode)
	}
	reqPost, _ := http.NewRequest(http.MethodPost, ts.URL+core.ReceiptRefPathPrefix+hex.EncodeToString(id[:]), nil)
	rp, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	rp.Body.Close()
	if rp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status %d", rp.StatusCode)
	}
}
