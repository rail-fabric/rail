// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLearnChildHelper(t *testing.T) {
	var target string
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			target = a
		}
	}
	if target == "" {
		t.Skip("helper process only")
	}
	proxyRaw := os.Getenv("HTTP_PROXY")
	pu, err := url.Parse(proxyRaw)
	if err != nil || pu.Scheme == "" {
		t.Fatalf("missing/invalid HTTP_PROXY: %q", proxyRaw)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(target + fmt.Sprintf("/get-%d", i))
		if err != nil {
			t.Fatalf("GET through learn proxy: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	resp, err := client.Post(target+"/post", "application/json", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatalf("POST through learn proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	fmt.Println("learn-child-done")
	os.Exit(0)
}

func TestLearnRecordsTrafficAndWritesCompilablePolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	outToml := filepath.Join(ws, "learned.toml")
	code, stdout, stderr := captureRun(t, "learn", "--workspace", ws, "--out", outToml, "--json", "--",
		os.Args[0], "-test.run=^TestLearnChildHelper$", srv.URL)
	if code != exitOK {
		t.Fatalf("learn exit %d: %s %s", code, stdout, stderr)
	}
	var out learnOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("learn json: %v: %q", err, stdout)
	}
	if out.TotalRequests != 3 {
		t.Fatalf("total_requests = %d, want 3: %+v", out.TotalRequests, out)
	}
	if len(out.Observed) != 1 {
		t.Fatalf("observed = %+v", out.Observed)
	}
	obs := out.Observed[0]
	if obs.Host != "127.0.0.1" || obs.Methods["GET"] != 2 || obs.Methods["POST"] != 1 {
		t.Fatalf("unexpected observation: %+v", obs)
	}
	_ = u
	reportRaw, err := os.ReadFile(filepath.Join(ws, ".rail", "learn.json"))
	if err != nil {
		t.Fatalf(".rail/learn.json missing: %v", err)
	}
	var report learnReport
	if err := json.Unmarshal(reportRaw, &report); err != nil || report.TotalRequests != 3 {
		t.Fatalf("learn.json invalid: %v: %s", err, reportRaw)
	}
	learned, err := os.ReadFile(outToml)
	if err != nil {
		t.Fatalf("learned policy missing: %v", err)
	}
	if !strings.Contains(string(learned), "# observed_host: 127.0.0.1:") {
		t.Fatalf("learned policy missing observed host comment:\n%s", learned)
	}
	ccode, cout, cerr := captureRun(t, "policy", "compile", "--file", outToml, "--json")
	if ccode != exitOK {
		t.Fatalf("policy compile exit %d: %s %s", ccode, cout, cerr)
	}
	if !strings.Contains(cout, `"compiled":true`) {
		t.Fatalf("policy compile output: %s", cout)
	}
}

func TestLearnDefaultOutputDoesNotClobberExistingRailTOML(t *testing.T) {
	ws := t.TempDir()
	existing := "# user rail.toml\nexisting = true\n"
	if err := os.WriteFile(filepath.Join(ws, "rail.toml"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureRun(t, "learn", "--workspace", ws, "--json", "--",
		os.Args[0], "-test.run=^TestLearnChildHelper$")
	if code != exitOK {
		t.Fatalf("learn exit %d: %s %s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(ws, "rail.learned.toml")); err != nil {
		t.Fatalf("rail.learned.toml not written: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(ws, "rail.toml"))
	if string(got) != existing {
		t.Fatalf("existing rail.toml was clobbered: %q", got)
	}
	code, stdout, stderr = captureRun(t, "learn", "--workspace", ws, "--force", "--json", "--",
		os.Args[0], "-test.run=^TestLearnChildHelper$")
	if code != exitOK {
		t.Fatalf("learn --force exit %d: %s %s", code, stdout, stderr)
	}
	got, _ = os.ReadFile(filepath.Join(ws, "rail.toml"))
	if string(got) == existing || !strings.Contains(string(got), "policy_epoch = 1") {
		t.Fatalf("rail.toml not overwritten with --force: %q", got)
	}
}
