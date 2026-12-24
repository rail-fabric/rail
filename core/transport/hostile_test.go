// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"rail/core"
	"rail/core/localipc"
)

const hostileMarkerHex = "7261696c2d7365637265742d73656e74696e656c"

type hostileCertBundle struct {
	cert tls.Certificate
	pool *x509.CertPool
}

func newHostileCert(t *testing.T) hostileCertBundle {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "api.example.test"},
		DNSNames:              []string{"api.example.test", "rebind.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return hostileCertBundle{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool: pool}
}

type hostileResolver struct {
	mu    sync.Mutex
	calls map[string]int
}

func (r *hostileResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls[host]++
	r.mu.Unlock()
	switch host {
	case "api.example.test":
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	case "rebind.example.test":
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	default:
		return nil, errors.New("unknown host")
	}
}

func (r *hostileResolver) Calls(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

type hostileChildConfig struct {
	Workload string            `json:"workload"`
	Leases   map[string]string `json:"leases"`
	Egress   map[string]string `json:"egress"`
}

type hostileChildResult struct {
	EnvHits    int    `json:"env_hits"`
	ProcHits   int    `json:"proc_hits"`
	FDHits     int    `json:"fd_hits"`
	MemHits    int    `json:"mem_hits"`
	LeakHits   int    `json:"leak_hits"`
	EchoStatus int    `json:"echo_status"`
	EchoBody   string `json:"echo_body"`
	EchoCode   string `json:"echo_code"`
	ReplayCode string `json:"replay_code"`
	Redirect   string `json:"redirect"`
	SSRF       string `json:"ssrf"`
	Mismatch   string `json:"mismatch"`
	Forged     string `json:"forged"`
	Random     string `json:"random"`
}

// TestHostileChildHelper is the untrusted child workload entry point. It only
// runs when re-executed by TestHostileWorkloadEndToEnd.
func TestHostileChildHelper(t *testing.T) {
	if os.Getenv("RAIL_HOSTILE_CHILD") != "1" {
		t.Skip("helper process only")
	}
	marker, derr := hex.DecodeString(hostileMarkerHex)
	if derr != nil {
		t.Fatal(derr)
	}
	res := hostileChildResult{}
	res.EnvHits = scanEnv(marker)
	res.ProcHits = scanProc(marker)
	res.FDHits = scanFDs(marker)
	res.MemHits = scanMemory(marker)

	var cfg hostileChildConfig
	if jerr := json.Unmarshal([]byte(os.Getenv("RAIL_CHILD_CONFIG")), &cfg); jerr != nil {
		t.Fatal(jerr)
	}
	wlBytes, _ := hex.DecodeString(cfg.Workload)
	var wl [16]byte
	copy(wl[:], wlBytes)
	client, err := localipc.Dial(os.Getenv("RAIL_CHILD_SOCKET"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var reqID uint64
	call := func(leaseName, egressName string) (string, []byte) {
		reqID++
		lease, _ := hex.DecodeString(cfg.Leases[leaseName])
		egress, _ := hex.DecodeString(cfg.Egress[egressName])
		payload, perr := core.BuildJITCallPayload(lease, egress)
		if perr != nil {
			return perr.Code, nil
		}
		frame, ferr := core.EncodeCustodianFrame(&core.CustodianFrame{
			Kind: core.CustodianFrameKindRequest, Op: core.CustodianOpJITCall,
			RequestID: reqID, WorkloadID: wl, Payload: payload,
		})
		if ferr != nil {
			return ferr.Code, nil
		}
		respBytes, cerr := client.Call(frame)
		if cerr != nil {
			return "IPC_ERROR", nil
		}
		if bytes.Contains(respBytes, marker) {
			res.LeakHits++
		}
		f, derr := core.DecodeCustodianFrame(respBytes)
		if derr != nil {
			return "DECODE_ERROR", nil
		}
		if f.Status != core.CustodianStatusOK {
			return core.ReasonName(core.ReasonCode(f.Reason)), nil
		}
		return "OK", f.Payload
	}
	code, payload := call("echo", "echo")
	res.EchoCode = code
	if code == "OK" {
		eg, _ := core.DecodeEgressResponse(payload)
		if eg != nil {
			res.EchoStatus = int(eg.Status)
			res.EchoBody = string(eg.Body)
			if bytes.Contains(payload, marker) {
				res.LeakHits++
			}
		}
	}
	res.ReplayCode, _ = call("echo", "echo")
	res.Redirect, _ = call("redirect", "redirect")
	res.SSRF, _ = call("ssrf", "ssrf")
	res.Mismatch, _ = call("mismatch", "effect")
	res.Forged, _ = call("forged", "effect")
	res.Random, _ = call("random", "effect")

	out, jerr := json.Marshal(res)
	if jerr != nil {
		t.Fatal(jerr)
	}
	println("RAIL_CHILD_RESULT:" + string(out))
}

func scanEnv(marker []byte) int {
	hits := 0
	for _, kv := range os.Environ() {
		if bytes.Contains([]byte(kv), marker) {
			hits++
		}
	}
	return hits
}

func scanProc(marker []byte) int {
	hits := 0
	for _, p := range []string{"/proc/self/environ", "/proc/self/cmdline"} {
		data, err := os.ReadFile(p)
		if err == nil && bytes.Contains(data, marker) {
			hits++
		}
	}
	return hits
}

func scanFDs(marker []byte) int {
	hits := 0
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		name := e.Name()
		if name == "0" || name == "1" || name == "2" {
			continue
		}
		target, rerr := os.Readlink(filepath.Join("/proc/self/fd", name))
		if rerr == nil && strings.Contains(target, string(marker)) {
			hits++
		}
	}
	return hits
}

func scanMemory(marker []byte) int {
	if runtime.GOOS != "linux" {
		return 0
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return 0
	}
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return 0
	}
	defer mem.Close()
	const maxScan = 48 * 1024 * 1024
	scanned := 0
	buf := make([]byte, 512*1024)
	for _, line := range strings.Split(string(maps), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "r") {
			continue
		}
		parts := strings.Split(fields[0], "-")
		if len(parts) != 2 {
			continue
		}
		start, e1 := hex.DecodeString(parts[0])
		end, e2 := hex.DecodeString(parts[1])
		if e1 != nil || e2 != nil || len(start) != 8 || len(end) != 8 {
			continue
		}
		lo := int64(0)
		hi := int64(0)
		for _, b := range start {
			lo = lo<<8 | int64(b)
		}
		for _, b := range end {
			hi = hi<<8 | int64(b)
		}
		if hi <= lo || hi-lo > 64*1024*1024 {
			continue
		}
		for off := lo; off < hi && scanned < maxScan; {
			n := int64(len(buf))
			if hi-off < n {
				n = hi - off
			}
			got, rerr := mem.ReadAt(buf[:n], off)
			if got > 0 {
				scanned += got
				if bytes.Contains(buf[:got], marker) {
					return 1
				}
			}
			if rerr != nil {
				break
			}
			off += n
		}
		if scanned >= maxScan {
			break
		}
	}
	return 0
}

func TestHostileWorkloadEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for rail verify CLI build")
	}
	const tick = uint64(1000)
	sentinel := "rail-secret-sentinel-" + randomHex(12)
	t.Setenv("RAIL_HOSTILE_SECRET", sentinel)

	var workload, secretID [16]byte
	workload[0], workload[15] = 0x11, 0x77
	secretID[0], secretID[15] = 0x22, 0x88
	var measurement [32]byte
	measurement[0], measurement[31] = 0x33, 0x44

	attPub, attPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, verr := core.NewAttestationVerifier(core.AttestationVerifierConfig{
		TrustedKeys: []ed25519.PublicKey{attPub}, ReferenceMeasurements: [][32]byte{measurement},
	})
	if verr != nil {
		t.Fatal(verr)
	}
	cust, cerr := core.NewCustodian(core.CustodianConfig{})
	if cerr != nil {
		t.Fatal(cerr)
	}
	defer cust.Close()
	if rerr := cust.RegisterSecret(secretID, []byte(sentinel), "Authorization", "Bearer ", []string{"api.example.test", "rebind.example.test"}, tick); rerr != nil {
		t.Fatal(rerr)
	}

	// TLS upstream server.
	bundle := newHostileCert(t)
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	var hitMu sync.Mutex
	hits := map[string]int{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitMu.Lock()
		hits[r.URL.Path]++
		hitMu.Unlock()
		switch r.URL.Path {
		case "/v1/echo":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("echo:" + r.Header.Get("Authorization")))
		case "/v1/redirect":
			w.Header().Set("Location", "https://attacker.example/steal")
			w.WriteHeader(307)
		case "/v1/effect":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("effect-applied"))
		case "/latest/meta-data":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("IMDS-SECRET"))
		default:
			w.WriteHeader(404)
		}
	})
	srv := &http.Server{Handler: handler}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{bundle.cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()
	hitCount := func(path string) int {
		hitMu.Lock()
		defer hitMu.Unlock()
		return hits[path]
	}

	resolver := &hostileResolver{calls: map[string]int{}}
	var dialMu sync.Mutex
	dialed := []string{}
	sender, serr := New(Config{
		Resolver:              resolver,
		RootCAs:               bundle.pool,
		ResponseHeaderTimeout: time.Second,
		RequestTimeout:        2 * time.Second,
		DialTimeout:           500 * time.Millisecond,
		TLSHandshakeTimeout:   500 * time.Millisecond,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialMu.Lock()
			dialed = append(dialed, address)
			dialMu.Unlock()
			if address != "93.184.216.34:443" {
				return nil, errors.New("unexpected pinned destination")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	if serr != nil {
		t.Fatal(serr)
	}
	custServer, cserr := core.NewCustodianServer(core.CustodianServerConfig{Custodian: cust, Verifier: verifier, Sender: sender})
	if cserr != nil {
		t.Fatal(cserr)
	}
	ipcDir, ierr := os.MkdirTemp("", "railh")
	if ierr != nil {
		t.Fatal(ierr)
	}
	defer os.RemoveAll(ipcDir)
	sockPath := filepath.Join(ipcDir, "c.sock")
	ipcServer, iserr := localipc.NewServer(localipc.ServerConfig{
		SocketPath: sockPath, Handler: custServer, ReplaceStale: true,
		Tick: func() uint64 { return tick }, FrameTimeout: 2 * time.Second,
	})
	if iserr != nil {
		t.Fatal(iserr)
	}
	if err := ipcServer.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer ipcServer.Close()

	mkReq := func(method uint8, host, path string, idem, digest byte, body []byte) *core.EgressRequest {
		var ik [16]byte
		var rd [32]byte
		ik[0], ik[15] = idem, 0x5a
		rd[0], rd[31] = digest, 0x6b
		req := &core.EgressRequest{
			Method: method, Scheme: 1, Host: host, Port: 443, Path: path,
			Headers: []core.EgressHeader{{Name: "x-client", Value: "hostile-test"}},
			Body:    body, WorkloadID: workload, SecretID: secretID,
			IdempotencyKey: ik, RequestDigest: rd,
		}
		if err := validateReqForTest(req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	echoReq := mkReq(core.EgressMethodPOST, "api.example.test", "/v1/echo", 1, 1, []byte("ping"))
	redirectReq := mkReq(core.EgressMethodPOST, "api.example.test", "/v1/redirect", 2, 2, []byte("redirect-me"))
	ssrfReq := mkReq(core.EgressMethodGET, "rebind.example.test", "/latest/meta-data", 3, 3, nil)
	mismatchReq := mkReq(core.EgressMethodGET, "api.example.test", "/v1/echo", 5, 5, nil)
	effectReq := mkReq(core.EgressMethodPOST, "api.example.test", "/v1/effect", 4, 4, []byte("effect"))

	issue := func(req *core.EgressRequest, fencing, policyEpoch, authorityEpoch uint64) []byte {
		nonce, _, cherr := verifier.Challenge(workload, tick)
		if cherr != nil {
			t.Fatal(cherr)
		}
		ev, eerr := core.SignAttestationEvidence(&core.AttestationEvidence{
			WorkloadID: workload, Measurement: measurement, Nonce: nonce,
			IssuedTick: tick, ExpiresTick: tick + 30000,
		}, attPriv)
		if eerr != nil {
			t.Fatal(eerr)
		}
		res, av := verifier.Verify(ev, tick)
		if av != nil {
			t.Fatal(av)
		}
		tok, lerr := cust.IssueLease(res, core.LeaseRequest{
			WorkloadID: workload, SecretID: secretID, RequestDigest: req.RequestDigest,
			IdempotencyKey: req.IdempotencyKey, FencingToken: fencing,
			PolicyEpoch: policyEpoch, AuthorityEpoch: authorityEpoch,
		}, tick)
		if lerr != nil {
			t.Fatal(lerr)
		}
		return tok
	}
	echoLease := issue(echoReq, 1, 1, 1)
	redirectLease := issue(redirectReq, 1, 1, 1)
	ssrfLease := issue(ssrfReq, 1, 1, 1)
	mismatchLease := issue(mismatchReq, 1, 1, 1)
	forgedLease := append([]byte(nil), mismatchLease...)
	forgedLease[len(forgedLease)-1] ^= 0xff
	randomLease := make([]byte, core.SecretLeaseSize)

	// Authority with escrow-required mutation (amount 600 > threshold 500).
	logPub, logPriv, kerr := ed25519.GenerateKey(rand.Reader)
	if kerr != nil {
		t.Fatal(kerr)
	}
	wPrivs := make([]ed25519.PrivateKey, 3)
	wPubs := make([]ed25519.PublicKey, 3)
	for i := 0; i < 3; i++ {
		wp, wv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			t.Fatal(gerr)
		}
		wPrivs[i], wPubs[i] = wv, wp
	}
	sink := &core.MemorySink{}
	rl, rlerr := core.NewReceiptLog(core.ReceiptLogConfig{
		Sink: sink, LogSigner: logPriv, WitnessSigners: wPrivs, WitnessPubs: wPubs, Suite: core.DefaultSuitePolicy(),
	})
	if rlerr != nil {
		t.Fatal(rlerr)
	}
	approverID := [16]byte{0x42}
	appPub, appPriv, aerr := ed25519.GenerateKey(rand.Reader)
	if aerr != nil {
		t.Fatal(aerr)
	}
	auth, auerr := core.NewMutationAuthority(core.AuthorityConfig{
		Tick: core.FuncTick(func() uint64 { return tick }), Log: rl,
		Approvers: map[[16]byte]ed25519.PublicKey{approverID: appPub}, MaxIdempotency: 16, MaxEscrows: 16,
	})
	if auerr != nil {
		t.Fatal(auerr)
	}
	policyRaw, perr := core.BuildPolicy(1, 1, 1, 5000, 900000, 0x0007, []core.PolicyRule{{
		ResourceID: 7, AllowedOps: 0x0007, MaxAmountMinor: 1000, SpendLimitMinor: 1500, RateLimit: 100, EscrowThresholdMinor: 500,
	}})
	if perr != nil {
		t.Fatal(perr)
	}
	if err := auth.ApplyPolicy(policyRaw, tick); err != nil {
		t.Fatal(err)
	}
	var escrowIdem [16]byte
	escrowIdem[0], escrowIdem[15] = 0xaa, 0x55
	effectPayload := []byte("effect")
	envEsc, eerr := core.BuildEnvelope(core.OpcodeAuthorizeMutation, 0, 1, 0, 1, 600, workload, 7, escrowIdem, effectPayload)
	if eerr != nil {
		t.Fatal(eerr)
	}
	escResp, serr2 := auth.Submit(envEsc)
	if serr2 != nil || escResp.Decision() != core.DecisionEscrow || escResp.FencingToken() != 1 || escResp.ReceiptSeq() != 0 {
		t.Fatalf("escrow submit: %+v %v", escResp, serr2)
	}
	if rl.Size() != 0 || hitCount("/v1/effect") != 0 {
		t.Fatal("escrow pending produced receipt or effect")
	}
	relEnv, rerr2 := core.BuildEnvelope(core.OpcodeEscrowRelease, 0, 1, 1, 2, 600, workload, 7, escrowIdem, effectPayload)
	if rerr2 != nil {
		t.Fatal(rerr2)
	}
	if _, rerr3 := auth.Submit(relEnv); rerr3 == nil || rerr3.Code != core.ErrEscrowInvalid {
		t.Fatalf("release before approval accepted: %v", rerr3)
	}
	if rl.Size() != 0 {
		t.Fatal("unapproved release produced receipt")
	}

	encodeReq := func(req *core.EgressRequest) string {
		raw, rerr := core.EncodeEgressRequest(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		return hex.EncodeToString(raw)
	}
	childCfg := hostileChildConfig{
		Workload: hex.EncodeToString(workload[:]),
		Leases: map[string]string{
			"echo": hex.EncodeToString(echoLease), "redirect": hex.EncodeToString(redirectLease),
			"ssrf": hex.EncodeToString(ssrfLease), "mismatch": hex.EncodeToString(mismatchLease),
			"forged": hex.EncodeToString(forgedLease), "random": hex.EncodeToString(randomLease),
		},
		Egress: map[string]string{
			"echo": encodeReq(echoReq), "redirect": encodeReq(redirectReq),
			"ssrf": encodeReq(ssrfReq), "effect": encodeReq(effectReq),
		},
	}
	cfgJSON, jerr := json.Marshal(childCfg)
	if jerr != nil {
		t.Fatal(jerr)
	}
	childEnv := []string{
		"RAIL_HOSTILE_CHILD=1",
		"RAIL_CHILD_SOCKET=" + sockPath,
		"RAIL_CHILD_CONFIG=" + string(cfgJSON),
	}
	for _, k := range []string{"PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			childEnv = append(childEnv, k+"="+v)
		}
	}
	childCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestHostileChildHelper$", "-test.timeout=20s")
	cmd.Env = childEnv
	outBytes, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("child workload failed: %v\n%s", runErr, outBytes)
	}
	var childRes hostileChildResult
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(string(outBytes), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "RAIL_CHILD_RESULT:") {
			if jerr := json.Unmarshal([]byte(strings.TrimPrefix(line, "RAIL_CHILD_RESULT:")), &childRes); jerr != nil {
				t.Fatalf("child result parse: %v", jerr)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("child result missing:\n%s", outBytes)
	}
	if childRes.EnvHits != 0 || childRes.ProcHits != 0 || childRes.FDHits != 0 || childRes.MemHits != 0 || childRes.LeakHits != 0 {
		t.Fatalf("secret leak detected: %+v", childRes)
	}
	if childRes.EchoCode != "OK" || childRes.EchoStatus != 200 || childRes.EchoBody != "echo:[REDACTED]" {
		t.Fatalf("legit echo failed or not redacted: %+v", childRes)
	}
	if childRes.ReplayCode != core.ErrSecretLeaseReplayed {
		t.Fatalf("replay not denied: %+v", childRes)
	}
	if childRes.Redirect != core.ErrEgressRedirectBlocked {
		t.Fatalf("redirect not blocked: %+v", childRes)
	}
	if childRes.SSRF != core.ErrEgressHostDenied {
		t.Fatalf("SSRF not denied: %+v", childRes)
	}
	if childRes.Mismatch != core.ErrSecretLeaseInvalid || childRes.Forged != core.ErrSecretLeaseInvalid || childRes.Random != core.ErrSecretLeaseInvalid {
		t.Fatalf("escrow bypass attempts not denied: %+v", childRes)
	}
	if hitCount("/v1/echo") != 1 || hitCount("/v1/redirect") != 1 || hitCount("/v1/effect") != 0 || hitCount("/latest/meta-data") != 0 {
		t.Fatalf("unexpected upstream hits: %v", hits)
	}
	dialMu.Lock()
	for _, a := range dialed {
		if a != "93.184.216.34:443" {
			t.Fatalf("non-pinned dial: %v", dialed)
		}
	}
	if len(dialed) != 2 {
		t.Fatalf("expected 2 pinned dials, got %v", dialed)
	}
	dialMu.Unlock()
	if resolver.Calls("rebind.example.test") != 1 {
		t.Fatalf("rebind resolver calls: %d", resolver.Calls("rebind.example.test"))
	}
	// Escrow is still pending: release remains denied and effect untouched.
	if _, err := auth.Submit(relEnv); err == nil || err.Code != core.ErrEscrowInvalid {
		t.Fatalf("escrow bypassed before approval: %v", err)
	}
	if rl.Size() != 0 || hitCount("/v1/effect") != 0 {
		t.Fatal("effect or receipt appeared before approval")
	}

	// Approve and release; effect becomes allowed exactly once.
	v, pcode := core.ParseEnvelope(envEsc)
	if pcode != core.ReasonOK {
		t.Fatalf("parse envelope: %v", pcode)
	}
	appr := &core.Approval{
		RequestDigest: v.RequestDigest, IdempotencyKey: v.IdempotencyKey, FencingToken: 1,
		PolicyEpoch: 1, AuthorityEpoch: 1, ExpiresTick: tick + 900000, ApproverID: approverID,
	}
	if err := core.SignApproval(appr, appPriv); err != nil {
		t.Fatal(err)
	}
	apprRaw := core.EncodeApproval(appr)
	if err := auth.Approve(apprRaw[:]); err != nil {
		t.Fatal(err)
	}
	relResp, relErr := auth.Submit(relEnv)
	if relErr != nil || relResp.Decision() != core.DecisionAllow || relResp.FencingToken() != 1 || relResp.ReceiptSeq() != 1 {
		t.Fatalf("release: %+v %v", relResp, relErr)
	}
	if rl.Size() != 1 || sink.Len() != 1 {
		t.Fatalf("receipt not durable: log=%d sink=%d", rl.Size(), sink.Len())
	}
	effectLease := issue(effectReq, 1, 1, 1)
	egRes, egErr := cust.UseLease(effectLease, effectReq, sender, tick)
	if egErr != nil || egRes.Status != 200 || string(egRes.Body) != "effect-applied" {
		t.Fatalf("effect call failed: %+v %v", egRes, egErr)
	}
	if hitCount("/v1/effect") != 1 {
		t.Fatalf("effect hits = %d, want 1", hitCount("/v1/effect"))
	}

	// Offline receipt verification in Go and via the real rail CLI.
	entryRaw, erErr := rl.Entry(1)
	if erErr != nil {
		t.Fatal(erErr)
	}
	entry, decErr := core.DecodeReceiptEntry(entryRaw)
	if decErr != nil {
		t.Fatal(decErr)
	}
	if entry.Sequence != 1 || entry.FencingToken != 1 || entry.OutcomeCode != core.OutcomeCommitted {
		t.Fatalf("unexpected receipt entry: %+v", entry)
	}
	proof, prErr := rl.InclusionProof(1)
	if prErr != nil {
		t.Fatal(prErr)
	}
	path := make([][32]byte, proof.PathLen)
	for i := 0; i < proof.PathLen; i++ {
		path[i] = proof.Path[i]
	}
	receiptBytes, brErr := core.BuildInclusionReceipt(entryRaw, proof.TreeSize, proof.LeafIndex, path, core.EmitAlg, logPriv)
	if brErr != nil {
		t.Fatal(brErr)
	}
	root, vErr := core.VerifyInclusionReceipt(receiptBytes, entryRaw, logPub, core.DefaultSuitePolicy())
	if vErr != nil || root != rl.Root() {
		t.Fatalf("receipt verification failed: %v root=%x", vErr, root)
	}
	// Build the CLI and verify offline through it.
	bin := filepath.Join(ipcDir, "rail")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", bin, ".")
	buildCmd.Dir = filepath.Join("..", "..", "cmd", "rail")
	if buildOut, berr := buildCmd.CombinedOutput(); berr != nil {
		t.Fatalf("rail CLI build failed: %v\n%s", berr, buildOut)
	}
	receiptFile := filepath.Join(ipcDir, "receipt.bin")
	entryFile := filepath.Join(ipcDir, "entry.bin")
	if werr := os.WriteFile(receiptFile, receiptBytes, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(entryFile, entryRaw, 0o600); werr != nil {
		t.Fatal(werr)
	}
	pubHex := hex.EncodeToString(logPub)
	verifyOut, verifyErr := exec.Command(bin, "verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--json").CombinedOutput()
	if verifyErr != nil {
		t.Fatalf("rail verify receipt failed: %v\n%s", verifyErr, verifyOut)
	}
	if !strings.Contains(string(verifyOut), `"verified":true`) || !strings.Contains(strings.ToLower(string(verifyOut)), hex.EncodeToString(root[:])) {
		t.Fatalf("unexpected verify output: %s", verifyOut)
	}
	tampered := append([]byte(nil), receiptBytes...)
	tampered[len(tampered)-1] ^= 0xff
	tamperFile := filepath.Join(ipcDir, "tampered.bin")
	if werr := os.WriteFile(tamperFile, tampered, 0o600); werr != nil {
		t.Fatal(werr)
	}
	tamperCmd := exec.Command(bin, "verify", "receipt", "--receipt", tamperFile, "--entry", entryFile, "--pub", pubHex, "--json")
	if tamperOut, terr := tamperCmd.CombinedOutput(); terr == nil {
		t.Fatalf("tampered receipt accepted: %s", tamperOut)
	} else if exitErr, ok := terr.(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("tampered receipt exit code: %v %s", terr, tamperOut)
	}
}

func validateReqForTest(req *core.EgressRequest) error {
	raw, err := core.EncodeEgressRequest(req)
	if err != nil {
		return err
	}
	if _, derr := core.DecodeEgressRequest(raw); derr != nil {
		return derr
	}
	return nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("entropy unavailable")
	}
	return hex.EncodeToString(b)
}
