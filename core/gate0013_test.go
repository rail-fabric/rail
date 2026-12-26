// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// TestReplicationVoteTrackingIgnoresStaleMatchIndex ensures a candidate only
// counts votes cast in its current term. Previously stale matchIndex values
// from an earlier leadership term could be mistaken for vote grants and elect
// a leader without a real majority.
func TestReplicationVoteTrackingIgnoresStaleMatchIndex(t *testing.T) {
	net := NewNetwork()
	net.SetTick(150)
	replicas, err := NewCluster([]ReplicaID{1, 2, 3, 4, 5}, net, nil)
	if err != nil {
		t.Fatal(err)
	}
	replicas[0].Tick(150)
	if !replicas[0].IsLeader() {
		t.Fatal("node 1 did not become leader")
	}
	// Force node 1 into a new-term candidacy while retaining stale matchIndex
	// values from its previous leadership term.
	r := replicas[0]
	r.mu.Lock()
	r.role = RoleCandidate
	r.term++
	r.votedFor = r.id
	r.leader = 0
	r.votes = map[ReplicaID]bool{r.id: true}
	term := r.term
	r.mu.Unlock()
	// A single vote from node 2 is below the 5-node quorum of 3.
	r.Receive(2, ReplicaMessage{Type: MsgRequestVoteReply, From: 2, To: 1, Term: term, VoteGranted: true}, 160)
	if r.IsLeader() {
		t.Fatal("candidate won election without a majority of current-term votes")
	}
	// Two more current-term votes reach quorum.
	r.Receive(3, ReplicaMessage{Type: MsgRequestVoteReply, From: 3, To: 1, Term: term, VoteGranted: true}, 161)
	r.Receive(4, ReplicaMessage{Type: MsgRequestVoteReply, From: 4, To: 1, Term: term, VoteGranted: true}, 162)
	if !r.IsLeader() {
		t.Fatal("candidate did not become leader after quorum votes")
	}
}

func TestFrontierRateLimitLoweredBelowUsage(t *testing.T) {
	st := newFrontierState()
	if err := st.Apply(FrontierOp{Kind: OpRate, ResourceID: 1, Amount: 5, Limit: 10}); err != nil {
		t.Fatal(err)
	}
	// Lowering the limit below current usage must fail closed, not underflow.
	if err := st.Apply(FrontierOp{Kind: OpRate, ResourceID: 1, Amount: 1, Limit: 3}); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("lowered limit: %v", err)
	}
	if st.Rate[1] != 5 {
		t.Fatalf("rate mutated on rejection: %d", st.Rate[1])
	}
	if err := st.Apply(FrontierOp{Kind: OpRate, ResourceID: 1, Amount: 5, Limit: 10}); err != nil {
		t.Fatalf("exact limit: %v", err)
	}
	if err := st.Apply(FrontierOp{Kind: OpRate, ResourceID: 1, Amount: 1, Limit: 10}); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("over limit: %v", err)
	}
}

func TestReplicationProposeErrorAndCommittedRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replica1.dat")
	net := NewNetwork()
	net.SetTick(150)
	storages := []ReplicaStorage{&FileReplicaStorage{Path: path}, &MemoryReplicaStorage{}, &MemoryReplicaStorage{}}
	replicas, err := NewCluster([]ReplicaID{1, 2, 3}, net, storages)
	if err != nil {
		t.Fatal(err)
	}
	replicas[0].Tick(150)
	if !replicas[0].IsLeader() {
		t.Fatal("node 1 not leader")
	}
	if err := replicas[0].AcquireFencing(7, 1, 1, 150); err != nil {
		t.Fatal(err)
	}
	g := &FrontierGate{Replica: replicas[0], Shard: 7, NodeID: 1, Token: 1}
	if err := g.Spend(5, 10, 100, 150); err != nil {
		t.Fatal(err)
	}
	// Apply errors are returned from the committed entry without rebuilding
	// the log, and do not mutate state.
	if err := g.Spend(5, 95, 100, 150); err == nil || err.Code != ErrResourceExhausted {
		t.Fatalf("over-limit spend: %v", err)
	}
	if st := replicas[0].FrontierStateSnapshot(); st.Spent[5] != 10 {
		t.Fatalf("state mutated on failed op: %+v", st)
	}
	if err := g.Rate(5, 1, 1<<63, 150); err == nil || err.Code != ErrInvalidArgument {
		t.Fatalf("rate limit bound: %v", err)
	}
	committedBefore := replicas[0].CommitIndex()
	// Partition the leader and append an uncommitted entry.
	net.SetPartition([]ReplicaID{1}, true)
	net.SetTick(500)
	if err := g.Spend(5, 1, 100, 500); err == nil || err.Code != ErrCheckpointNoQuorum {
		t.Fatalf("partitioned spend: %v", err)
	}
	// Restart from disk: only committed entries may be applied.
	r2, rerr := NewReplica(ReplicaConfig{ID: 1, Peers: []ReplicaID{2, 3}, Storage: &FileReplicaStorage{Path: path}})
	if rerr != nil {
		t.Fatalf("reload: %v", rerr)
	}
	if r2.CommitIndex() != committedBefore {
		t.Fatalf("restored commit index %d, want %d", r2.CommitIndex(), committedBefore)
	}
	if st := r2.FrontierStateSnapshot(); st.Spent[5] != 10 {
		t.Fatalf("uncommitted entry applied on restart: %+v", st)
	}
}

func TestProxyResponseHeadersFilteredAndErrorsEscaped(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	h, err := NewProxyHandler(ProxyConfig{
		Agent: env.cfg, AllowedHosts: []string{"api.example.test"},
		SecretID: env.pipe.secretID, ResourceID: 42,
	})
	if err != nil {
		t.Fatal(err)
	}
	// ipcEchoSender returns set-cookie alongside content-type/x-echo; the
	// proxy must filter response headers on the real ServeHTTP path.
	rec := proxyForward(t, h, "POST", "http://api.example.test/v1/echo", `{"amount":0,"a":1}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 200 {
		t.Fatalf("proxy status %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Set-Cookie"); got != "" {
		t.Fatalf("upstream set-cookie leaked: %q", got)
	}
	if got := rec.Header().Get("X-Echo"); got != "[REDACTED]" {
		t.Fatalf("echo header not redacted: %q", got)
	}
	filtered := proxyResponseHeaders(egressHeaderMap([]EgressHeader{
		{Name: "set-cookie", Value: "s=1"},
		{Name: "www-authenticate", Value: "Bearer"},
		{Name: "connection", Value: "close"},
		{Name: "transfer-encoding", Value: "chunked"},
		{Name: "content-type", Value: "application/json"},
	}))
	for _, forbidden := range []string{"Set-Cookie", "Www-Authenticate", "Connection", "Transfer-Encoding"} {
		if filtered.Get(forbidden) != "" {
			t.Fatalf("forbidden response header forwarded: %s", forbidden)
		}
	}
	if filtered.Get("Content-Type") != "application/json" {
		t.Fatalf("allowed header lost: %#v", filtered)
	}
	// Error bodies must be valid JSON regardless of detail bytes.
	erec := httptest.NewRecorder()
	perr := errCode(ErrEgressHostDenied, "x")
	perr.Detail = "bad\"detail\\\nline"
	h.writeProxyError(erec, perr)
	if ct := erec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("error content-type %q", ct)
	}
	var payload map[string]string
	if jerr := json.Unmarshal(erec.Body.Bytes(), &payload); jerr != nil {
		t.Fatalf("error body is not valid JSON: %v (%q)", jerr, erec.Body.String())
	}
	if payload["error"] != ErrEgressHostDenied || payload["detail"] != perr.Detail {
		t.Fatalf("error payload: %#v", payload)
	}
}

func TestBuildPolicy2PathValidation(t *testing.T) {
	base := PolicyRule2{PolicyRule: PolicyRule{ResourceID: 5, AllowedOps: 0x7, MaxAmountMinor: 100, SpendLimitMinor: 1000}}
	for _, bad := range []string{"relative", "/a/../b", "/bad path", "/x%2e", "/a\\b", "/ok#f", "/12345678901234567890123456789"} {
		r := base
		r.PathPrefix = bad
		if _, err := BuildPolicy2(1, 1, 1, 1000, 1000, 0x7, []PolicyRule2{r}); err == nil || err.Code != ErrMalformed {
			t.Fatalf("BuildPolicy2 accepted bad path %q: %v", bad, err)
		}
	}
	r := base
	r.PathPrefix = "/v1/"
	if _, err := BuildPolicy2(1, 1, 1, 1000, 1000, 0x7, []PolicyRule2{r}); err != nil {
		t.Fatalf("BuildPolicy2 rejected valid path: %v", err)
	}
}

func TestCapabilitySchemaNumericExactnessAndRunes(t *testing.T) {
	// Large integers beyond float64 precision must not collide under const.
	schema, err := CompileCapabilitySchema([]byte(`{"type":"integer","const":9007199254740993}`))
	if err != nil {
		t.Fatal(err)
	}
	if verr := schema.ValidateBody([]byte(`9007199254740993`)); verr != nil {
		t.Fatalf("exact const rejected: %v", verr)
	}
	if verr := schema.ValidateBody([]byte(`9007199254740992`)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("colliding const accepted: %v", verr)
	}
	// enum numeric equality remains exact across representations.
	enumSchema, err := CompileCapabilitySchema([]byte(`{"enum":[1.0]}`))
	if err != nil {
		t.Fatal(err)
	}
	if verr := enumSchema.ValidateBody([]byte(`1`)); verr != nil {
		t.Fatalf("equivalent enum value rejected: %v", verr)
	}
	if verr := enumSchema.ValidateBody([]byte(`2`)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("non-enum accepted: %v", verr)
	}
	// Fractional values that round to an integer in float64 are not integers.
	intSchema, err := CompileCapabilitySchema([]byte(`{"type":"integer"}`))
	if err != nil {
		t.Fatal(err)
	}
	if verr := intSchema.ValidateBody([]byte(`1.0000000000000000001`)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("rounded fraction accepted as integer: %v", verr)
	}
	if verr := intSchema.ValidateBody([]byte(`1e3`)); verr != nil {
		t.Fatalf("exponent integer rejected: %v", verr)
	}
	// minLength/maxLength count Unicode code points, not bytes.
	strSchema, err := CompileCapabilitySchema([]byte(`{"type":"string","minLength":1,"maxLength":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if verr := strSchema.ValidateBody([]byte(`"éé"`)); verr != nil {
		t.Fatalf("two-rune string rejected: %v", verr)
	}
	if verr := strSchema.ValidateBody([]byte(`"ééé"`)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("three-rune string accepted: %v", verr)
	}
	if verr := strSchema.ValidateBody([]byte(`""`)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("empty string accepted: %v", verr)
	}
}

func TestMCPGatewayToolBindingValidation(t *testing.T) {
	env := newAgentTestEnv(t, nil)
	valid := MCPToolBinding{
		Name: "search", ResourceID: 42, Host: "api.example.test", Port: 443,
		Method: EgressMethodPOST, Path: "/v1/search", SecretID: env.pipe.secretID,
		IdempotencyClass: IdempotencyClassIdempotentSafe,
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "bad host", "API.example.test", "localhost"} {
		tool := valid
		tool.Host = host
		if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{tool}}); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad tool host %q: %v", host, err)
		}
	}
	for _, path := range []string{"relative", "/a/../b", "/bad path", "/x%2e%2e/y", "/ok#frag"} {
		tool := valid
		tool.Path = path
		if _, err := NewMCPGateway(MCPGatewayConfig{Agent: env.cfg, Tools: []MCPToolBinding{tool}}); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("bad tool path %q: %v", path, err)
		}
	}
}

type fakeAttestationProvider struct{ name string }

func (f fakeAttestationProvider) Name() string { return f.name }
func (f fakeAttestationProvider) Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error) {
	return nil, errCode(ErrAttestationInvalid, "fake provider")
}

func TestAttestationProvidersSortedDeterministic(t *testing.T) {
	v, err := NewAttestationVerifier(AttestationVerifierConfig{
		Providers: []AttestationProvider{
			fakeAttestationProvider{name: "zeta"},
			fakeAttestationProvider{name: "alpha"},
			fakeAttestationProvider{name: "mid"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		got := v.Providers()
		if strings.Join(got, ",") != "alpha,mid,zeta" {
			t.Fatalf("providers not sorted: %v", got)
		}
	}
}
