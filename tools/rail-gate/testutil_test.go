// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type testRepo struct {
	t         *testing.T
	dir       string
	base      string
	spec0Hash string
}

type headOptions struct {
	ChangeID         string
	GateID           string
	GateNum          int
	Files            map[string]string
	Specs            map[string]string
	GateSpec         string
	Evidence         string
	Artifacts        string
	ManifestOverride string
	DummyManifest    bool
	OmitResult       bool
	TrailerChange    string
	TrailerGate      string
	CommitMessage    string
	StageOnly        bool
}

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeEntry(kind string, num int, changeID string, fields [][2]string, prev string) (string, string) {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s-%04d | 2026-12-23T12:00:00Z | %s\n", kind, num, changeID)
	for _, f := range fields {
		fmt.Fprintf(&b, "- %s: %s\n", f[0], f[1])
	}
	fmt.Fprintf(&b, "- Prev: sha256:%s\n", prev)
	body := b.String()
	sum := sha256.Sum256([]byte(body))
	h := hex.EncodeToString(sum[:])
	return body + "- Hash: sha256:" + h + "\n", h
}

func newTestRepo(t *testing.T) *testRepo {
	t.Helper()
	dir := t.TempDir()
	gitTest(t, dir, "init", "-b", "main")
	gitTest(t, dir, "config", "user.name", "test")
	gitTest(t, dir, "config", "user.email", "test@example.invalid")
	gitTest(t, dir, "config", "commit.gpgsign", "false")
	gitTest(t, dir, "config", "core.autocrlf", "false")
	spec0 := "# SPEC-000\n\n- **Status:** FROZEN\n\nTest governing spec.\n"
	writeTestFile(t, dir, "specs/SPEC-000.md", spec0)
	h0 := sha256Hex([]byte(spec0))
	gateBody, gateHash := makeEntry("GATE", 1, "RAIL-INIT-0001", [][2]string{
		{"Files", "create specs/SPEC-000.md, specs/gates/LEDGER.md"},
		{"Invariants", "I1, I2, I3, I4, I5"},
		{"G1 research", "test fixture"},
		{"G2 attacks", "test fixture"},
		{"G2 failures", "test fixture"},
		{"G3 spec", "SPEC-000 sha256:" + h0 + " FROZEN"},
		{"G4 plan", "test fixture"},
		{"Verdict", "PASS"},
	}, strings.Repeat("0", 64))
	resultBody, _ := makeEntry("RESULT", 1, "RAIL-INIT-0001", [][2]string{
		{"Commands", "test"},
		{"Exit-Codes", "0 (all)"},
		{"Key-Numbers", "test"},
		{"Artifacts", "specs/SPEC-000.md"},
		{"GATE-0001-SHA256", "sha256:" + gateHash},
	}, gateHash)
	ledger := ledgerHeader + gateBody + resultBody
	writeTestFile(t, dir, ledgerPath, ledger)
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	base := gitTest(t, dir, "rev-parse", "HEAD")
	return &testRepo{t: t, dir: dir, base: base, spec0Hash: h0}
}

func (r *testRepo) stageOrCommit(opts headOptions) (head string, manifestHash string, gateHash string) {
	r.t.Helper()
	if opts.ChangeID == "" {
		opts.ChangeID = "RAIL-TEST-0002"
	}
	if opts.GateID == "" {
		opts.GateID = "GATE-0002"
		opts.GateNum = 2
	}
	if opts.GateNum == 0 {
		opts.GateNum = 2
	}
	for p, c := range opts.Files {
		writeTestFile(r.t, r.dir, p, c)
	}
	for p, c := range opts.Specs {
		writeTestFile(r.t, r.dir, p, c)
	}
	gitTest(r.t, r.dir, "add", "-A")
	repo, err := OpenRepo(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	tree, err := repo.WriteTree()
	if err != nil {
		r.t.Fatal(err)
	}
	changes, err := repo.DiffChanges(r.base, tree, false)
	if err != nil {
		r.t.Fatal(err)
	}
	if opts.ManifestOverride != "" {
		manifestHash = opts.ManifestOverride
	} else if opts.DummyManifest {
		manifestHash = strings.Repeat("0", 64)
	} else {
		refs, err := parseSelectedG3(opts.GateSpec)
		if err != nil {
			r.t.Fatal(err)
		}
		specMap := map[string]ManifestSpec{}
		for _, id := range changedSpecIDs(changes) {
			sf, err := readSpecAtCommit(repo, tree, id)
			if err != nil {
				r.t.Fatal(err)
			}
			specMap[id] = ManifestSpec{ID: id, SHA256: sf.Hash, Status: sf.Status}
		}
		for _, ref := range refs {
			sf, err := readSpecAtCommit(repo, tree, ref.ID)
			if err != nil {
				r.t.Fatal(err)
			}
			specMap[ref.ID] = ManifestSpec{ID: ref.ID, SHA256: sf.Hash, Status: sf.Status}
		}
		specs := make([]ManifestSpec, 0, len(specMap))
		for _, s := range specMap {
			specs = append(specs, s)
		}
		_, manifestHash, _, err = BuildManifest(repo, nil, r.base, opts.ChangeID, opts.GateID, changes, specs)
		if err != nil {
			r.t.Fatal(err)
		}
	}
	if opts.Evidence == "" {
		opts.Evidence = "static, hash, property, fuzz, benchmark, adversarial, model-check"
	}
	if opts.Artifacts == "" {
		opts.Artifacts = "specs/SPEC-000.md"
	}
	prevGate := parseTestLedger(r.t, repo, r.base)
	ledgerText := readLedgerAt(r.t, repo, r.base)
	gateBody, gateHash := makeEntry("GATE", opts.GateNum, opts.ChangeID, [][2]string{
		{"Files", "test change"},
		{"Invariants", "I1, I2, I3, I4, I5"},
		{"G1 research", "test fixture"},
		{"G2 attacks", "test fixture"},
		{"G2 failures", "test fixture"},
		{"G3 spec", opts.GateSpec},
		{"G4 plan", "test fixture"},
		{"Verdict", "PASS"},
		{"Change-Manifest-SHA256", manifestHash},
	}, prevGate)
	ledgerText += gateBody
	if !opts.OmitResult {
		resFields := [][2]string{
			{"Commands", "test"},
			{"Exit-Codes", "0 (all)"},
			{"Key-Numbers", "test"},
			{"Artifacts", opts.Artifacts},
			{"Evidence", opts.Evidence},
			{"GATE-" + fmt.Sprintf("%04d", opts.GateNum) + "-SHA256", "sha256:" + gateHash},
		}
		resultBody, _ := makeEntry("RESULT", opts.GateNum, opts.ChangeID, resFields, gateHash)
		ledgerText += resultBody
	}
	writeTestFile(r.t, r.dir, ledgerPath, ledgerText)
	gitTest(r.t, r.dir, "add", "-A")
	if opts.StageOnly {
		return "", manifestHash, gateHash
	}
	if opts.CommitMessage == "" {
		tc := opts.TrailerChange
		if tc == "" {
			tc = opts.ChangeID
		}
		tg := opts.TrailerGate
		if tg == "" {
			tg = opts.GateID
		}
		msg := "change\n\nRail-Change: " + tc + "\nRail-Gate: " + tg + "\n"
		gitTest(r.t, r.dir, "commit", "-m", msg)
	} else {
		gitTest(r.t, r.dir, "commit", "-m", opts.CommitMessage)
	}
	head = gitTest(r.t, r.dir, "rev-parse", "HEAD")
	return head, manifestHash, gateHash
}

func readLedgerAt(t *testing.T, repo *GitRepo, commit string) string {
	t.Helper()
	b, _, err := repo.ReadCommitRegularFile(commit, ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parseTestLedger(t *testing.T, repo *GitRepo, commit string) string {
	t.Helper()
	l, err := ParseLedger([]byte(readLedgerAt(t, repo, commit)))
	if err != nil {
		t.Fatal(err)
	}
	return l.Entries[len(l.Entries)-1].Hash
}

func specText(status string) string {
	return "# SPEC-001\n\n- **Status:** " + status + "\n\nGatekeeper test spec.\n"
}
