// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gateSpecFor(t *testing.T, spec0Hash, spec1Hash string) string {
	t.Helper()
	return "SPEC-001 sha256:" + spec1Hash + " FROZEN; parent SPEC-000 sha256:" + spec0Hash + " FROZEN"
}

func validHead(t *testing.T, r *testRepo) (string, string, string) {
	t.Helper()
	s1 := specText("FROZEN")
	gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
	return r.stageOrCommit(headOptions{
		ChangeID:  "RAIL-TEST-0002",
		GateID:    "GATE-0002",
		GateNum:   2,
		Files:     map[string]string{"tools/rail-gate/x.go": "package x\n"},
		Specs:     map[string]string{"specs/SPEC-001.md": s1},
		GateSpec:  gs,
		Artifacts: "tools/rail-gate/x.go, specs/SPEC-001.md, specs/SPEC-000.md",
	})
}

func TestVerifyValidCommit(t *testing.T) {
	r := newTestRepo(t)
	head, mh, _ := validHead(t, r)
	v, code := VerifyCommit(r.dir, r.base, head)
	if code != 0 || v.Verdict != "PASS" {
		t.Fatalf("expected PASS, got code=%d verdict=%+v", code, v)
	}
	if v.ManifestSHA256 != mh || v.ChangeID != "RAIL-TEST-0002" || v.Gate != "GATE-0002" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	if len(v.Specs) != 2 || v.Specs[0].ID != "SPEC-000" || v.Specs[1].ID != "SPEC-001" {
		t.Fatalf("unexpected specs: %+v", v.Specs)
	}
}

func TestVerifyStagedPass(t *testing.T) {
	r := newTestRepo(t)
	s1 := specText("FROZEN")
	gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
	r.stageOrCommit(headOptions{
		ChangeID:  "RAIL-TEST-0002",
		GateID:    "GATE-0002",
		GateNum:   2,
		Files:     map[string]string{"tools/rail-gate/x.go": "package x\n"},
		Specs:     map[string]string{"specs/SPEC-001.md": s1},
		GateSpec:  gs,
		Artifacts: "tools/rail-gate/x.go, specs/SPEC-001.md, specs/SPEC-000.md",
		StageOnly: true,
	})
	v, code := VerifyStaged(r.dir)
	if code != 0 || v.Verdict != "PASS" {
		t.Fatalf("expected staged PASS, got code=%d verdict=%+v", code, v)
	}
}

func TestVerifyRejections(t *testing.T) {
	t.Run("manifest mismatch", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Files: map[string]string{"tools/rail-gate/x.go": "package x\n"},
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			ManifestOverride: strings.Repeat("0", 64),
			Artifacts:        "tools/rail-gate/x.go, specs/SPEC-001.md, specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "MANIFEST_MISMATCH" {
			t.Fatalf("expected MANIFEST_MISMATCH, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("spec DRAFT", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("DRAFT")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			DummyManifest: true, Artifacts: "specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "SPEC_NOT_FROZEN" {
			t.Fatalf("expected SPEC_NOT_FROZEN, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("selected spec hash mismatch", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := "SPEC-001 sha256:" + sha256Hex([]byte(s1)) + " FROZEN; parent SPEC-000 sha256:" + strings.Repeat("0", 64) + " FROZEN"
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Files: map[string]string{"tools/rail-gate/x.go": "package x\n"},
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			DummyManifest: true, Artifacts: "specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "SPEC_HASH_MISMATCH" {
			t.Fatalf("expected SPEC_HASH_MISMATCH, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("missing RESULT", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			OmitResult: true, Artifacts: "specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "LEDGER_ORDER" {
			t.Fatalf("expected LEDGER_ORDER, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("old gate replay", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			TrailerGate: "GATE-0001", Artifacts: "specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "GATE_NOT_LATEST" {
			t.Fatalf("expected GATE_NOT_LATEST, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("trailers outside final block", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			CommitMessage: "change\n\nRail-Change: RAIL-TEST-0002\nRail-Gate: GATE-0002\n\nnot trailers\n",
			Artifacts:     "specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "TRAILER_INVALID" {
			t.Fatalf("expected TRAILER_INVALID, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("missing evidence class", func(t *testing.T) {
		r := newTestRepo(t)
		s1 := specText("FROZEN")
		gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Files: map[string]string{"tools/rail-gate/x.go": "package x\n"},
			Specs: map[string]string{"specs/SPEC-001.md": s1}, GateSpec: gs,
			Evidence: "static, hash", Artifacts: "tools/rail-gate/x.go, specs/SPEC-001.md, specs/SPEC-000.md",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "EVIDENCE_CLASS_MISSING" {
			t.Fatalf("expected EVIDENCE_CLASS_MISSING, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("protected path uncovered", func(t *testing.T) {
		r := newTestRepo(t)
		gs := "SPEC-000 sha256:" + r.spec0Hash + " FROZEN"
		head, _, _ := r.stageOrCommit(headOptions{
			ChangeID: "RAIL-TEST-0002", GateID: "GATE-0002", GateNum: 2,
			Files: map[string]string{".github/workflows/x.yml": "name: x\n"}, GateSpec: gs,
			Artifacts: "specs/SPEC-000.md, .github/workflows/x.yml",
		})
		v, code := VerifyCommit(r.dir, r.base, head)
		if code == 0 || v.Code != "PROTECTED_PATH_UNCOVERED" {
			t.Fatalf("expected PROTECTED_PATH_UNCOVERED, got code=%d verdict=%+v", code, v)
		}
	})
}

func TestVerifyMergeAndRange(t *testing.T) {
	r := newTestRepo(t)
	head, _, _ := validHead(t, r)
	gitTest(t, r.dir, "commit", "--allow-empty", "-m", "second")
	second := gitTest(t, r.dir, "rev-parse", "HEAD")
	v, code := VerifyCommit(r.dir, r.base, second)
	if code == 0 || v.Code != "RANGE_NOT_SINGLE_COMMIT" {
		t.Fatalf("expected RANGE_NOT_SINGLE_COMMIT, got code=%d verdict=%+v", code, v)
	}
	// Build a merge commit on top of the base.
	gitTest(t, r.dir, "checkout", "-q", "-b", "side", r.base)
	gitTest(t, r.dir, "commit", "--allow-empty", "-m", "side")
	gitTest(t, r.dir, "checkout", "-q", "main")
	gitTest(t, r.dir, "reset", "-q", "--hard", r.base)
	gitTest(t, r.dir, "commit", "--allow-empty", "-m", "main")
	gitTest(t, r.dir, "merge", "--no-ff", "-q", "side", "-m", "merge")
	mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
	v, code = VerifyCommit(r.dir, r.base, mergeHead)
	if code == 0 || v.Code != "MERGE_COMMIT" {
		t.Fatalf("expected MERGE_COMMIT, got code=%d verdict=%+v", code, v)
	}
	_ = head
}

func secondValidCommit(t *testing.T, r *testRepo) string {
	t.Helper()
	first, _, _ := validHead(t, r)
	r.base = first
	s1 := specText("FROZEN")
	gs := gateSpecFor(t, r.spec0Hash, sha256Hex([]byte(s1)))
	second, _, _ := r.stageOrCommit(headOptions{
		ChangeID: "RAIL-TEST-0003", GateID: "GATE-0003", GateNum: 3,
		Files:     map[string]string{"tools/rail-gate/y.go": "package x\n"},
		Specs:     map[string]string{"specs/SPEC-001.md": s1},
		GateSpec:  gs,
		Artifacts: "tools/rail-gate/y.go, specs/SPEC-001.md, specs/SPEC-000.md",
	})
	return second
}

func TestVerifyRange(t *testing.T) {
	t.Run("single commit", func(t *testing.T) {
		r := newTestRepo(t)
		head, _, _ := validHead(t, r)
		v, code := VerifyRange(r.dir, r.base, head, false)
		if code != 0 || v.Verdict != "PASS" || v.CommitsChecked != 1 {
			t.Fatalf("expected PASS with 1 commit, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("multi commit", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		second := secondValidCommit(t, r)
		v, code := VerifyRange(r.dir, origBase, second, false)
		if code != 0 || v.Verdict != "PASS" || v.CommitsChecked != 2 {
			t.Fatalf("expected PASS with 2 commits, got code=%d verdict=%+v", code, v)
		}
		if v.ChangeID != "RAIL-TEST-0003" || v.Gate != "GATE-0003" {
			t.Fatalf("expected last commit verdict, got %+v", v)
		}
	})
	t.Run("merge rejected by default", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		second := secondValidCommit(t, r)
		gitTest(t, r.dir, "checkout", "-q", "-B", "pr", second)
		gitTest(t, r.dir, "checkout", "-q", "--detach", origBase)
		gitTest(t, r.dir, "merge", "--no-ff", "-q", "-m", "queue merge", "pr")
		mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyRange(r.dir, origBase, mergeHead, false)
		if code == 0 || v.Code != "MERGE_COMMIT" {
			t.Fatalf("expected MERGE_COMMIT, got code=%d verdict=%+v", code, v)
		}
		v, code = VerifyRange(r.dir, origBase, mergeHead, true)
		if code != 0 || v.Verdict != "PASS" || v.CommitsChecked != 2 {
			t.Fatalf("expected merge-queue PASS with 2 commits, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("bad middle commit", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		first, _, _ := validHead(t, r)
		gitTest(t, r.dir, "commit", "--allow-empty", "-m", "ungated second commit")
		second := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyRange(r.dir, origBase, second, false)
		if code == 0 || v.Verdict != "REJECT" {
			t.Fatalf("expected rejection, got code=%d verdict=%+v", code, v)
		}
		_ = first
	})
	t.Run("no commits", func(t *testing.T) {
		r := newTestRepo(t)
		v, code := VerifyRange(r.dir, r.base, r.base, false)
		if code == 0 || v.Code != "NO_COMMITS_IN_RANGE" {
			t.Fatalf("expected NO_COMMITS_IN_RANGE, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("not ancestor", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		first, _, _ := validHead(t, r)
		gitTest(t, r.dir, "checkout", "-q", "-b", "side", origBase)
		gitTest(t, r.dir, "commit", "--allow-empty", "-m", "side")
		side := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyRange(r.dir, first, side, false)
		if code == 0 || v.Code != "RANGE_NOT_ANCESTOR" {
			t.Fatalf("expected RANGE_NOT_ANCESTOR, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("invalid refs", func(t *testing.T) {
		r := newTestRepo(t)
		head, _, _ := validHead(t, r)
		v, code := VerifyRange(r.dir, "HEAD", head, false)
		if code == 0 || v.Code != "RANGE_REF_INVALID" {
			t.Fatalf("expected RANGE_REF_INVALID, got code=%d verdict=%+v", code, v)
		}
	})
}

func TestVerifyMergeGroupRange(t *testing.T) {
	t.Run("gated commits plus synthetic merge commit", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		second := secondValidCommit(t, r)
		gitTest(t, r.dir, "checkout", "-q", "-B", "pr", second)
		gitTest(t, r.dir, "checkout", "-q", "--detach", origBase)
		gitTest(t, r.dir, "merge", "--no-ff", "-q", "-m", "Merge pull request #3", "pr")
		mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyMergeGroupRange(r.dir, origBase, mergeHead)
		if code != 0 || v.Verdict != "PASS" || v.CommitsChecked != 2 {
			t.Fatalf("expected PASS with 2 non-merge commits, got code=%d verdict=%+v", code, v)
		}
		if v.ChangeID != "RAIL-TEST-0003" || v.Gate != "GATE-0003" {
			t.Fatalf("expected last verified commit verdict, got %+v", v)
		}
	})
	t.Run("ungated non-merge commit rejected", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		_, _, _ = validHead(t, r)
		gitTest(t, r.dir, "commit", "--allow-empty", "-m", "ungated queued commit")
		second := gitTest(t, r.dir, "rev-parse", "HEAD")
		gitTest(t, r.dir, "checkout", "-q", "-B", "pr", second)
		gitTest(t, r.dir, "checkout", "-q", "--detach", origBase)
		gitTest(t, r.dir, "merge", "--no-ff", "-q", "-m", "Merge pull request #3", "pr")
		mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyMergeGroupRange(r.dir, origBase, mergeHead)
		if code == 0 || v.Verdict != "REJECT" {
			t.Fatalf("expected rejection of ungated commit, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("evil synthetic merge adding a file rejected", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		second := secondValidCommit(t, r)
		gitTest(t, r.dir, "checkout", "-q", "-B", "pr", second)
		gitTest(t, r.dir, "checkout", "-q", "--detach", origBase)
		gitTest(t, r.dir, "merge", "--no-ff", "--no-commit", "-q", "pr")
		writeTestFile(t, r.dir, "evil.txt", "not gated\n")
		gitTest(t, r.dir, "add", "-A")
		gitTest(t, r.dir, "commit", "-m", "Merge pull request #3")
		mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyMergeGroupRange(r.dir, origBase, mergeHead)
		if code == 0 || v.Code != "CUMULATIVE_MANIFEST_MISMATCH" {
			t.Fatalf("expected CUMULATIVE_MANIFEST_MISMATCH, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("evil synthetic merge modifying covered file rejected", func(t *testing.T) {
		r := newTestRepo(t)
		origBase := r.base
		second := secondValidCommit(t, r)
		gitTest(t, r.dir, "checkout", "-q", "-B", "pr", second)
		gitTest(t, r.dir, "checkout", "-q", "--detach", origBase)
		gitTest(t, r.dir, "merge", "--no-ff", "--no-commit", "-q", "pr")
		writeTestFile(t, r.dir, "tools/rail-gate/y.go", "package x\n// evil merge\n")
		gitTest(t, r.dir, "add", "-A")
		gitTest(t, r.dir, "commit", "-m", "Merge pull request #3")
		mergeHead := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyMergeGroupRange(r.dir, origBase, mergeHead)
		if code == 0 || v.Code != "CUMULATIVE_MANIFEST_MISMATCH" {
			t.Fatalf("expected CUMULATIVE_MANIFEST_MISMATCH, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("single-parent synthetic squash commit fails closed", func(t *testing.T) {
		r := newTestRepo(t)
		writeTestFile(t, r.dir, "squash.txt", "squashed\n")
		gitTest(t, r.dir, "add", "-A")
		gitTest(t, r.dir, "commit", "-m", "Fix/audit 0019 (#3)")
		squash := gitTest(t, r.dir, "rev-parse", "HEAD")
		v, code := VerifyMergeGroupRange(r.dir, r.base, squash)
		if code == 0 || v.Verdict != "REJECT" {
			t.Fatalf("expected rejection of unverifiable synthetic squash commit, got code=%d verdict=%+v", code, v)
		}
	})
	t.Run("same base and head", func(t *testing.T) {
		r := newTestRepo(t)
		v, code := VerifyMergeGroupRange(r.dir, r.base, r.base)
		if code == 0 || v.Code != "NO_COMMITS_IN_RANGE" {
			t.Fatalf("expected NO_COMMITS_IN_RANGE, got code=%d verdict=%+v", code, v)
		}
	})
}

func rechainTestLedger(text string) string {
	idx := strings.Index(text, "## GATE-")
	prefix := text[:idx]
	rest := text[idx:]
	chunks := strings.Split(rest, "\n## ")
	prev := strings.Repeat("0", 64)
	var out strings.Builder
	out.WriteString(prefix)
	for i, ch := range chunks {
		if i > 0 {
			ch = "## " + ch
		}
		ch = strings.TrimRight(ch, "\n")
		lines := strings.Split(ch, "\n")
		filtered := make([]string, 0, len(lines))
		for _, ln := range lines {
			if strings.HasPrefix(ln, "- Hash: sha256:") || strings.HasPrefix(ln, "- Prev: ") {
				continue
			}
			filtered = append(filtered, ln)
		}
		filtered = append(filtered, "- Prev: sha256:"+prev)
		body := strings.Join(filtered, "\n") + "\n"
		sum := sha256Hex([]byte(body))
		prev = sum
		out.WriteString(body)
		out.WriteString("- Hash: sha256:" + sum + "\n")
	}
	return out.String()
}

func TestVerifyLedgerNotAppendOnly(t *testing.T) {
	r := newTestRepo(t)
	head, _, _ := validHead(t, r)
	ledgerPathAbs := filepath.Join(r.dir, filepath.FromSlash(ledgerPath))
	b, err := os.ReadFile(ledgerPathAbs)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(b), "- G1 research: test fixture", "- G1 research: test fixturE", 1)
	if tampered == string(b) {
		t.Fatal("tamper replacement did not apply")
	}
	if err := os.WriteFile(ledgerPathAbs, []byte(rechainTestLedger(tampered)), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTest(t, r.dir, "add", ledgerPath)
	gitTest(t, r.dir, "commit", "--amend", "--no-edit")
	newHead := gitTest(t, r.dir, "rev-parse", "HEAD")
	v, code := VerifyCommit(r.dir, r.base, newHead)
	if code == 0 || v.Code != "LEDGER_NOT_APPEND_ONLY" {
		t.Fatalf("expected LEDGER_NOT_APPEND_ONLY, got code=%d verdict=%+v", code, v)
	}
	_ = head
}

func TestHooksInstall(t *testing.T) {
	r := newTestRepo(t)
	v, code := InstallHooks(r.dir, false, "/opt/rail-gate")
	if code != 0 || v.Code != "HOOKS_INSTALLED" || v.FilesChecked != 2 {
		t.Fatalf("install failed: code=%d verdict=%+v", code, v)
	}
	pre := filepath.Join(r.dir, ".git", "hooks", "pre-commit")
	b, err := os.ReadFile(pre)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "verify-staged") || !strings.Contains(string(b), "/opt/rail-gate") {
		t.Fatalf("unexpected hook content: %s", b)
	}
	if v, code := InstallHooks(r.dir, false, "/opt/rail-gate"); code != 0 || v.Code != "HOOKS_INSTALLED" {
		t.Fatalf("idempotent install failed: %+v", v)
	}
	if err := os.WriteFile(pre, []byte("#!/bin/sh\necho other\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if v, code := InstallHooks(r.dir, false, "/opt/rail-gate"); code == 0 || v.Code != "HOOK_EXISTS" {
		t.Fatalf("expected HOOK_EXISTS, got code=%d verdict=%+v", code, v)
	}
	if v, code := InstallHooks(r.dir, true, "/opt/rail-gate"); code != 0 || v.Code != "HOOKS_INSTALLED" {
		t.Fatalf("force install failed: code=%d verdict=%+v", code, v)
	}
	gitTest(t, r.dir, "config", "core.hooksPath", ".githooks")
	if v, code := InstallHooks(r.dir, true, "/opt/rail-gate"); code == 0 || v.Code != "HOOKS_PATH_CONFLICT" {
		t.Fatalf("expected HOOKS_PATH_CONFLICT, got code=%d verdict=%+v", code, v)
	}
}
