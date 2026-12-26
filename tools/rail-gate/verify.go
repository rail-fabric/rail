// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"sort"
	"strings"
)

var allowedEvidence = map[string]bool{
	"static": true, "hash": true, "property": true, "fuzz": true,
	"benchmark": true, "adversarial": true, "model-check": true,
}

func parseEvidence(s string) (map[string]bool, error) {
	out := map[string]bool{}
	if strings.TrimSpace(s) == "" {
		return nil, gateErr("EVIDENCE_MISSING", "RESULT Evidence field is empty")
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, gateErr("EVIDENCE_MISSING", "empty evidence item")
		}
		if !allowedEvidence[item] {
			return nil, gateErr("EVIDENCE_CLASS_MISSING", "unknown evidence class "+item)
		}
		if out[item] {
			return nil, gateErr("EVIDENCE_CLASS_MISSING", "duplicate evidence class "+item)
		}
		out[item] = true
	}
	return out, nil
}

func requiredEvidence(changes []ChangedFile) map[string]bool {
	req := map[string]bool{"static": true, "hash": true, "adversarial": true}
	for _, c := range changes {
		codeLike := strings.HasPrefix(c.Path, "tools/rail-gate/") ||
			strings.HasPrefix(c.Path, ".github/workflows/") ||
			strings.HasSuffix(c.Path, ".go") || strings.HasSuffix(c.Path, ".rs") ||
			strings.HasSuffix(c.Path, ".py") || strings.HasSuffix(c.Path, ".js") || strings.HasSuffix(c.Path, ".ts")
		if codeLike {
			req["property"] = true
			req["fuzz"] = true
			req["benchmark"] = true
			req["model-check"] = true
		}
	}
	return req
}

func verifyResultEvidence(snap *Snapshot, gate *LedgerPair, required map[string]bool) error {
	res := gate.Result
	if !strings.HasPrefix(res.Fields["Exit-Codes"], "0 (all)") {
		return gateErr("EXIT_CODES_NONZERO", "RESULT Exit-Codes must start with 0 (all)")
	}
	if strings.TrimSpace(res.Fields["Commands"]) == "" || strings.TrimSpace(res.Fields["Key-Numbers"]) == "" {
		return gateErr("EVIDENCE_MISSING", "RESULT Commands or Key-Numbers is empty")
	}
	ev, err := parseEvidence(res.Fields["Evidence"])
	if err != nil {
		return err
	}
	for k := range required {
		if !ev[k] {
			return gateErr("EVIDENCE_CLASS_MISSING", "required evidence class missing: "+k)
		}
	}
	gateHashKey := "GATE-" + pad4(gate.Gate.Number) + "-SHA256"
	wantGateHash := "sha256:" + gate.Gate.Hash
	if res.Fields[gateHashKey] != wantGateHash {
		return gateErr("RESULT_HASH_MISMATCH", "RESULT does not bind the selected GATE hash")
	}
	artifacts := strings.TrimSpace(res.Fields["Artifacts"])
	if artifacts == "" {
		return gateErr("EVIDENCE_MISSING", "RESULT Artifacts is empty")
	}
	for _, a := range strings.Split(artifacts, ",") {
		p := strings.TrimSpace(a)
		if p == "" {
			return gateErr("ARTIFACT_MISSING", "empty artifact path")
		}
		if err := validateRepoPath(p); err != nil {
			return gateErr("ARTIFACT_MISSING", "invalid artifact path "+p)
		}
		if !snap.ExistsRegular(p) {
			return gateErr("ARTIFACT_MISSING", "artifact missing or non-regular: "+p)
		}
	}
	return nil
}

func verifySpecsAndManifest(repo *GitRepo, snap *Snapshot, baseCommit, changeID, gateID string, gate *LedgerPair, deltaEntries []LedgerEntry, changes []ChangedFile) ([]byte, string, []SpecSummary, error) {
	selectedRefs, err := parseSelectedG3(gate.Gate.Fields["G3 spec"])
	if err != nil {
		return nil, "", nil, err
	}
	deltaGates := make([]LedgerEntry, 0, 8)
	for _, e := range deltaEntries {
		if e.Kind == "GATE" {
			deltaGates = append(deltaGates, e)
		}
	}
	changedIDs := changedSpecIDs(changes)
	specMap := map[string]SpecSummary{}
	for _, id := range changedIDs {
		sf, err := readSpecAtSnapshot(snap, id)
		if err != nil {
			return nil, "", nil, err
		}
		if sf.Status != "FROZEN" {
			return nil, "", nil, gateErr("SPEC_NOT_FROZEN", "changed spec is not FROZEN: "+id)
		}
		matched := false
		for _, g := range deltaGates {
			if g3Mentions(g.Fields["G3 spec"], id, sf.Hash) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, "", nil, gateErr("SPEC_CHANGED_UNFROZEN", "changed spec hash is not recorded in a GATE added since base: "+id)
		}
		specMap[id] = SpecSummary{ID: id, SHA256: sf.Hash, Status: sf.Status}
	}
	for _, ref := range selectedRefs {
		sf, err := readSpecAtSnapshot(snap, ref.ID)
		if err != nil {
			return nil, "", nil, err
		}
		if sf.Status != "FROZEN" {
			return nil, "", nil, gateErr("SPEC_NOT_FROZEN", "selected GATE spec is not FROZEN: "+ref.ID)
		}
		if sf.Hash != ref.Hash {
			return nil, "", nil, gateErr("SPEC_HASH_MISMATCH", "selected GATE spec hash mismatch: "+ref.ID)
		}
		specMap[ref.ID] = SpecSummary{ID: ref.ID, SHA256: sf.Hash, Status: sf.Status}
	}
	specs := make([]ManifestSpec, 0, len(specMap))
	for _, s := range specMap {
		specs = append(specs, ManifestSpec{ID: s.ID, SHA256: s.SHA256, Status: s.Status})
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].ID < specs[j].ID })
	canon, mh, _, err := BuildManifest(repo, snap.Blobs, baseCommit, changeID, gateID, changes, specs)
	if err != nil {
		return nil, "", nil, err
	}
	want, ok := gate.Gate.Fields["Change-Manifest-SHA256"]
	if !ok {
		return nil, "", nil, gateErr("MANIFEST_MISSING", "selected GATE has no Change-Manifest-SHA256")
	}
	if err := validateManifestHash(want); err != nil {
		return nil, "", nil, err
	}
	if mh != want {
		return nil, "", nil, gateErr("MANIFEST_MISMATCH", "computed manifest hash does not match selected GATE")
	}
	summaries := make([]SpecSummary, 0, len(specs))
	for _, s := range specs {
		summaries = append(summaries, SpecSummary{ID: s.ID, SHA256: s.SHA256, Status: s.Status})
	}
	return canon, mh, summaries, nil
}

func verifyProtectedPaths(changes []ChangedFile, selectedRefs []SpecRef) error {
	hasSpec := map[string]bool{}
	for _, r := range selectedRefs {
		hasSpec[r.ID] = true
	}
	for _, c := range changes {
		p := c.Path
		if p == ledgerPath {
			continue
		}
		if strings.HasPrefix(p, "tools/rail-gate/") || strings.HasPrefix(p, ".github/workflows/") {
			if !hasSpec["SPEC-001"] {
				return gateErr("PROTECTED_PATH_UNCOVERED", "gatekeeper/CI path requires SPEC-001: "+p)
			}
		}
		if p == ".gitignore" || p == ".gitattributes" || strings.HasPrefix(p, "specs/") {
			if !hasSpec["SPEC-000"] && !hasSpec["SPEC-001"] {
				return gateErr("PROTECTED_PATH_UNCOVERED", "governance path requires SPEC-000 or SPEC-001: "+p)
			}
		}
	}
	return nil
}

func VerifyCommit(repoDir, baseRef, headRef string) (Verdict, int) {
	v := newVerdict()
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	head, err := repo.ResolveCommit(headRef)
	if err != nil {
		return rejectVerdict(v, err)
	}
	v.Head = head
	base := ""
	if baseRef != "" {
		base, err = repo.ResolveCommit(baseRef)
		if err != nil {
			return rejectVerdict(v, err)
		}
	}
	v.Base = base
	info, err := repo.CommitInfo(head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	parents := info.Parents
	if len(parents) > 1 {
		return rejectVerdict(v, gateErr("MERGE_COMMIT", "head is a merge commit"))
	}
	if base == "" {
		if len(parents) != 0 {
			return rejectVerdict(v, gateErr("BASE_REQUIRED", "base is required for a non-root commit"))
		}
		return verifyBootstrap(repo, head, v)
	}
	if len(parents) != 1 || parents[0] != base {
		return rejectVerdict(v, gateErr("RANGE_NOT_SINGLE_COMMIT", "head must be a single commit whose parent is base"))
	}
	headSnap, err := repo.OpenSnapshot(head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	defer headSnap.Close()
	headLedgerRaw, err := readLedgerSnapshot(headSnap)
	if err != nil {
		return rejectVerdict(v, err)
	}
	headLedger, err := ParseLedger(headLedgerRaw)
	if err != nil {
		return rejectVerdict(v, err)
	}
	baseLedgerRaw, err := readLedgerAtCommitWithReader(repo, base, headSnap.Blobs)
	if err != nil {
		return rejectVerdict(v, err)
	}
	baseLedger, err := ParseLedger(baseLedgerRaw)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if !bytes.HasPrefix(headLedgerRaw, baseLedgerRaw) {
		return rejectVerdict(v, gateErr("LEDGER_NOT_APPEND_ONLY", "base ledger is not a byte prefix of head ledger"))
	}
	delta, err := ledgerDelta(headLedger, baseLedger)
	if err != nil {
		return rejectVerdict(v, err)
	}
	changeID, gateID, err := ParseTrailers(info.Message)
	if err != nil {
		return rejectVerdict(v, err)
	}
	pair, err := headLedger.FindPair(gateID)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if headLedger.LastGateID() != gateID {
		return rejectVerdict(v, gateErr("GATE_NOT_LATEST", "trailer gate is not the latest GATE"))
	}
	if baseLedger.HasGateID(gateID) {
		return rejectVerdict(v, gateErr("GATE_NOT_LATEST", "trailer gate already existed at base"))
	}
	if pair.Gate.ChangeID != changeID {
		return rejectVerdict(v, gateErr("TRAILER_INVALID", "Rail-Change does not match selected GATE heading"))
	}
	if pair.Gate.Fields["Verdict"] != "PASS" {
		return rejectVerdict(v, gateErr("GATE_VERDICT_NOT_PASS", "selected GATE verdict is not PASS"))
	}
	changes, err := repo.DiffChanges(base, head, false)
	if err != nil {
		return rejectVerdict(v, err)
	}
	_, mh, summaries, err := verifySpecsAndManifest(repo, headSnap, base, changeID, gateID, pair, delta, changes)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if err := verifyResultEvidence(headSnap, pair, requiredEvidence(changes)); err != nil {
		return rejectVerdict(v, err)
	}
	selectedRefs, err := parseSelectedG3(pair.Gate.Fields["G3 spec"])
	if err != nil {
		return rejectVerdict(v, err)
	}
	if err := verifyProtectedPaths(changes, selectedRefs); err != nil {
		return rejectVerdict(v, err)
	}
	v.ChangeID = changeID
	v.Gate = gateID
	v.ManifestSHA256 = mh
	v.Specs = summaries
	v.FilesChecked = countNonLedger(changes)
	return passVerdict(v)
}

// normalizeRangeRefs validates the explicit commit range endpoints used by
// VerifyRange. Only full 40- or 64-hex commit ids are accepted so that range
// verification cannot be redirected through ambiguous ref syntax.
func normalizeRangeRefs(base, head string) (string, string, *GateError) {
	base = strings.TrimSpace(base)
	head = strings.TrimSpace(head)
	if !hexIDRe.MatchString(base) {
		return "", "", gateErr("RANGE_REF_INVALID", "base must be a full commit id")
	}
	if !hexIDRe.MatchString(head) {
		return "", "", gateErr("RANGE_REF_INVALID", "head must be a full commit id")
	}
	return base, head, nil
}

// rangeCommitAction classifies one commit in a verify-range walk: merge
// commits are skipped only when allowMergeCommits is set (merge-queue
// synthetic merges), otherwise rejected; every other commit must be verified.
func rangeCommitAction(parentCount int, allowMergeCommits bool) string {
	if parentCount > 1 {
		if allowMergeCommits {
			return "SKIP"
		}
		return "REJECT_MERGE"
	}
	return "VERIFY"
}

// VerifyRange verifies every commit in base..head. Each non-merge commit is
// checked with the same single-commit rules as VerifyCommit against its first
// parent, so every commit in the range must carry its own gate ledger pair,
// trailers, frozen spec hashes, and change manifest. By default any merge
// commit in the range is rejected. allowMergeCommits skips merge commits so a
// merge-queue temporary branch (which stacks PR heads with synthetic merge
// commits) can be verified commit by commit; PR branches must never contain
// merge commits.
func VerifyRange(repoDir, baseRef, headRef string, allowMergeCommits bool) (Verdict, int) {
	v := newVerdict()
	baseHex, headHex, rerr := normalizeRangeRefs(baseRef, headRef)
	if rerr != nil {
		return rejectVerdict(v, rerr)
	}
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	head, err := repo.ResolveCommit(headHex)
	if err != nil {
		return rejectVerdict(v, err)
	}
	base, err := repo.ResolveCommit(baseHex)
	if err != nil {
		return rejectVerdict(v, err)
	}
	v.Base = base
	v.Head = head
	if base == head {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "base and head are the same commit"))
	}
	ancestor, err := repo.IsAncestor(base, head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if !ancestor {
		return rejectVerdict(v, gateErr("RANGE_NOT_ANCESTOR", "base is not an ancestor of head"))
	}
	commits, err := repo.RevListRange(base, head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if len(commits) == 0 {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "range contains no commits"))
	}
	verified := 0
	var last Verdict
	for _, commit := range commits {
		info, ierr := repo.CommitInfo(commit)
		if ierr != nil {
			return rejectVerdict(v, ierr)
		}
		if len(info.Parents) > 1 {
			switch rangeCommitAction(len(info.Parents), allowMergeCommits) {
			case "REJECT_MERGE":
				return rejectVerdict(v, gateErr("MERGE_COMMIT", "range contains a merge commit: "+commit))
			case "SKIP":
				continue
			}
		}
		parent := ""
		if len(info.Parents) == 1 {
			parent = info.Parents[0]
		}
		cv, code := VerifyCommit(repo.Dir, parent, commit)
		if code != 0 {
			return cv, code
		}
		last = cv
		verified++
	}
	if verified == 0 {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "range contains no verifiable commits"))
	}
	last.Base = base
	last.Head = head
	last.CommitsChecked = verified
	return last, 0
}

// VerifyMergeGroupRange verifies every non-merge commit in base..head for a
// GitHub merge_group range. Synthetic merge-queue merge commits are ignored by
// git rev-list --no-merges; every remaining commit must independently pass the
// single-commit gate (trailers, ledger pair, frozen specs, change manifest).
// The cumulative base..head diff must be fully covered by the verified
// non-merge commits (same paths and resulting blob ids), so an evil synthetic
// merge that adds or alters files is rejected.
func VerifyMergeGroupRange(repoDir, baseRef, headRef string) (Verdict, int) {
	v := newVerdict()
	baseHex, headHex, rerr := normalizeRangeRefs(baseRef, headRef)
	if rerr != nil {
		return rejectVerdict(v, rerr)
	}
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	head, err := repo.ResolveCommit(headHex)
	if err != nil {
		return rejectVerdict(v, err)
	}
	base, err := repo.ResolveCommit(baseHex)
	if err != nil {
		return rejectVerdict(v, err)
	}
	v.Base = base
	v.Head = head
	if base == head {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "base and head are the same commit"))
	}
	ancestor, err := repo.IsAncestor(base, head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if !ancestor {
		return rejectVerdict(v, gateErr("RANGE_NOT_ANCESTOR", "base is not an ancestor of head"))
	}
	commits, err := repo.RevListRangeNoMerges(base, head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if len(commits) == 0 {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "range contains no non-merge commits"))
	}
	covered := map[string]string{}
	verified := 0
	var last Verdict
	for _, commit := range commits {
		info, ierr := repo.CommitInfo(commit)
		if ierr != nil {
			return rejectVerdict(v, ierr)
		}
		if len(info.Parents) > 1 {
			return rejectVerdict(v, gateErr("MERGE_COMMIT", "non-merge range contains a merge commit: "+commit))
		}
		if len(info.Parents) == 0 {
			return rejectVerdict(v, gateErr("BASE_REQUIRED", "non-merge commit has no parent: "+commit))
		}
		parent := info.Parents[0]
		cv, code := VerifyCommit(repo.Dir, parent, commit)
		if code != 0 {
			return cv, code
		}
		changes, derr := repo.DiffChanges(parent, commit, false)
		if derr != nil {
			return rejectVerdict(v, derr)
		}
		for _, c := range changes {
			covered[c.Path] = c.NewOID
		}
		last = cv
		verified++
	}
	if verified == 0 {
		return rejectVerdict(v, gateErr("NO_COMMITS_IN_RANGE", "range contains no verifiable commits"))
	}
	cumulative, err := repo.DiffChanges(base, head, false)
	if err != nil {
		return rejectVerdict(v, err)
	}
	for _, c := range cumulative {
		oid, ok := covered[c.Path]
		if !ok {
			return rejectVerdict(v, gateErr("CUMULATIVE_MANIFEST_MISMATCH", "merge group change is not covered by verified commits: "+c.Path))
		}
		if oid != c.NewOID {
			return rejectVerdict(v, gateErr("CUMULATIVE_MANIFEST_MISMATCH", "merge group change content is not covered by verified commits: "+c.Path))
		}
	}
	last.Base = base
	last.Head = head
	last.CommitsChecked = verified
	return last, 0
}

func countNonLedger(changes []ChangedFile) int {
	n := 0
	for _, c := range changes {
		if c.Path != ledgerPath {
			n++
		}
	}
	return n
}

func readLedgerSnapshot(snap *Snapshot) ([]byte, error) {
	ent, ok := snap.Tree[ledgerPath]
	if !ok {
		return nil, gateErr("LEDGER_MISSING", "ledger missing at commit")
	}
	if ent.Type != "blob" || (ent.Mode != "100644" && ent.Mode != "100755") {
		return nil, gateErr("LEDGER_INVALID_MODE", "ledger is not a regular file")
	}
	return snap.Blobs.ReadBlob(ent.OID)
}

func readLedgerAtCommitWithReader(repo *GitRepo, commit string, reader *BlobReader) ([]byte, error) {
	mode, typ, oid, exists, err := repo.ListTreeEntry(commit, ledgerPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, gateErr("LEDGER_MISSING", "ledger missing at base commit")
	}
	if typ != "blob" || (mode != "100644" && mode != "100755") {
		return nil, gateErr("LEDGER_INVALID_MODE", "base ledger is not a regular file")
	}
	return reader.ReadBlob(oid)
}

func verifyBootstrap(repo *GitRepo, head string, v Verdict) (Verdict, int) {
	snap, err := repo.OpenSnapshot(head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	defer snap.Close()
	raw, err := readLedgerSnapshot(snap)
	if err != nil {
		return rejectVerdict(v, err)
	}
	ledger, err := ParseLedger(raw)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if len(ledger.Entries) != 2 {
		return rejectVerdict(v, gateErr("BOOTSTRAP_LEDGER_MISMATCH", "bootstrap ledger must have exactly GATE-0001 and RESULT-0001"))
	}
	gate := ledger.Entries[0]
	if gate.Kind != "GATE" || gate.Number != 1 || gate.Fields["Verdict"] != "PASS" {
		return rejectVerdict(v, gateErr("BOOTSTRAP_LEDGER_MISMATCH", "bootstrap GATE-0001 is invalid"))
	}
	changes, err := repo.DiffChanges("", head, true)
	if err != nil {
		return rejectVerdict(v, err)
	}
	v.ChangeID = gate.ChangeID
	v.Gate = "GATE-0001"
	v.FilesChecked = countNonLedger(changes)
	return passVerdict(v)
}

func VerifyStaged(repoDir string) (Verdict, int) {
	v := newVerdict()
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	head, err := repo.HeadCommit()
	if err != nil {
		return rejectVerdict(v, err)
	}
	if head == "" {
		return rejectVerdict(v, gateErr("BASE_REQUIRED", "verify-staged requires an existing HEAD commit"))
	}
	v.Base = head
	v.Head = head
	baseSnap, err := repo.OpenSnapshot(head)
	if err != nil {
		return rejectVerdict(v, err)
	}
	defer baseSnap.Close()
	baseLedgerRaw, err := readLedgerSnapshot(baseSnap)
	if err != nil {
		return rejectVerdict(v, err)
	}
	baseLedger, err := ParseLedger(baseLedgerRaw)
	if err != nil {
		return rejectVerdict(v, err)
	}
	stagedLedgerRaw, err := repo.ReadIndexRegularFile(ledgerPath)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if !bytes.HasPrefix(stagedLedgerRaw, baseLedgerRaw) {
		return rejectVerdict(v, gateErr("LEDGER_NOT_APPEND_ONLY", "staged ledger is not an append-only extension of HEAD ledger"))
	}
	stagedLedger, err := ParseLedger(stagedLedgerRaw)
	if err != nil {
		return rejectVerdict(v, err)
	}
	delta, err := ledgerDelta(stagedLedger, baseLedger)
	if err != nil {
		return rejectVerdict(v, err)
	}
	gateID := stagedLedger.LastGateID()
	if gateID == "" {
		return rejectVerdict(v, gateErr("GATE_MISSING", "staged ledger has no gate"))
	}
	pair, err := stagedLedger.FindPair(gateID)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if baseLedger.HasGateID(gateID) {
		return rejectVerdict(v, gateErr("GATE_NOT_LATEST", "staged ledger adds no new gate"))
	}
	if pair.Gate.Fields["Verdict"] != "PASS" {
		return rejectVerdict(v, gateErr("GATE_VERDICT_NOT_PASS", "selected GATE verdict is not PASS"))
	}
	tree, err := repo.WriteTree()
	if err != nil {
		return rejectVerdict(v, err)
	}
	stagedSnap, err := repo.OpenSnapshot(tree)
	if err != nil {
		return rejectVerdict(v, err)
	}
	defer stagedSnap.Close()
	changes, err := repo.DiffChanges(head, tree, false)
	if err != nil {
		return rejectVerdict(v, err)
	}
	_, mh, summaries, err := verifySpecsAndManifest(repo, stagedSnap, head, pair.Gate.ChangeID, gateID, pair, delta, changes)
	if err != nil {
		return rejectVerdict(v, err)
	}
	if err := verifyResultEvidence(stagedSnap, pair, requiredEvidence(changes)); err != nil {
		return rejectVerdict(v, err)
	}
	selectedRefs, err := parseSelectedG3(pair.Gate.Fields["G3 spec"])
	if err != nil {
		return rejectVerdict(v, err)
	}
	if err := verifyProtectedPaths(changes, selectedRefs); err != nil {
		return rejectVerdict(v, err)
	}
	v.ChangeID = pair.Gate.ChangeID
	v.Gate = gateID
	v.ManifestSHA256 = mh
	v.Specs = summaries
	v.FilesChecked = countNonLedger(changes)
	return passVerdict(v)
}

func VerifyPush(repoDir, remote string, stdin io.Reader) (Verdict, int) {
	v := newVerdict()
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	input, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil {
		return rejectVerdict(v, gateErr("ENVIRONMENT", "cannot read pre-push input"))
	}
	lines := strings.Split(strings.TrimSpace(string(input)), "\n")
	any := false
	last := v
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) != 4 {
			return rejectVerdict(v, gateErr("PUSH_INPUT_INVALID", "pre-push line must have four fields"))
		}
		localRef, localOID, remoteRef, remoteOID := fields[0], fields[1], fields[2], fields[3]
		_ = localRef
		_ = remote
		if !hexIDRe.MatchString(localOID) || !hexIDRe.MatchString(remoteOID) {
			return rejectVerdict(v, gateErr("PUSH_INPUT_INVALID", "pre-push object id is malformed"))
		}
		if localOID == repo.ZeroObject {
			if remoteRef == "refs/heads/main" {
				return rejectVerdict(v, gateErr("PROTECTED_REF_DELETE", "deleting main is forbidden"))
			}
			continue
		}
		var commits []string
		if remoteOID == repo.ZeroObject {
			commits, err = repo.RevListNew(localOID)
			if err != nil {
				return rejectVerdict(v, err)
			}
		} else {
			ok, err := repo.IsAncestor(remoteOID, localOID)
			if err != nil {
				return rejectVerdict(v, err)
			}
			if !ok {
				return rejectVerdict(v, gateErr("NON_FAST_FORWARD", "push is not a fast-forward"))
			}
			commits, err = repo.RevListRange(remoteOID, localOID)
			if err != nil {
				return rejectVerdict(v, err)
			}
		}
		for _, c := range commits {
			info, err := repo.CommitInfo(c)
			if err != nil {
				return rejectVerdict(v, err)
			}
			parents := info.Parents
			if len(parents) > 1 {
				return rejectVerdict(v, gateErr("MERGE_COMMIT", "pushed history contains a merge commit"))
			}
			base := ""
			if len(parents) == 1 {
				base = parents[0]
			}
			any = true
			last, code := VerifyCommit(repo.Dir, base, c)
			if code != 0 {
				return last, code
			}
		}
	}
	if !any {
		return passVerdict(v)
	}
	return last, 0
}
