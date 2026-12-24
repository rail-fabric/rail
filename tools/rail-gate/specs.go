// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	specIDRe   = regexp.MustCompile(`SPEC-[0-9]{3}`)
	specPathRe = regexp.MustCompile(`^specs/SPEC-([0-9]{3})\.md$`)
	specHashRe = regexp.MustCompile(`sha256:([0-9a-f]{64})`)
	specLineRe = regexp.MustCompile(`(?m)^- \*\*Status:\*\* (.*)$`)
)

type SpecRef struct {
	ID   string
	Hash string
}

type SpecFile struct {
	ID     string
	Hash   string
	Status string
	Bytes  []byte
}

func parseSelectedG3(g3 string) ([]SpecRef, error) {
	refs := make([]SpecRef, 0, 4)
	seen := map[string]string{}
	for _, seg := range strings.Split(g3, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		ids := specIDRe.FindAllString(seg, -1)
		hashes := specHashRe.FindAllStringSubmatch(seg, -1)
		if len(ids) != 1 || len(hashes) != 1 || !strings.Contains(seg, "FROZEN") {
			return nil, gateErr("SPEC_HASH_MISMATCH", "G3 spec segment must contain exactly one SPEC id, one sha256 hash, and FROZEN")
		}
		id := ids[0]
		h := hashes[0][1]
		if prev, ok := seen[id]; ok && prev != h {
			return nil, gateErr("SPEC_HASH_MISMATCH", "conflicting hashes for "+id)
		}
		if _, ok := seen[id]; !ok {
			seen[id] = h
			refs = append(refs, SpecRef{ID: id, Hash: h})
		}
	}
	if len(refs) == 0 {
		return nil, gateErr("SPEC_HASH_MISMATCH", "G3 spec has no FROZEN spec reference")
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	return refs, nil
}

func g3Mentions(g3, id, hash string) bool {
	if !strings.Contains(g3, "FROZEN") {
		return false
	}
	if !strings.Contains(g3, id) || !strings.Contains(g3, hash) {
		return false
	}
	return true
}

func parseSpecStatus(content []byte) (string, error) {
	if !utf8.Valid(content) {
		return "", gateErr("SPEC_NOT_FROZEN", "spec is not valid UTF-8")
	}
	if strings.Contains(string(content), "\r") {
		return "", gateErr("SPEC_NOT_FROZEN", "spec contains CR bytes")
	}
	lines := strings.Split(string(content), "\n")
	limit := 12
	if len(lines) < limit {
		limit = len(lines)
	}
	status := ""
	for _, ln := range lines[:limit] {
		m := specLineRe.FindStringSubmatch(ln)
		if m != nil {
			if status != "" {
				return "", gateErr("SPEC_NOT_FROZEN", "spec has multiple status lines")
			}
			status = strings.TrimSpace(m[1])
		}
	}
	if status == "" {
		return "", gateErr("SPEC_NOT_FROZEN", "spec has no status line in first 12 lines")
	}
	return status, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readSpecAtCommit(repo *GitRepo, commit, id string) (*SpecFile, error) {
	snap, err := repo.OpenSnapshot(commit)
	if err != nil {
		return nil, err
	}
	defer snap.Close()
	return readSpecAtSnapshot(snap, id)
}

func readSpecAtSnapshot(snap *Snapshot, id string) (*SpecFile, error) {
	path := "specs/" + id + ".md"
	ent, ok := snap.Tree[path]
	if !ok {
		return nil, gateErr("SPEC_MISSING", "spec not found at head: "+path)
	}
	if ent.Type != "blob" || (ent.Mode != "100644" && ent.Mode != "100755") {
		return nil, gateErr("FILE_MODE_INVALID", "spec is not a regular file: "+path)
	}
	content, err := snap.Blobs.ReadBlob(ent.OID)
	if err != nil {
		return nil, err
	}
	status, err := parseSpecStatus(content)
	if err != nil {
		return nil, err
	}
	return &SpecFile{ID: id, Hash: sha256Hex(content), Status: status, Bytes: content}, nil
}

func changedSpecIDs(changes []ChangedFile) []string {
	ids := map[string]bool{}
	for _, c := range changes {
		m := specPathRe.FindStringSubmatch(c.Path)
		if m != nil {
			ids["SPEC-"+m[1]] = true
		}
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
