// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type GitRepo struct {
	Dir        string
	ZeroObject string
}

type ChangedFile struct {
	Path    string
	Status  string
	OldMode string
	NewMode string
	OldOID  string
	NewOID  string
}

func OpenRepo(dir string) (*GitRepo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, gateErr("ENVIRONMENT", "cannot resolve repo path")
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return nil, gateErr("ENVIRONMENT", "repo path is not a directory")
	}
	r := &GitRepo{Dir: abs}
	out, _, err := r.runGit(nil, "rev-parse", "--is-inside-work-tree", "--show-object-format")
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil || len(lines) != 2 || strings.TrimSpace(lines[0]) != "true" {
		return nil, gateErr("NOT_A_GIT_WORKTREE", "repo is not a Git work tree")
	}
	switch strings.TrimSpace(lines[1]) {
	case "sha1":
		r.ZeroObject = strings.Repeat("0", 40)
	case "sha256":
		r.ZeroObject = strings.Repeat("0", 64)
	default:
		return nil, gateErr("ENVIRONMENT", "unsupported Git object format")
	}
	return r, nil
}

func gitEnv() []string {
	env := os.Environ()
	drop := map[string]bool{
		"GIT_DIR": true, "GIT_WORK_TREE": true, "GIT_INDEX_FILE": true,
		"GIT_COMMON_DIR": true, "GIT_OBJECT_DIRECTORY": true,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": true, "GIT_PREFIX": true,
	}
	out := make([]string, 0, len(env)+10)
	for _, kv := range env {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if drop[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GIT_PAGER=cat",
		"GIT_ALLOW_PROTOCOL=file",
		"LC_ALL=C",
		"LANG=C",
	)
	return out
}

func (r *GitRepo) gitCommand(args ...string) *exec.Cmd {
	full := []string{"-C", r.Dir,
		"-c", "core.quotepath=false",
		"-c", "core.autocrlf=false",
		"-c", "core.safecrlf=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.untrackedCache=false",
		"-c", "diff.external=",
		"-c", "protocol.file.allow=never",
		"-c", "submodule.recurse=false",
		"-c", "diff.ignoreSubmodules=all",
	}
	full = append(full, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = gitEnv()
	return cmd
}

func (r *GitRepo) runGit(stdin []byte, args ...string) ([]byte, []byte, error) {
	cmd := r.gitCommand(args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func (r *GitRepo) runGitOK(args ...string) ([]byte, error) {
	out, errOut, err := r.runGit(nil, args...)
	if err != nil {
		return nil, gateErr("ENVIRONMENT", "git command failed: "+firstLine(string(errOut)))
	}
	return out, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

var hexIDRe = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)

func (r *GitRepo) ResolveCommit(ref string) (string, error) {
	ids, err := r.ResolveCommits([]string{ref})
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

func (r *GitRepo) ResolveCommits(refs []string) ([]string, error) {
	if len(refs) == 0 {
		return nil, gateErr("COMMIT_NOT_FOUND", "no commit reference")
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if strings.TrimSpace(ref) == "" {
			return nil, gateErr("COMMIT_NOT_FOUND", "empty commit reference")
		}
		raw, _, err := r.runGit(nil, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
		if err != nil {
			return nil, gateErr("COMMIT_NOT_FOUND", "commit not found: "+ref)
		}
		oid := strings.TrimSpace(string(raw))
		if !hexIDRe.MatchString(oid) {
			return nil, gateErr("COMMIT_NOT_FOUND", "resolved commit id is malformed")
		}
		out = append(out, oid)
	}
	return out, nil
}

func (r *GitRepo) HeadCommit() (string, error) {
	out, _, err := r.runGit(nil, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}")
	if err != nil {
		return "", nil
	}
	oid := strings.TrimSpace(string(out))
	if !hexIDRe.MatchString(oid) {
		return "", gateErr("ENVIRONMENT", "HEAD commit id is malformed")
	}
	return oid, nil
}

func (r *GitRepo) CommitParents(oid string) ([]string, error) {
	out, err := r.runGitOK("rev-list", "--parents", "-n", "1", oid)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 || fields[0] != oid {
		return nil, gateErr("COMMIT_NOT_FOUND", "cannot read commit parents")
	}
	return fields[1:], nil
}

type CommitInfo struct {
	Parents []string
	Message string
}

func (r *GitRepo) CommitInfo(oid string) (*CommitInfo, error) {
	out, err := r.runGitOK("cat-file", "commit", oid)
	if err != nil {
		return nil, err
	}
	idx := bytes.Index(out, []byte("\n\n"))
	if idx < 0 {
		return nil, gateErr("TRAILER_MISSING", "commit has no message body")
	}
	header := strings.Split(string(out[:idx]), "\n")
	parents := make([]string, 0, 2)
	for _, ln := range header {
		if strings.HasPrefix(ln, "parent ") {
			p := strings.TrimSpace(strings.TrimPrefix(ln, "parent "))
			if !hexIDRe.MatchString(p) {
				return nil, gateErr("COMMIT_NOT_FOUND", "commit has malformed parent")
			}
			parents = append(parents, p)
		}
	}
	msg := out[idx+2:]
	if !utf8.Valid(msg) {
		return nil, gateErr("TRAILER_INVALID", "commit message is not valid UTF-8")
	}
	return &CommitInfo{Parents: parents, Message: string(msg)}, nil
}

func (r *GitRepo) CommitMessage(oid string) (string, error) {
	out, err := r.runGitOK("cat-file", "commit", oid)
	if err != nil {
		return "", err
	}
	idx := bytes.Index(out, []byte("\n\n"))
	if idx < 0 {
		return "", gateErr("TRAILER_MISSING", "commit has no message body")
	}
	msg := out[idx+2:]
	if !utf8.Valid(msg) {
		return "", gateErr("TRAILER_INVALID", "commit message is not valid UTF-8")
	}
	return string(msg), nil
}

func (r *GitRepo) DiffChanges(base, head string, root bool) ([]ChangedFile, error) {
	args := []string{"diff-tree", "-r", "--no-renames", "--raw", "-z", "--no-commit-id"}
	if root {
		args = append(args, "--root", head)
	} else {
		args = append(args, base, head)
	}
	out, err := r.runGitOK(args...)
	if err != nil {
		return nil, err
	}
	tokens := bytes.Split(out, []byte{0})
	if len(tokens) > 0 && len(tokens[len(tokens)-1]) == 0 {
		tokens = tokens[:len(tokens)-1]
	}
	if len(tokens)%2 != 0 {
		return nil, gateErr("ENVIRONMENT", "malformed git diff-tree output")
	}
	changes := make([]ChangedFile, 0, len(tokens)/2)
	seen := map[string]bool{}
	for i := 0; i < len(tokens); i += 2 {
		meta := string(tokens[i])
		pathBytes := tokens[i+1]
		if !strings.HasPrefix(meta, ":") {
			return nil, gateErr("ENVIRONMENT", "malformed diff-tree metadata")
		}
		parts := strings.Fields(meta[1:])
		if len(parts) != 5 {
			return nil, gateErr("ENVIRONMENT", "malformed diff-tree record")
		}
		status := parts[4]
		if len(status) != 1 {
			return nil, gateErr("ENVIRONMENT", "unexpected diff-tree status")
		}
		path := string(pathBytes)
		if !utf8.Valid(pathBytes) {
			return nil, gateErr("PATH_NOT_UTF8", "changed path is not valid UTF-8")
		}
		if seen[path] {
			return nil, gateErr("PATH_INVALID", "duplicate changed path")
		}
		seen[path] = true
		changes = append(changes, ChangedFile{
			Path: path, Status: status, OldMode: parts[0], NewMode: parts[1], OldOID: parts[2], NewOID: parts[3],
		})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

func (r *GitRepo) ListTreeEntry(commit, path string) (mode, typ, oid string, exists bool, err error) {
	out, err := r.runGitOK("ls-tree", "-z", "--full-tree", commit, "--", path)
	if err != nil {
		return "", "", "", false, err
	}
	records := bytes.Split(out, []byte{0})
	for _, rec := range records {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return "", "", "", false, gateErr("ENVIRONMENT", "malformed ls-tree output")
		}
		meta := strings.Fields(string(rec[:tab]))
		entryPath := string(rec[tab+1:])
		if len(meta) != 3 {
			return "", "", "", false, gateErr("ENVIRONMENT", "malformed ls-tree metadata")
		}
		if entryPath == path {
			return meta[0], meta[1], meta[2], true, nil
		}
	}
	return "", "", "", false, nil
}

func (r *GitRepo) ReadBlob(oid string, max int64) ([]byte, error) {
	if !hexIDRe.MatchString(oid) {
		return nil, gateErr("ENVIRONMENT", "blob id is malformed")
	}
	sizeOut, err := r.runGitOK("cat-file", "-s", oid)
	if err != nil {
		return nil, err
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(sizeOut)), 10, 64)
	if err != nil || size < 0 {
		return nil, gateErr("ENVIRONMENT", "cannot read blob size")
	}
	if size > max {
		return nil, gateErr("BLOB_TOO_LARGE", "blob exceeds 16 MiB")
	}
	out, err := r.runGitOK("cat-file", "blob", oid)
	if err != nil {
		return nil, err
	}
	if int64(len(out)) != size {
		return nil, gateErr("ENVIRONMENT", "blob size changed while reading")
	}
	return out, nil
}

type BlobReader struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
	max   int64
}

func (r *GitRepo) NewBlobReader(max int64) (*BlobReader, error) {
	cmd := r.gitCommand("cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, gateErr("ENVIRONMENT", "cannot open git cat-file stdin")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, gateErr("ENVIRONMENT", "cannot open git cat-file stdout")
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, gateErr("ENVIRONMENT", "cannot start git cat-file")
	}
	return &BlobReader{cmd: cmd, stdin: stdin, out: bufio.NewReaderSize(stdout, 64*1024), max: max}, nil
}

func (b *BlobReader) ReadBlob(oid string) ([]byte, error) {
	if !hexIDRe.MatchString(oid) {
		return nil, gateErr("ENVIRONMENT", "blob id is malformed")
	}
	if _, err := io.WriteString(b.stdin, oid+"\n"); err != nil {
		return nil, gateErr("ENVIRONMENT", "cannot write to git cat-file")
	}
	line, err := b.out.ReadString('\n')
	if err != nil {
		return nil, gateErr("ENVIRONMENT", "cannot read git cat-file header")
	}
	fields := strings.Fields(line)
	if len(fields) == 2 && fields[1] == "missing" {
		return nil, gateErr("ENVIRONMENT", "blob object missing")
	}
	if len(fields) != 3 || fields[1] != "blob" {
		return nil, gateErr("ENVIRONMENT", "unexpected git cat-file header")
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		return nil, gateErr("ENVIRONMENT", "invalid git cat-file size")
	}
	if size > b.max {
		return nil, gateErr("BLOB_TOO_LARGE", "blob exceeds 16 MiB")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(b.out, buf); err != nil {
		return nil, gateErr("ENVIRONMENT", "truncated git cat-file content")
	}
	lf, err := b.out.ReadByte()
	if err != nil || lf != '\n' {
		return nil, gateErr("ENVIRONMENT", "malformed git cat-file terminator")
	}
	return buf, nil
}

func (b *BlobReader) Close() error {
	if b.stdin != nil {
		_ = b.stdin.Close()
	}
	if b.cmd != nil {
		_ = b.cmd.Wait()
	}
	return nil
}

type TreeEntry struct {
	Mode string
	Type string
	OID  string
}

type Snapshot struct {
	Tree  map[string]TreeEntry
	Blobs *BlobReader
}

func (r *GitRepo) OpenSnapshot(treeish string) (*Snapshot, error) {
	out, err := r.runGitOK("ls-tree", "-r", "-z", treeish)
	if err != nil {
		return nil, err
	}
	tree := make(map[string]TreeEntry)
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return nil, gateErr("ENVIRONMENT", "malformed ls-tree output")
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) != 3 {
			return nil, gateErr("ENVIRONMENT", "malformed ls-tree metadata")
		}
		path := string(rec[tab+1:])
		if !utf8.ValidString(path) {
			return nil, gateErr("PATH_NOT_UTF8", "tree contains a non-UTF-8 path")
		}
		tree[path] = TreeEntry{Mode: meta[0], Type: meta[1], OID: meta[2]}
	}
	blobs, err := r.NewBlobReader(maxBlobBytes)
	if err != nil {
		return nil, err
	}
	return &Snapshot{Tree: tree, Blobs: blobs}, nil
}

func (s *Snapshot) Close() {
	if s != nil && s.Blobs != nil {
		_ = s.Blobs.Close()
	}
}

func (s *Snapshot) ReadRegular(path string) ([]byte, error) {
	ent, ok := s.Tree[path]
	if !ok {
		return nil, gateErr("FILE_NOT_FOUND", "path not found: "+path)
	}
	if ent.Type != "blob" || (ent.Mode != "100644" && ent.Mode != "100755") {
		return nil, gateErr("LEDGER_INVALID_MODE", "path is not a regular file: "+path)
	}
	return s.Blobs.ReadBlob(ent.OID)
}

func (s *Snapshot) ExistsRegular(path string) bool {
	ent, ok := s.Tree[path]
	return ok && ent.Type == "blob" && (ent.Mode == "100644" || ent.Mode == "100755")
}

func (r *GitRepo) ReadFileAtCommit(commit, path string) ([]byte, string, error) {
	mode, typ, oid, exists, err := r.ListTreeEntry(commit, path)
	if err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", gateErr("FILE_NOT_FOUND", "path not found: "+path)
	}
	if typ != "blob" {
		return nil, "", gateErr("LEDGER_INVALID_MODE", "path is not a blob: "+path)
	}
	if mode != "100644" && mode != "100755" {
		return nil, "", gateErr("LEDGER_INVALID_MODE", "path is not a regular file: "+path)
	}
	content, err := r.ReadBlob(oid, maxBlobBytes)
	if err != nil {
		return nil, "", err
	}
	return content, mode, nil
}

func (r *GitRepo) ReadCommitRegularFile(commit, path string) ([]byte, string, error) {
	mode, typ, oid, exists, err := r.ListTreeEntry(commit, path)
	if err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", gateErr("LEDGER_MISSING", "ledger missing at commit")
	}
	if typ != "blob" || (mode != "100644" && mode != "100755") {
		return nil, "", gateErr("LEDGER_INVALID_MODE", "ledger is not a regular file")
	}
	content, err := r.ReadBlob(oid, maxLedgerBytes)
	if err != nil {
		return nil, "", err
	}
	return content, mode, nil
}

func (r *GitRepo) ReadIndexRegularFile(path string) ([]byte, error) {
	out, _, err := r.runGit(nil, "rev-parse", "--verify", "--end-of-options", ":"+path)
	if err != nil {
		return nil, gateErr("INDEX_LEDGER_MISSING", "path is not staged: "+path)
	}
	oid := strings.TrimSpace(string(out))
	if !hexIDRe.MatchString(oid) {
		return nil, gateErr("INDEX_LEDGER_MISSING", "staged path id is malformed")
	}
	content, err := r.ReadBlob(oid, maxLedgerBytes)
	if err != nil {
		return nil, err
	}
	return content, nil
}

func (r *GitRepo) WriteTree() (string, error) {
	out, err := r.runGitOK("ls-files", "-u", "-z")
	if err != nil {
		return "", err
	}
	if len(out) != 0 {
		return "", gateErr("UNMERGED_INDEX", "index has unmerged entries")
	}
	treeOut, err := r.runGitOK("write-tree")
	if err != nil {
		return "", err
	}
	tree := strings.TrimSpace(string(treeOut))
	if !hexIDRe.MatchString(tree) {
		return "", gateErr("ENVIRONMENT", "git write-tree returned malformed id")
	}
	return tree, nil
}

func (r *GitRepo) IsAncestor(ancestor, descendant string) (bool, error) {
	_, _, err := r.runGit(nil, "merge-base", "--is-ancestor", ancestor, descendant)
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, gateErr("ENVIRONMENT", "git merge-base failed")
}

func (r *GitRepo) RevListRange(remote, local string) ([]string, error) {
	out, err := r.runGitOK("rev-list", "--reverse", "--topo-order", remote+".."+local)
	if err != nil {
		return nil, err
	}
	return splitLines(out), nil
}

// RevListRangeNoMerges enumerates every non-merge commit in base..head using
// git rev-list --no-merges --reverse. GitHub's merge_queue synthetic merge
// commits are excluded while every queued PR commit is returned.
func (r *GitRepo) RevListRangeNoMerges(remote, local string) ([]string, error) {
	out, err := r.runGitOK("rev-list", "--no-merges", "--reverse", "--topo-order", remote+".."+local)
	if err != nil {
		return nil, err
	}
	return splitLines(out), nil
}

func (r *GitRepo) RevListNew(local string) ([]string, error) {
	out, err := r.runGitOK("rev-list", "--reverse", "--topo-order", local, "--not", "--remotes")
	if err != nil {
		return nil, err
	}
	return splitLines(out), nil
}

func splitLines(out []byte) []string {
	fields := strings.Fields(string(out))
	res := make([]string, 0, len(fields))
	for _, f := range fields {
		if hexIDRe.MatchString(f) {
			res = append(res, f)
		}
	}
	return res
}

func (r *GitRepo) HooksDir() (string, error) {
	gitDirOut, err := r.runGitOK("rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	gitDir := strings.TrimSpace(string(gitDirOut))
	if gitDir == "" {
		return "", gateErr("ENVIRONMENT", "empty git dir")
	}
	cfgOut, _, cfgErr := r.runGit(nil, "config", "--get", "core.hooksPath")
	if cfgErr == nil && strings.TrimSpace(string(cfgOut)) != "" {
		return "", gateErr("HOOKS_PATH_CONFLICT", "core.hooksPath is configured; refusing to install unused hooks")
	}
	return filepath.Join(gitDir, "hooks"), nil
}

func (r *GitRepo) CheckRefFormat(name string) error {
	if name == "" || strings.HasPrefix(name, "-") {
		return gateErr("ENVIRONMENT", "invalid ref name")
	}
	_, err := r.runGitOK("check-ref-format", name)
	return err
}

func (r *GitRepo) String() string {
	return fmt.Sprintf("GitRepo(%s)", r.Dir)
}
