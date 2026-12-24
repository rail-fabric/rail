// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

var (
	changeIDRe = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{2,63}$`)
	gateIDRe   = regexp.MustCompile(`^GATE-[0-9]{4}$`)
	specIDOnly = regexp.MustCompile(`^SPEC-[0-9]{3}$`)
	hex64Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validateRepoPath(p string) error {
	if len(p) == 0 || len(p) > maxPathBytes {
		return gateErr("PATH_INVALID", "path length out of range")
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b < 0x20 || b > 0x7e {
			return gateErr("PATH_INVALID", "path contains non-printable or non-ASCII byte")
		}
		switch b {
		case '\\', ':', '"', '*', '?', '[', ']', '<', '>', '|':
			return gateErr("PATH_INVALID", "path contains forbidden character")
		}
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return gateErr("PATH_INVALID", "path is absolute or has trailing slash")
	}
	parts := strings.Split(p, "/")
	if len(parts) > maxPathComponents {
		return gateErr("PATH_INVALID", "path has too many components")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return gateErr("PATH_INVALID", "path has empty, dot, or dot-dot component")
		}
		if strings.EqualFold(part, ".git") {
			return gateErr("PATH_INVALID", "path touches .git metadata")
		}
		if strings.HasPrefix(part, " ") || strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".") {
			return gateErr("PATH_INVALID", "path component starts/ends with space or ends with dot")
		}
	}
	return nil
}

func jcsString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				const hexdigits = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hexdigits[c>>4])
				b.WriteByte(hexdigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

type ManifestFile struct {
	Mode   string
	Path   string
	SHA256 string
}

type ManifestSpec struct {
	ID     string
	SHA256 string
	Status string
}

func BuildManifest(repo *GitRepo, reader *BlobReader, baseCommit, changeID, gateID string, changes []ChangedFile, specs []ManifestSpec) ([]byte, string, int, error) {
	if !hexIDRe.MatchString(baseCommit) {
		return nil, "", 0, gateErr("MANIFEST_MISMATCH", "base commit id is malformed")
	}
	if !changeIDRe.MatchString(changeID) {
		return nil, "", 0, gateErr("TRAILER_INVALID", "change id is malformed")
	}
	if !gateIDRe.MatchString(gateID) {
		return nil, "", 0, gateErr("GATE_MISSING", "gate id is malformed")
	}
	zero64 := strings.Repeat("0", 64)
	files := make([]ManifestFile, 0, len(changes))
	var totalBytes int64
	ownReader := false
	if reader == nil {
		var err error
		reader, err = repo.NewBlobReader(maxBlobBytes)
		if err != nil {
			return nil, "", 0, err
		}
		ownReader = true
	}
	if ownReader {
		defer reader.Close()
	}
	for _, c := range changes {
		if c.Path == ledgerPath {
			if c.Status == "D" || c.NewMode == "000000" {
				return nil, "", 0, gateErr("LEDGER_INVALID_MODE", "ledger may not be deleted")
			}
			if c.NewMode != "100644" && c.NewMode != "100755" {
				return nil, "", 0, gateErr("LEDGER_INVALID_MODE", "ledger must be a regular file")
			}
			continue
		}
		if err := validateRepoPath(c.Path); err != nil {
			return nil, "", 0, err
		}
		if c.NewMode == "120000" || c.OldMode == "120000" {
			return nil, "", 0, gateErr("SYMLINK_FORBIDDEN", "symlink mode is forbidden: "+c.Path)
		}
		if c.NewMode == "160000" || c.OldMode == "160000" {
			return nil, "", 0, gateErr("SUBMODULE_FORBIDDEN", "submodule mode is forbidden: "+c.Path)
		}
		var mf ManifestFile
		mf.Path = c.Path
		switch c.Status {
		case "D":
			if c.NewMode != "000000" {
				return nil, "", 0, gateErr("FILE_MODE_INVALID", "deletion must have mode 000000")
			}
			mf.Mode = "000000"
			mf.SHA256 = zero64
		case "A", "M":
			if c.NewMode != "100644" && c.NewMode != "100755" {
				return nil, "", 0, gateErr("FILE_MODE_INVALID", "regular file mode required: "+c.Path)
			}
			blob, err := reader.ReadBlob(c.NewOID)
			if err != nil {
				return nil, "", 0, err
			}
			totalBytes += int64(len(blob))
			if totalBytes > maxTotalBytes {
				return nil, "", 0, gateErr("TOTAL_TOO_LARGE", "total changed bytes exceed 256 MiB")
			}
			mf.Mode = c.NewMode
			mf.SHA256 = sha256Hex(blob)
		default:
			return nil, "", 0, gateErr("FILE_MODE_INVALID", "unsupported change status: "+c.Status)
		}
		files = append(files, mf)
		if len(files) > maxFiles {
			return nil, "", 0, gateErr("TOO_MANY_FILES", "changed files exceed 10000")
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for i := 1; i < len(files); i++ {
		if files[i-1].Path == files[i].Path {
			return nil, "", 0, gateErr("PATH_INVALID", "duplicate manifest path")
		}
	}
	specs = append([]ManifestSpec(nil), specs...)
	sort.Slice(specs, func(i, j int) bool { return specs[i].ID < specs[j].ID })
	dedup := specs[:0]
	for _, s := range specs {
		if len(dedup) > 0 && dedup[len(dedup)-1].ID == s.ID {
			if dedup[len(dedup)-1] != s {
				return nil, "", 0, gateErr("SPEC_HASH_MISMATCH", "conflicting manifest spec entries")
			}
			continue
		}
		if !specIDOnly.MatchString(s.ID) || !hex64Re.MatchString(s.SHA256) || s.Status != "FROZEN" {
			return nil, "", 0, gateErr("SPEC_NOT_FROZEN", "manifest spec entry is not FROZEN")
		}
		dedup = append(dedup, s)
	}
	specs = dedup
	var b strings.Builder
	b.WriteString(`{"base_commit":`)
	b.WriteString(jcsString(baseCommit))
	b.WriteString(`,"change_id":`)
	b.WriteString(jcsString(changeID))
	b.WriteString(`,"files":[`)
	for i, f := range files {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"mode":`)
		b.WriteString(jcsString(f.Mode))
		b.WriteString(`,"path":`)
		b.WriteString(jcsString(f.Path))
		b.WriteString(`,"sha256":`)
		b.WriteString(jcsString(f.SHA256))
		b.WriteByte('}')
	}
	b.WriteString(`],"gate":`)
	b.WriteString(jcsString(gateID))
	b.WriteString(`,"specs":[`)
	for i, s := range specs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":`)
		b.WriteString(jcsString(s.ID))
		b.WriteString(`,"sha256":`)
		b.WriteString(jcsString(s.SHA256))
		b.WriteString(`,"status":`)
		b.WriteString(jcsString(s.Status))
		b.WriteByte('}')
	}
	b.WriteString(`]}`)
	canon := []byte(b.String())
	sum := sha256.Sum256(canon)
	return canon, hex.EncodeToString(sum[:]), len(files), nil
}
