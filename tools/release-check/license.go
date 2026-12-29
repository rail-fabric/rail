// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	agplSPDX   = "AGPL-3.0-only"
	apacheSPDX = "Apache-2.0"

	agplSHA256   = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
	apacheSHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
)

var canonicalLicenseFiles = map[string]string{
	"LICENSE":                           agplSHA256,
	"LICENSE-APACHE-2.0":                apacheSHA256,
	"LICENSES/AGPL-3.0-only.txt":        agplSHA256,
	"LICENSES/Apache-2.0.txt":           apacheSHA256,
	"packages/rust/rail-wire/LICENSE":   apacheSHA256,
	"packages/rust/rail-verify/LICENSE": apacheSHA256,
	"packages/rust/rail-sdk/LICENSE":    apacheSHA256,
	"packages/npm/rail-wire/LICENSE":    apacheSHA256,
	"packages/npm/sdk/LICENSE":          apacheSHA256,
}

var skipDirs = map[string]bool{
	".git": true, ".agents": true, ".aider": true, ".claude": true, ".codex": true,
	".copilot": true, ".cursor": true, ".gemini": true, ".specstory": true,
	".workbuddy": true, ".workbuddy-ai": true, ".windsurf": true,
	"target": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, "out": true, "bin": true, "coverage": true, ".cache": true,
	"tmp": true, ".tmp": true, "__pycache__": true, ".venv": true, "venv": true,
	".idea": true, ".vscode": true, ".rail": true,
}

var headerExtensions = map[string]bool{
	".go": true, ".py": true, ".rs": true, ".js": true, ".mjs": true,
	".cjs": true, ".ts": true, ".sh": true, ".ps1": true, ".yml": true, ".yaml": true,
}

func normPath(p string) string {
	return filepath.ToSlash(filepath.Clean(p))
}

func isExemptHeader(rel string) bool {
	rel = normPath(rel)
	if rel == "LICENSE" || rel == "LICENSE-APACHE-2.0" || rel == "NOTICE" || rel == "DCO.txt" || rel == "CLA.md" ||
		rel == "README.md" || rel == "SECURITY.md" || rel == "CONTRIBUTING.md" || rel == "LICENSING.md" ||
		rel == ".gitignore" || rel == ".gitattributes" {
		return true
	}
	exemptPrefixes := []string{
		"specs/", "LICENSES/", ".github/ISSUE_TEMPLATE/", ".github/rulesets/",
	}
	for _, p := range exemptPrefixes {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	base := filepath.Base(rel)
	if base == "package.json" || base == "package-lock.json" || base == "Cargo.lock" ||
		base == "go.mod" || base == "go.sum" || base == "CODEOWNERS" || base == "PULL_REQUEST_TEMPLATE.md" {
		return true
	}
	return false
}

func expectedLicense(rel string) string {
	rel = normPath(rel)
	if strings.HasPrefix(rel, "core/") {
		return agplSPDX
	}
	return apacheSPDX
}

func expectedComment(rel string) string {
	switch filepath.Ext(rel) {
	case ".py", ".sh", ".ps1", ".yml", ".yaml":
		return "#"
	default:
		return "//"
	}
}

func fileSHA256(path string) (string, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func checkSPDXHeader(path, rel string) (string, string) {
	rel = normPath(rel)
	data, err := os.ReadFile(path)
	if err != nil {
		return "FILE_READ_ERROR", rel
	}
	return checkSPDXHeaderText(rel, data)
}

func checkSPDXHeaderText(rel string, data []byte) (string, string) {
	rel = normPath(rel)
	text := string(data)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	// Any SPDX license identifier in the header must be one of the two
	// identifiers permitted by the matrix.
	for i := 0; i < len(lines) && i < 20; i++ {
		if !strings.Contains(lines[i], "SPDX-License-Identifier:") {
			continue
		}
		idx := strings.Index(lines[i], "SPDX-License-Identifier:")
		value := strings.TrimSpace(lines[i][idx+len("SPDX-License-Identifier:"):])
		value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "*/"))
		if value != agplSPDX && value != apacheSPDX {
			return "LICENSE_DISALLOWED", rel + ": " + value
		}
	}
	start := 0
	if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
		start = 1
	}
	if len(lines) < start+2 {
		return "SPDX_MISSING", rel
	}
	comment := expectedComment(rel)
	wantCopy := comment + " SPDX-FileCopyrightText: 2026 Rail Contributors"
	wantLic := comment + " SPDX-License-Identifier: " + expectedLicense(rel)
	if lines[start] != wantCopy {
		if !strings.Contains(lines[start], "SPDX-") {
			return "SPDX_MISSING", rel
		}
		return "SPDX_MISMATCH", rel + ": copyright header"
	}
	if lines[start+1] != wantLic {
		if strings.Contains(lines[start+1], "SPDX-License-Identifier:") {
			return "SPDX_MISMATCH", rel + ": license identifier"
		}
		return "SPDX_MISSING", rel + ": license identifier"
	}
	// Reject any conflicting SPDX license line anywhere in the first 20 lines.
	for i := 0; i < len(lines) && i < 20; i++ {
		if i == start+1 {
			continue
		}
		if strings.Contains(lines[i], "SPDX-License-Identifier:") {
			return "SPDX_DUPLICATE", rel
		}
	}
	return "", ""
}

func checkLicense(repo string) *result {
	res := newResult("license")
	checked := 0
	headers := 0
	canonical := 0

	for rel, want := range canonicalLicenseFiles {
		path := filepath.Join(repo, filepath.FromSlash(rel))
		got, size, err := fileSHA256(path)
		if err != nil {
			res.reject("LICENSE_MISSING " + rel)
			continue
		}
		if got != want {
			res.reject("LICENSE_HASH_MISMATCH " + rel)
			continue
		}
		if size == 0 {
			res.reject("LICENSE_EMPTY " + rel)
			continue
		}
		canonical++
	}

	noticePath := filepath.Join(repo, "NOTICE")
	notice, err := os.ReadFile(noticePath)
	if err != nil {
		res.reject("NOTICE_MISSING")
	} else {
		ns := string(notice)
		for _, needle := range []string{"Rail", "Apache-2.0", "AGPL-3.0-only"} {
			if !strings.Contains(ns, needle) {
				res.reject("NOTICE_INVALID missing " + needle)
			}
		}
	}

	// Package metadata must agree with the permissive matrix.
	for _, crate := range []string{"rail-wire", "rail-verify", "rail-sdk"} {
		rel := "packages/rust/" + crate + "/Cargo.toml"
		cargoPath := filepath.Join(repo, "packages", "rust", crate, "Cargo.toml")
		if data, rerr := os.ReadFile(cargoPath); rerr != nil {
			res.reject("CARGO_MANIFEST_MISSING " + rel)
		} else if !strings.Contains(string(data), `license = "Apache-2.0"`) {
			res.reject("PACKAGE_LICENSE_MISMATCH " + rel)
		}
	}
	for _, pkgDir := range []string{"rail-wire", "sdk"} {
		rel := "packages/npm/" + pkgDir + "/package.json"
		npmPath := filepath.Join(repo, "packages", "npm", pkgDir, "package.json")
		if data, rerr := os.ReadFile(npmPath); rerr != nil {
			res.reject("NPM_MANIFEST_MISSING " + rel)
		} else {
			var pkg struct {
				License string `json:"license"`
			}
			if jerr := json.Unmarshal(data, &pkg); jerr != nil || pkg.License != apacheSPDX {
				res.reject("PACKAGE_LICENSE_MISMATCH " + rel)
			}
		}
	}

	err = filepath.WalkDir(repo, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			if path != repo && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(repo, path)
		if rerr != nil {
			return nil
		}
		rel = normPath(rel)
		if isExemptHeader(rel) {
			return nil
		}
		if !headerExtensions[filepath.Ext(rel)] {
			return nil
		}
		checked++
		code, detail := checkSPDXHeader(path, rel)
		if code != "" {
			res.reject(code + " " + detail)
		} else {
			headers++
		}
		return nil
	})
	if err != nil {
		res.reject("WALK_ERROR " + err.Error())
	}

	for _, r := range checkLicenseBoundary(repo) {
		res.reject(r)
	}

	res.Details = map[string]any{
		"canonical_license_files": canonical,
		"spdx_files_checked":      checked,
		"spdx_headers_valid":      headers,
		"license_boundary":        "checked",
	}
	sort.Strings(res.Reasons)
	return res
}

func runLicense(args []string) int {
	fs := flag.NewFlagSet("license", flag.ContinueOnError)
	repo := addRepoFlag(fs)
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	res := checkLicense(*repo)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	return 1
}

var pyAGPLImportRe = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+(?:rail_core|rail\.core|core)(?:\s|\.|$)`)

// checkLicenseBoundary enforces the open-core rule that permissive Apache-2.0
// components under packages/ and tools/ must not import, depend on, or link
// AGPL-3.0-only core code. cmd/rail is intentionally excluded because its
// combined binary is distributed under AGPL-3.0-only.
func checkLicenseBoundary(repo string) []string {
	reasons := []string{}
	for _, top := range []string{"packages", "tools"} {
		base := filepath.Join(repo, top)
		_ = filepath.WalkDir(base, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				if path != base && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			rel, rerr := filepath.Rel(repo, path)
			if rerr != nil {
				return nil
			}
			rel = normPath(rel)
			ext := filepath.Ext(rel)
			switch ext {
			case ".go":
				fset := token.NewFileSet()
				f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
				if perr != nil {
					return nil
				}
				for _, imp := range f.Imports {
					p := strings.Trim(imp.Path.Value, `"`)
					if p == "rail/core" || strings.HasPrefix(p, "rail/core/") {
						reasons = append(reasons, "LICENSE_BOUNDARY_VIOLATION "+rel+": imports "+p)
					}
				}
			case ".toml":
				if filepath.Base(rel) != "Cargo.toml" {
					return nil
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				text := string(data)
				for _, needle := range []string{"rail-core", "rail/core", "path = \"../../core\"", "path = \"../../../core\""} {
					if strings.Contains(text, needle) {
						reasons = append(reasons, "LICENSE_BOUNDARY_VIOLATION "+rel+": references "+needle)
						break
					}
				}
			case ".json":
				if filepath.Base(rel) != "package.json" {
					return nil
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				text := string(data)
				for _, needle := range []string{`"rail-core"`, `"rail/core"`, "file:../../core", "file:../../../core"} {
					if strings.Contains(text, needle) {
						reasons = append(reasons, "LICENSE_BOUNDARY_VIOLATION "+rel+": references "+needle)
						break
					}
				}
			case ".py":
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				if pyAGPLImportRe.Match(data) {
					reasons = append(reasons, "LICENSE_BOUNDARY_VIOLATION "+rel+": imports AGPL core module")
				}
			}
			return nil
		})
	}
	sort.Strings(reasons)
	return reasons
}
