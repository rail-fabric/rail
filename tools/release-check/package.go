// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type npmPackEntry struct {
	Files []struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	} `json:"files"`
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
}

func runCmdSplit(dir, name string, args ...string) (string, string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func runCmd(dir, name string, args ...string) (string, error) {
	stdout, stderr, err := runCmdSplit(dir, name, args...)
	return stdout + stderr, err
}

func validateCrateFileList(crateFiles []string) []string {
	reasons := []string{}
	required := map[string]bool{"Cargo.toml": false, "Cargo.lock": false, "README.md": false, "LICENSE": false, "NOTICE": false, "src/lib.rs": false}
	hasTest := false
	for _, f := range crateFiles {
		f = strings.ReplaceAll(f, "\\", "/")
		if _, ok := required[f]; ok {
			required[f] = true
		}
		if strings.HasPrefix(f, "tests/") && strings.HasSuffix(f, ".rs") {
			hasTest = true
		}
		low := strings.ToLower(f)
		if strings.HasPrefix(f, "target/") || strings.HasPrefix(f, ".git/") || strings.HasSuffix(low, ".env") || strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key") {
			reasons = append(reasons, "PACKAGE_CONTENT_INVALID crate forbidden file "+f)
		}
	}
	for f, ok := range required {
		if !ok {
			reasons = append(reasons, "PACKAGE_CONTENT_INVALID crate missing "+f)
		}
	}
	if !hasTest {
		reasons = append(reasons, "PACKAGE_CONTENT_INVALID crate missing tests")
	}
	sort.Strings(reasons)
	return reasons
}

func validateNpmFileList(files []string) []string {
	reasons := []string{}
	allowed := map[string]bool{"package.json": true, "index.js": true, "index.d.ts": true, "policy2.js": true, "policy2.d.ts": true, "mldsa65.js": true, "agent.js": true, "agent.d.ts": true, "clearing.js": true, "clearing.d.ts": true, "LICENSE": true, "NOTICE": true, "README.md": true}
	required := map[string]bool{"package.json": false, "index.js": false, "index.d.ts": false, "LICENSE": false, "NOTICE": false, "README.md": false}
	for _, f := range files {
		f = strings.ReplaceAll(f, "\\", "/")
		if _, ok := required[f]; ok {
			required[f] = true
		}
		low := strings.ToLower(f)
		forbidden := strings.HasPrefix(f, "node_modules/") || strings.HasSuffix(low, ".env") || strings.HasSuffix(low, ".npmrc") || strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key")
		if forbidden {
			reasons = append(reasons, "PACKAGE_CONTENT_INVALID npm forbidden file "+f)
		} else if !allowed[f] {
			reasons = append(reasons, "PACKAGE_CONTENT_INVALID npm unexpected file "+f)
		}
	}
	for f, ok := range required {
		if !ok {
			reasons = append(reasons, "PACKAGE_CONTENT_INVALID npm missing "+f)
		}
	}
	sort.Strings(reasons)
	return reasons
}

func hasMetadataWarning(out string) bool {
	needles := []string{"license", "readme", "description", "repository", "keywords", "categories", "metadata", "missing"}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		low := strings.ToLower(line)
		if !strings.Contains(low, "warning:") {
			continue
		}
		for _, n := range needles {
			if strings.Contains(low, n) {
				return true
			}
		}
	}
	return false
}

func checkPackage(repo string, allowDirty bool) *result {
	res := newResult("package")
	checks := map[string]bool{}
	details := map[string]any{}

	for _, tool := range []string{"cargo", "npm", "node"} {
		if _, err := exec.LookPath(tool); err != nil {
			res.reject("TOOL_UNAVAILABLE " + tool)
		}
	}
	if len(res.Reasons) > 0 {
		res.Details = map[string]any{"checks": checks}
		return res
	}

	// Rust crates: rail-wire (existing), rail-verify (SPEC-005), rail-sdk (SPEC-006).
	type rustPkg struct{ prefix, dir, filesKey string }
	for _, p := range []rustPkg{
		{"", filepath.Join(repo, "packages", "rust", "rail-wire"), "crate_files"},
		{"rail_verify_", filepath.Join(repo, "packages", "rust", "rail-verify"), "rail_verify_crate_files"},
		{"rail_sdk_", filepath.Join(repo, "packages", "rust", "rail-sdk"), "rail_sdk_crate_files"},
	} {
		checkCargoPackage(res, p.dir, p.prefix, p.filesKey, checks, details, allowDirty)
	}

	// npm packages: @rail-fabric/rail-wire (existing) and @rail-fabric/sdk (SPEC-005).
	railWireSmoke := `import { encodeWalFrame, decodeWalFrame, encodePolicy2, decodePolicy2, lookupPolicy2Rule, policy2Hash } from '@rail-fabric/rail-wire';
const prev = new Uint8Array(32);
const payload = new TextEncoder().encode('rail-smoke');
const frame = encodeWalFrame(1, prev, payload);
const decoded = decodeWalFrame(frame, 1, prev);
if (new TextDecoder().decode(decoded.payload) !== 'rail-smoke') throw new Error('roundtrip');
const bad = Uint8Array.from(frame);
bad[70] ^= 1;
let rejected = false;
try { decodeWalFrame(bad, 1, prev); } catch { rejected = true; }
if (!rejected) throw new Error('tamper accepted');
const policy = encodePolicy2({ policyEpoch: 1n, authorityEpoch: 1n, rules: [{ resourceId: 1, allowedOps: 7, maxAmountMinor: 1000, pathPrefix: '/v1/echo' }] });
const decodedPolicy = decodePolicy2(policy);
if (lookupPolicy2Rule(decodedPolicy, 1).pathPrefix !== '/v1/echo') throw new Error('policy2 roundtrip');
if (policy2Hash(policy).length !== 32) throw new Error('policy2 hash');
`
	sdkSmoke := `import { buildEnvelope, parseEnvelope, encodeCustodianFrame, decodeCustodianFrame, canonicalRequestBindingDigest, canonicalClearingHeadersDigest } from '@rail-fabric/sdk';
const env = buildEnvelope(1, 0, 1n, 0n, 2n, 600n, new Uint8Array(16).fill(0x11), 7n, new Uint8Array(16).fill(0x22), new TextEncoder().encode('effect'));
const parsed = parseEnvelope(env);
if (parsed.sequence !== 2n || parsed.payload.length !== 6) throw new Error('envelope');
const bad = Uint8Array.from(env);
bad[bad.length - 1] ^= 1;
let rejected = false;
try { parseEnvelope(bad); } catch { rejected = true; }
if (!rejected) throw new Error('tamper accepted');
const frame = encodeCustodianFrame({ kind: 1, op: 5, requestId: 7n });
if (decodeCustodianFrame(frame).requestId !== 7n) throw new Error('custodian frame');
const digest = canonicalRequestBindingDigest('POST', 1, 'api.example.test', 443, '/v1/echo', canonicalClearingHeadersDigest([], 'authorization'), new Uint8Array(32), 0n);
if (digest.length !== 32) throw new Error('clearing binding digest');
const { createReplayGuard } = await import('@rail-fabric/sdk/clearing');
if (typeof createReplayGuard !== 'function') throw new Error('clearing middleware export');
`
	type npmPkg struct{ prefix, dir, filesKey, name, smoke string }
	for _, p := range []npmPkg{
		{"", filepath.Join(repo, "packages", "npm", "rail-wire"), "npm_files", "@rail-fabric/rail-wire", railWireSmoke},
		{"sdk_", filepath.Join(repo, "packages", "npm", "sdk"), "sdk_npm_files", "@rail-fabric/sdk", sdkSmoke},
	} {
		checkNpmPackage(res, p.dir, p.prefix, p.filesKey, p.name, p.smoke, checks, details)
	}

	details["checks"] = checks
	res.Details = details
	if len(res.Reasons) > 0 {
		res.Verdict = "REJECT"
	}
	sort.Strings(res.Reasons)
	return res
}

func checkCargoPackage(res *result, dir, prefix, filesKey string, checks map[string]bool, details map[string]any, allowDirty bool) {
	base := filepath.Base(dir)

	// 1. Cargo file list.
	stdout, stderr, err := runCmdSplit(dir, "cargo", "package", "--list", "--locked")
	out := stdout + stderr
	if err != nil {
		res.reject("DRY_RUN_FAILED cargo package --list (" + base + "): " + tail(out, 400))
	} else {
		crateFiles := []string{}
		for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(strings.ReplaceAll(line, "\\", "/"))
			if line != "" {
				crateFiles = append(crateFiles, line)
			}
		}
		sort.Strings(crateFiles)
		details[filesKey] = crateFiles
		reasons := validateCrateFileList(crateFiles)
		for _, reason := range reasons {
			res.reject(reason + " (" + base + ")")
		}
		checks[prefix+"cargo_package_list"] = len(reasons) == 0
	}

	// 2. Cargo publish dry-run.
	dryArgs := []string{"publish", "--dry-run", "--locked"}
	if allowDirty {
		dryArgs = append(dryArgs, "--allow-dirty")
	}
	out, err = runCmd(dir, "cargo", dryArgs...)
	if err != nil {
		res.reject("DRY_RUN_FAILED cargo publish --dry-run (" + base + "): " + tail(out, 400))
	} else if hasMetadataWarning(out) {
		res.reject("DRY_RUN_FAILED cargo publish metadata warning (" + base + ")")
	} else {
		checks[prefix+"cargo_publish_dry_run"] = true
	}
	if crates, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*.crate")); len(crates) > 0 {
		fi, serr := os.Stat(crates[0])
		if serr == nil && fi.Size() > 10*1024*1024 {
			res.reject("PACKAGE_CONTENT_INVALID crate exceeds 10 MiB (" + base + ")")
		}
	}

	// 3. Cargo tests.
	if out, err = runCmd(dir, "cargo", "test", "--locked"); err != nil {
		res.reject("DRY_RUN_FAILED cargo test (" + base + "): " + tail(out, 400))
	} else {
		checks[prefix+"cargo_test"] = true
	}
}

func checkNpmPackage(res *result, dir, prefix, filesKey, pkgName, smoke string, checks map[string]bool, details map[string]any) {
	base := filepath.Base(dir)

	// 1. npm pack dry-run JSON.
	stdout, stderr, err := runCmdSplit(dir, "npm", "pack", "--dry-run", "--json")
	out := stdout + stderr
	if err != nil {
		res.reject("DRY_RUN_FAILED npm pack --dry-run (" + base + "): " + tail(out, 400))
	} else {
		var packs []npmPackEntry
		if jerr := json.Unmarshal([]byte(stdout), &packs); jerr != nil || len(packs) != 1 {
			res.reject("DRY_RUN_FAILED npm pack JSON invalid (" + base + ")")
		} else {
			pack := packs[0]
			names := []string{}
			for _, f := range pack.Files {
				names = append(names, strings.ReplaceAll(f.Path, "\\", "/"))
			}
			sort.Strings(names)
			details[filesKey] = names
			reasons := validateNpmFileList(names)
			for _, reason := range reasons {
				res.reject(reason + " (" + base + ")")
			}
			if pack.Size > 1024*1024 {
				res.reject("PACKAGE_CONTENT_INVALID npm tarball exceeds 1 MiB (" + base + ")")
			}
			checks[prefix+"npm_pack_dry_run"] = len(reasons) == 0 && pack.Size <= 1024*1024
		}
	}

	// 2. npm tests.
	if out, err = runCmd(dir, "npm", "test"); err != nil {
		res.reject("DRY_RUN_FAILED npm test (" + base + "): " + tail(out, 400))
	} else {
		checks[prefix+"npm_test"] = true
	}

	// 3. Packed tarball consumer smoke test.
	if len(res.Reasons) == 0 {
		tmp, terr := os.MkdirTemp("", "rail-npm-smoke-")
		if terr != nil {
			res.reject("DRY_RUN_FAILED temp dir")
		} else {
			defer os.RemoveAll(tmp)
			stdout, stderr, err = runCmdSplit(dir, "npm", "pack", "--pack-destination", tmp)
			out = stdout + stderr
			if err != nil {
				res.reject("DRY_RUN_FAILED npm pack (" + base + "): " + tail(out, 400))
			} else {
				tgzName := strings.TrimSpace(strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n")[0])
				tgz := filepath.Join(tmp, tgzName)
				consumer := filepath.Join(tmp, "consumer")
				if merr := os.MkdirAll(consumer, 0o755); merr != nil {
					res.reject("DRY_RUN_FAILED consumer dir")
				} else {
					pkgJSON := fmt.Sprintf(`{"name":"rail-consumer","private":true,"type":"module","dependencies":{"%s":"file:%s"}}`, pkgName, filepath.ToSlash(tgz))
					_ = os.WriteFile(filepath.Join(consumer, "package.json"), []byte(pkgJSON), 0o644)
					_ = os.WriteFile(filepath.Join(consumer, "smoke.mjs"), []byte(smoke), 0o644)
					if out, err = runCmd(consumer, "npm", "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund"); err != nil {
						res.reject("DRY_RUN_FAILED consumer install (" + base + "): " + tail(out, 400))
					} else if out, err = runCmd(consumer, "node", "smoke.mjs"); err != nil {
						res.reject("DRY_RUN_FAILED consumer smoke (" + base + "): " + tail(out, 400))
					} else {
						checks[prefix+"npm_consumer_smoke"] = true
					}
				}
			}
		}
	}
}

func tail(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func runPackage(args []string) int {
	fs := flag.NewFlagSet("package", flag.ContinueOnError)
	repo := addRepoFlag(fs)
	allowDirty := fs.Bool("allow-dirty", false, "pass --allow-dirty to cargo publish --dry-run")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	res := checkPackage(*repo, *allowDirty)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	for _, reason := range res.Reasons {
		if strings.HasPrefix(reason, "TOOL_UNAVAILABLE") {
			return 2
		}
	}
	return 1
}
