// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoRootForTest(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestWorkflowStaticSafety(t *testing.T) {
	root := repoRootForTest(t)
	pr, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "rail-gate-pr.yml"))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "rail-gate-authoritative.yml"))
	if err != nil {
		t.Fatal(err)
	}
	all := string(pr) + "\n" + string(auth)
	if strings.Contains(all, "pull_request_target") {
		t.Fatal("pull_request_target is forbidden")
	}
	if strings.Contains(all, "allow-unsafe-pr-checkout") {
		t.Fatal("allow-unsafe-pr-checkout is forbidden")
	}
	if !strings.Contains(string(pr), "pull_request:") || !strings.Contains(string(pr), "contents: read") {
		t.Fatal("PR workflow must be unprivileged pull_request with contents: read")
	}
	if !strings.Contains(string(auth), "workflow_run:") || !strings.Contains(string(auth), "rail-gate/authoritative") {
		t.Fatal("authoritative workflow must use workflow_run and post rail-gate/authoritative")
	}
	if !strings.Contains(string(auth), "statuses: write") || !strings.Contains(string(auth), "contents: read") {
		t.Fatal("authoritative workflow permissions are not least-privilege")
	}
	if !strings.Contains(string(auth), "refs/pull/") || !strings.Contains(string(auth), "git") {
		t.Fatal("authoritative workflow must fetch PR head as Git data")
	}
	if strings.Contains(string(auth), "run: |\n          git checkout") {
		t.Fatal("authoritative workflow must not checkout PR head")
	}
	if !strings.Contains(string(pr), "persist-credentials: false") || !strings.Contains(string(auth), "persist-credentials: false") {
		t.Fatal("checkout must set persist-credentials: false")
	}
	if !strings.Contains(string(pr), "cache: false") || !strings.Contains(string(auth), "cache: false") {
		t.Fatal("setup-go must disable cache")
	}
	pinRe := regexp.MustCompile(`(?m)^\s*uses:\s*([^\s#]+)`)
	for _, m := range pinRe.FindAllStringSubmatch(all, -1) {
		ref := m[1]
		if !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$`).MatchString(ref) {
			t.Fatalf("action is not pinned to a full commit SHA: %s", ref)
		}
	}
	if !strings.Contains(all, "3d3c42e5aac5ba805825da76410c181273ba90b1") || !strings.Contains(all, "924ae3a1cded613372ab5595356fb5720e22ba16") {
		t.Fatal("expected pinned action SHAs are missing")
	}
}

func TestNoNetworkImports(t *testing.T) {
	root := repoRootForTest(t)
	entries, err := os.ReadDir(filepath.Join(root, "tools", "rail-gate"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, "tools", "rail-gate", e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if path == "net" || strings.HasPrefix(path, "net/") {
				t.Fatalf("runtime file %s imports network package %s", e.Name(), path)
			}
		}
	}
}
