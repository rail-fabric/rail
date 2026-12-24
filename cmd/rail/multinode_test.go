// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestMultiNodeSelftestChecks(t *testing.T) {
	checks, ok := runMultiNodeSelftest()
	if !ok {
		t.Fatalf("multi-node selftest failed: %+v", checks)
	}
	if len(checks) != 3 {
		t.Fatalf("expected 3 checks, got %d", len(checks))
	}
	want := []string{"multi_node_election", "multi_node_replication", "multi_node_partition_fencing"}
	for i, name := range want {
		if checks[i].Name != name || !checks[i].Passed || checks[i].Detail == "" {
			t.Fatalf("check %d: %+v", i, checks[i])
		}
	}
}

func TestSelftestMultiNodeFlagAccepted(t *testing.T) {
	// Unknown substrate reports unsupported before running checks.
	if code := run([]string{"selftest", "--substrate", "nope", "--multi-node", "--json"}); code != exitUnsupported {
		t.Fatalf("unknown substrate exit %d", code)
	}
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	usage()
	_ = w.Close()
	os.Stderr = old
	out, _ := io.ReadAll(r)
	_ = r.Close()
	if !strings.Contains(string(out), "--multi-node") {
		t.Fatalf("usage text missing --multi-node: %s", out)
	}
}
