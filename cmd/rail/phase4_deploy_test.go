// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase4DeploymentManifestsAndDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(raw)
	}
	for _, rel := range []string{
		"deploy/helm/rail/Chart.yaml", "deploy/helm/rail/values.yaml",
		"deploy/helm/rail/templates/deployment.yaml", "deploy/helm/rail/templates/service.yaml",
		"deploy/helm/rail/templates/networkpolicy.yaml",
		"deploy/kustomize/base/kustomization.yaml", "deploy/kustomize/base/deployment.yaml",
		"deploy/kustomize/base/service.yaml", "deploy/kustomize/base/networkpolicy.yaml",
	} {
		text := read(rel)
		for _, want := range []string{"SPDX-License-Identifier: Apache-2.0"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing %s", rel, want)
			}
		}
	}
	for _, rel := range []string{"deploy/helm/rail/templates/deployment.yaml", "deploy/kustomize/base/deployment.yaml"} {
		text := read(rel)
		for _, want := range []string{
			"readOnlyRootFilesystem: true", "runAsNonRoot: true", "runAsUser: 65532",
			"drop: [\"ALL\"]", "allowPrivilegeEscalation: false", "terminationGracePeriodSeconds: 30",
			"path: /healthz", "path: /readyz", "seccompProfile", "RuntimeDefault",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing %q", rel, want)
			}
		}
	}
	for _, rel := range []string{"deploy/helm/rail/templates/networkpolicy.yaml", "deploy/kustomize/base/networkpolicy.yaml"} {
		text := read(rel)
		for _, want := range []string{"kind: NetworkPolicy", "Ingress", "Egress", "443"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing %q", rel, want)
			}
		}
	}
	envoy := read("deploy/envoy/ext_authz.yaml")
	for _, want := range []string{"failure_mode_allow: false", "max_request_bytes: 65536", "rail_gateway", "ext_authz"} {
		if !strings.Contains(envoy, want) {
			t.Fatalf("envoy manifest missing %q", want)
		}
	}
	readme := read("README.md")
	for _, link := range []string{"docs/DEPLOYMENT.md", "docs/ARCHITECTURE.md", "docs/CLI.md", "docs/THREAT-MODEL.md", "LICENSING.md"} {
		if !strings.Contains(readme, link) {
			t.Fatalf("README missing link %s", link)
		}
	}
	roadmap := read("ROADMAP.md")
	for _, gate := range []string{"GATE-0027", "GATE-0028", "GATE-0029", "GATE-0030", "GATE-0031", "GATE-0032", "GATE-0033", "GATE-0034"} {
		if !strings.Contains(roadmap, gate) {
			t.Fatalf("ROADMAP missing %s", gate)
		}
	}
	changelog := read("CHANGELOG.md")
	for _, want := range []string{"v0.2.1", "v0.2.0", "GATE-0026", "GATE-0034", "89021f0"} {
		if !strings.Contains(changelog, want) {
			t.Fatalf("CHANGELOG missing %q", want)
		}
	}
	for _, script := range []string{"scripts/conformance.sh", "scripts/conformance.ps1"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(script))); err != nil {
			t.Fatalf("missing %s: %v", script, err)
		}
	}
}
