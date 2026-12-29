// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxLicenseChoice struct {
	License cdxLicense `json:"license"`
}

type cdxLicense struct {
	ID string `json:"id"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type       string             `json:"type"`
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	Licenses   []cdxLicenseChoice `json:"licenses,omitempty"`
	Hashes     []cdxHash          `json:"hashes,omitempty"`
	Properties []cdxProperty      `json:"properties,omitempty"`
}

type cdxTool struct {
	Components []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Tools     cdxTool      `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxBOM struct {
	Schema       string         `json:"$schema"`
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

func sbomUUID(version string) string {
	sum := sha256.Sum256([]byte("rail-sbom-v1:" + version))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func spdxLicenses(id string) []cdxLicenseChoice {
	return []cdxLicenseChoice{{License: cdxLicense{ID: id}}}
}

func firstPartyComponents(version string) []cdxComponent {
	type entry struct {
		name, typ, lic, path string
	}
	entries := []entry{
		{"rail-core", "library", "AGPL-3.0-only", "core"},
		{"rail-cli", "application", "Apache-2.0", "cmd/rail"},
		{"rail-gate", "application", "Apache-2.0", "tools/rail-gate"},
		{"rail-release-check", "application", "Apache-2.0", "tools/release-check"},
		{"rail-specs", "data", "Apache-2.0", "specs"},
		{"rail-wire-rust", "library", "Apache-2.0", "packages/rust/rail-wire"},
		{"rail-verify-rust", "library", "Apache-2.0", "packages/rust/rail-verify"},
		{"rail-sdk-rust", "library", "Apache-2.0", "packages/rust/rail-sdk"},
		{"rail-wire-npm", "library", "Apache-2.0", "packages/npm/rail-wire"},
		{"rail-sdk-npm", "library", "Apache-2.0", "packages/npm/sdk"},
		{"rail-python-adapter", "library", "Apache-2.0", "packages/python"},
	}
	out := make([]cdxComponent, 0, len(entries))
	for _, e := range entries {
		out = append(out, cdxComponent{
			Type: e.typ, Name: e.name, Version: version,
			Licenses:   spdxLicenses(e.lic),
			Properties: []cdxProperty{{Name: "rail:path", Value: e.path}},
		})
	}
	return out
}

func artifactComponents(dir, version string) ([]cdxComponent, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "rail_") || strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".json") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]cdxComponent, 0, len(names))
	for _, name := range names {
		data, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil {
			return nil, rerr
		}
		sum := sha256.Sum256(data)
		base := strings.TrimSuffix(name, ".exe")
		base = strings.TrimSuffix(base, ".zip")
		base = strings.TrimSuffix(base, ".tar.gz")
		parts := strings.Split(base, "_")
		props := []cdxProperty{}
		if len(parts) >= 4 {
			props = append(props,
				cdxProperty{Name: "rail:os", Value: parts[len(parts)-2]},
				cdxProperty{Name: "rail:arch", Value: parts[len(parts)-1]},
			)
		}
		props = append(props, cdxProperty{Name: "rail:file", Value: name})
		out = append(out, cdxComponent{
			Type: "application", Name: base, Version: version,
			Licenses:   spdxLicenses("AGPL-3.0-only"),
			Hashes:     []cdxHash{{Alg: "SHA-256", Content: hex.EncodeToString(sum[:])}},
			Properties: props,
		})
	}
	return out, nil
}

func buildSBOM(version, artifactsDir string) (*cdxBOM, error) {
	if strings.TrimSpace(version) == "" {
		return nil, fmt.Errorf("version is required")
	}
	for _, c := range version {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '_') {
			return nil, fmt.Errorf("version contains invalid character")
		}
	}
	components := firstPartyComponents(version)
	if artifactsDir != "" {
		arts, err := artifactComponents(artifactsDir, version)
		if err != nil {
			return nil, fmt.Errorf("read artifacts: %w", err)
		}
		components = append(components, arts...)
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Name == components[j].Name {
			return components[i].Type < components[j].Type
		}
		return components[i].Name < components[j].Name
	})
	bom := &cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.7.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: sbomUUID(version),
		Version:      1,
		Metadata: cdxMetadata{
			Tools: cdxTool{Components: []cdxComponent{{
				Type: "application", Name: "rail-release-check", Version: "1.0.0",
				Licenses: spdxLicenses("Apache-2.0"),
			}}},
			Component: cdxComponent{
				Type: "application", Name: "rail", Version: version,
				Licenses: spdxLicenses("AGPL-3.0-only"),
			},
		},
		Components: components,
	}
	return bom, nil
}

func runSBOM(args []string) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	repo := addRepoFlag(fs)
	version := fs.String("version", "", "release version")
	artifacts := fs.String("artifacts", "", "directory of built rail binaries to hash into the SBOM")
	output := fs.String("output", "", "output file (default stdout)")
	jsonOut := fs.Bool("json", false, "emit a JSON verdict to stderr? (reserved)")
	_ = jsonOut
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	_ = repo
	bom, err := buildSBOM(*version, *artifacts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sbom: "+err.Error())
		return 1
	}
	data, merr := json.MarshalIndent(bom, "", "  ")
	if merr != nil {
		fmt.Fprintln(os.Stderr, "sbom: encode failed")
		return 1
	}
	data = append(data, '\n')
	if *output == "" {
		_, _ = os.Stdout.Write(data)
		return 0
	}
	if werr := os.WriteFile(*output, data, 0o644); werr != nil {
		fmt.Fprintln(os.Stderr, "sbom: cannot write output")
		return 1
	}
	return 0
}
