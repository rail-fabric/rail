// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import "fmt"

const (
	schemaVersion = 1
	ledgerPath    = "specs/gates/LEDGER.md"

	maxLedgerBytes    = 16 << 20
	maxEntries        = 10000
	maxFieldBytes     = 1 << 20
	maxFiles          = 10000
	maxBlobBytes      = 16 << 20
	maxTotalBytes     = 256 << 20
	maxPathBytes      = 4096
	maxPathComponents = 128
)

type Reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type SpecSummary struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Status string `json:"status"`
}

type Verdict struct {
	SchemaVersion  int           `json:"schema_version"`
	Verdict        string        `json:"verdict"`
	Code           string        `json:"code"`
	ChangeID       string        `json:"change_id"`
	Gate           string        `json:"gate"`
	Base           string        `json:"base"`
	Head           string        `json:"head"`
	ManifestSHA256 string        `json:"manifest_sha256"`
	Specs          []SpecSummary `json:"specs"`
	FilesChecked   int           `json:"files_checked"`
	CommitsChecked int           `json:"commits_checked,omitempty"`
	Reasons        []Reason      `json:"reasons"`
}

type GateError struct {
	Code   string
	Detail string
}

func (e *GateError) Error() string {
	return e.Code + ": " + e.Detail
}

func gateErr(code, detail string) *GateError {
	return &GateError{Code: code, Detail: detail}
}

func newVerdict() Verdict {
	return Verdict{
		SchemaVersion: schemaVersion,
		Verdict:       "PASS",
		Code:          "OK",
		Specs:         []SpecSummary{},
		Reasons:       []Reason{},
	}
}

func rejectVerdict(v Verdict, err error) (Verdict, int) {
	v.Verdict = "REJECT"
	if ge, ok := err.(*GateError); ok {
		v.Code = ge.Code
		v.Reasons = append(v.Reasons, Reason{Code: ge.Code, Detail: ge.Detail})
		if ge.Code == "ENVIRONMENT" {
			return v, 3
		}
		return v, 1
	}
	v.Code = "INTERNAL"
	v.Reasons = append(v.Reasons, Reason{Code: "INTERNAL", Detail: sanitizeDetail(err.Error())})
	return v, 1
}

func sanitizeDetail(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			out = append(out, r)
		} else {
			out = append(out, '?')
		}
	}
	if len(out) > 240 {
		out = out[:240]
	}
	return string(out)
}

func passVerdict(v Verdict) (Verdict, int) {
	v.Verdict = "PASS"
	if v.Code == "" {
		v.Code = "OK"
	}
	v.Reasons = []Reason{}
	return v, 0
}

func formatDetail(format string, args ...any) string {
	return sanitizeDetail(fmt.Sprintf(format, args...))
}
