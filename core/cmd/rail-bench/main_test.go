// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"math"
	"testing"
)

func TestBenchFiniteFloatAndReportSanitize(t *testing.T) {
	if got := finiteFloat(math.NaN()); got != 0 {
		t.Fatalf("NaN not sanitized: %v", got)
	}
	if got := finiteFloat(math.Inf(1)); got != 0 {
		t.Fatalf("+Inf not sanitized: %v", got)
	}
	if got := finiteFloat(math.Inf(-1)); got != 0 {
		t.Fatalf("-Inf not sanitized: %v", got)
	}
	if got := finiteFloat(1.5); got != 1.5 {
		t.Fatalf("finite value changed: %v", got)
	}
	dr := decisionReport{
		AllocsPerDecision: math.NaN(),
		TightNS:           math.Inf(1),
		TightOpsPerSec:    math.Inf(1),
		CPUSeconds:        math.Inf(-1),
		CPUPercent:        math.NaN(),
		WallSeconds:       math.Inf(1),
	}
	dr.sanitize()
	if _, err := json.Marshal(dr); err != nil {
		t.Fatalf("decisionReport still not JSON-encodable: %v", err)
	}
	mr := merkleReport{BuildMS: math.Inf(1)}
	mr.sanitize()
	if _, err := json.Marshal(mr); err != nil {
		t.Fatalf("merkleReport still not JSON-encodable: %v", err)
	}
}
