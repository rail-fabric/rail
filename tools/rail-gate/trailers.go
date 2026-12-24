// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"regexp"
	"strings"
)

var trailerLineRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*): (.+)$`)

func ParseTrailers(message string) (changeID, gateID string, err error) {
	if strings.Contains(message, "\r") {
		return "", "", gateErr("TRAILER_INVALID", "commit message contains CR")
	}
	lines := strings.Split(message, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "", "", gateErr("TRAILER_MISSING", "commit message is empty")
	}
	end := len(lines)
	start := end
	for start > 0 && lines[start-1] != "" {
		start--
	}
	block := lines[start:end]
	if len(block) == 0 {
		return "", "", gateErr("TRAILER_MISSING", "commit has no trailer paragraph")
	}
	counts := map[string]int{}
	values := map[string]string{}
	for _, ln := range block {
		m := trailerLineRe.FindStringSubmatch(ln)
		if m == nil {
			return "", "", gateErr("TRAILER_INVALID", "trailer paragraph contains a non-trailer line")
		}
		k, v := m[1], m[2]
		if k == "Rail-Change" || k == "Rail-Gate" {
			counts[k]++
			values[k] = v
		}
	}
	if counts["Rail-Change"] != 1 || counts["Rail-Gate"] != 1 {
		return "", "", gateErr("TRAILER_MISSING", "exactly one Rail-Change and one Rail-Gate trailer are required")
	}
	changeID = values["Rail-Change"]
	gateID = values["Rail-Gate"]
	if !changeIDRe.MatchString(changeID) || !gateIDRe.MatchString(gateID) {
		return "", "", gateErr("TRAILER_INVALID", "trailer value is malformed")
	}
	if strings.Count(message, "\nRail-Change:")+boolToInt(strings.HasPrefix(message, "Rail-Change:")) != 1 ||
		strings.Count(message, "\nRail-Gate:")+boolToInt(strings.HasPrefix(message, "Rail-Gate:")) != 1 {
		return "", "", gateErr("TRAILER_INVALID", "Rail trailers appear more than once in the commit message")
	}
	return changeID, gateID, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
