// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import (
	"math"
	"strings"
)

type tval struct {
	kind byte // 's' string, 'i' integer, 'b' bool, 'a' string array
	str  string
	num  string
	b    bool
	arr  []string
}

type tomlParser struct {
	src     []byte
	raw     rawPolicy
	diags   []Diagnostic
	inRule  bool
	ruleIdx int
	table   string
}

func (p *tomlParser) err(line, col int, field, code, msg string) {
	p.diags = append(p.diags, Diagnostic{Line: line, Column: col, Field: field, Code: code, Message: msg})
}

func skipWS(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	return i
}

func (p *tomlParser) parse() {
	src := p.src
	lineNo := 0
	start := 0
	for {
		if lineNo >= MaxSourceLines {
			p.err(1, 1, "", CodeTooLarge, "policy source exceeds 4096 lines")
			return
		}
		end := start
		for end < len(src) && src[end] != '\n' {
			end++
		}
		lineNo++
		line := src[start:end]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) > MaxSourceLine {
			p.err(lineNo, MaxSourceLine+1, "", CodeTooLarge, "line exceeds 1024 bytes")
			return
		}
		if !p.parseLine(line, lineNo) {
			return
		}
		if end >= len(src) {
			break
		}
		start = end + 1
	}
	p.raw.line, p.raw.col = 1, 1
}

func (p *tomlParser) parseLine(line []byte, lineNo int) bool {
	i := skipWS(line, 0)
	if i >= len(line) || line[i] == '#' {
		return true
	}
	if line[i] == '[' {
		return p.parseHeader(line, i, lineNo)
	}
	return p.parseKV(line, i, lineNo)
}

func (p *tomlParser) parseHeader(line []byte, i, lineNo int) bool {
	col := i + 1
	if i+1 >= len(line) || line[i+1] != '[' {
		// Single-bracket table headers: [approvals] / [approvals.webhook].
		j := skipWS(line, i+1)
		start := j
		for j < len(line) && line[j] != ']' && line[j] != ' ' && line[j] != '\t' && line[j] != '#' {
			j++
		}
		name := string(line[start:j])
		j = skipWS(line, j)
		if j >= len(line) || line[j] != ']' {
			p.err(lineNo, col, "", CodeSyntax, "unknown table header")
			return false
		}
		j = skipWS(line, j+1)
		if j < len(line) && line[j] != '#' {
			p.err(lineNo, j+1, "", CodeSyntax, "trailing characters after header")
			return false
		}
		switch name {
		case "approvals", "approvals.webhook", "autonomous", "receipts":
			p.table = name
			p.inRule = false
			return true
		default:
			p.err(lineNo, col, "", CodeSyntax, "unknown table header")
			return false
		}
	}
	i = skipWS(line, i+2)
	const name = "rules"
	if i+len(name) > len(line) || string(line[i:i+len(name)]) != name {
		p.err(lineNo, i+1, "", CodeSyntax, "unknown table header")
		return false
	}
	i = skipWS(line, i+len(name))
	if i+1 >= len(line) || line[i] != ']' || line[i+1] != ']' {
		p.err(lineNo, i+1, "", CodeSyntax, "expected ]] after rules")
		return false
	}
	i = skipWS(line, i+2)
	if i < len(line) && line[i] != '#' {
		p.err(lineNo, i+1, "", CodeSyntax, "trailing characters after header")
		return false
	}
	if len(p.raw.rules) >= maxPolicy2Rules {
		p.err(lineNo, 1, "rules", CodeTooManyRules, "policy exceeds 100000 rules")
		return false
	}
	p.raw.rules = append(p.raw.rules, rawRule{line: lineNo, col: col})
	p.inRule = true
	p.ruleIdx = len(p.raw.rules) - 1
	p.table = ""
	return true
}

func (p *tomlParser) parseKV(line []byte, i, lineNo int) bool {
	keyStart := i
	keyCol := i + 1
	if line[i] < 'a' || line[i] > 'z' {
		p.err(lineNo, keyCol, "", CodeSyntax, "invalid key start")
		return false
	}
	for i < len(line) && ((line[i] >= 'a' && line[i] <= 'z') || (line[i] >= '0' && line[i] <= '9') || line[i] == '_') {
		i++
	}
	if i-keyStart > MaxKeyLen {
		p.err(lineNo, keyCol, "", CodeSyntax, "key exceeds 64 bytes")
		return false
	}
	key := string(line[keyStart:i])
	i = skipWS(line, i)
	if i >= len(line) || line[i] != '=' {
		p.err(lineNo, i+1, "", CodeSyntax, "expected = after key")
		return false
	}
	i = skipWS(line, i+1)
	valCol := i + 1
	v, next, ok := p.parseValue(line, i, lineNo)
	if !ok {
		return false
	}
	i = skipWS(line, next)
	if i < len(line) && line[i] != '#' {
		p.err(lineNo, i+1, "", CodeSyntax, "trailing characters after value")
		return false
	}
	switch p.table {
	case "approvals":
		return p.assignApprovals(key, v, lineNo, keyCol, valCol)
	case "approvals.webhook":
		return p.assignApprovalWebhook(key, v, lineNo, keyCol, valCol)
	case "autonomous":
		return p.assignAutonomous(key, v, lineNo, keyCol, valCol)
	case "receipts":
		return p.assignReceipts(key, v, lineNo, keyCol, valCol)
	}
	return p.assign(key, v, lineNo, keyCol, valCol)
}

func (p *tomlParser) assignAutonomous(key string, v tval, lineNo, keyCol, valCol int) bool {
	field := "autonomous." + key
	switch key {
	case "preset":
		if v.kind != 's' || (v.str != "coding" && v.str != "strict" && v.str != "observe") {
			p.err(lineNo, valCol, field, CodeField, "preset must be coding|strict|observe")
			return false
		}
		p.raw.autonomous.Preset = v.str
		return true
	case "baseline":
		if v.kind != 'b' {
			p.err(lineNo, valCol, field, CodeField, "expected boolean")
			return false
		}
		p.raw.autonomous.Baseline = v.b
		return true
	case "loop_threshold", "loop_window_seconds":
		if v.kind != 'i' {
			p.err(lineNo, valCol, field, CodeField, "expected integer")
			return false
		}
		n, st := parseU64Token(v.num)
		if st != 0 || n == 0 || n > 1000000 {
			p.err(lineNo, valCol, field, CodeRange, "out of range")
			return false
		}
		if key == "loop_threshold" {
			p.raw.autonomous.LoopThreshold = int(n)
		} else {
			p.raw.autonomous.LoopWindowSeconds = int(n)
		}
		return true
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
}

func (p *tomlParser) assignReceipts(key string, v tval, lineNo, keyCol, valCol int) bool {
	field := "receipts." + key
	if v.kind != 'i' {
		p.err(lineNo, valCol, field, CodeField, "expected integer")
		return false
	}
	n, st := parseU64Token(v.num)
	if st != 0 || n == 0 || n > 100000000 {
		p.err(lineNo, valCol, field, CodeRange, "out of range")
		return false
	}
	switch key {
	case "max_local_mb":
		p.raw.receipts.MaxLocalMB = int(n)
	case "retain_days":
		p.raw.receipts.RetainDays = int(n)
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
	return true
}

func (p *tomlParser) assignApprovals(key string, v tval, lineNo, keyCol, valCol int) bool {
	field := "approvals." + key
	switch key {
	case "qr":
		if v.kind != 'b' {
			p.err(lineNo, valCol, field, CodeField, "expected boolean")
			return false
		}
		p.raw.approvals.QR = v.b
		return true
	case "desktop_notify":
		if v.kind != 'b' {
			p.err(lineNo, valCol, field, CodeField, "expected boolean")
			return false
		}
		p.raw.approvals.DesktopNotify = v.b
		return true
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
}

func (p *tomlParser) assignApprovalWebhook(key string, v tval, lineNo, keyCol, valCol int) bool {
	field := "approvals.webhook." + key
	switch key {
	case "url", "format", "signing_key_file", "ca_cert":
		if v.kind != 's' {
			p.err(lineNo, valCol, field, CodeField, "expected string")
			return false
		}
		if len(v.str) > 2048 {
			p.err(lineNo, valCol, field, CodeRange, "value exceeds 2048 bytes")
			return false
		}
		switch key {
		case "url":
			p.raw.approvals.WebhookURL = v.str
		case "format":
			switch v.str {
			case "generic", "slack", "discord", "ntfy":
				p.raw.approvals.WebhookFormat = v.str
			default:
				p.err(lineNo, valCol, field, CodeField, "format must be generic|slack|discord|ntfy")
				return false
			}
		case "signing_key_file":
			p.raw.approvals.WebhookSigningKeyFile = v.str
		case "ca_cert":
			p.raw.approvals.WebhookCACert = v.str
		}
		return true
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
}

func (p *tomlParser) parseValue(line []byte, i, lineNo int) (tval, int, bool) {
	if i >= len(line) {
		p.err(lineNo, i+1, "", CodeSyntax, "missing value")
		return tval{}, 0, false
	}
	c := line[i]
	switch {
	case c == '"':
		s, next, ok := p.parseString(line, i, lineNo)
		return tval{kind: 's', str: s}, next, ok
	case c == '[':
		arr, next, ok := p.parseStringArray(line, i, lineNo)
		return tval{kind: 'a', arr: arr}, next, ok
	case c == 't':
		if i+4 <= len(line) && string(line[i:i+4]) == "true" {
			return tval{kind: 'b', b: true}, i + 4, true
		}
		p.err(lineNo, i+1, "", CodeSyntax, "invalid literal")
		return tval{}, 0, false
	case c == 'f':
		if i+5 <= len(line) && string(line[i:i+5]) == "false" {
			return tval{kind: 'b', b: false}, i + 5, true
		}
		p.err(lineNo, i+1, "", CodeSyntax, "invalid literal")
		return tval{}, 0, false
	case c == '-' || (c >= '0' && c <= '9'):
		start := i
		if c == '-' {
			i++
			if i >= len(line) || line[i] < '0' || line[i] > '9' {
				p.err(lineNo, start+1, "", CodeSyntax, "invalid integer")
				return tval{}, 0, false
			}
		}
		for i < len(line) && line[i] >= '0' && line[i] <= '9' {
			i++
		}
		if i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '#' {
			p.err(lineNo, i+1, "", CodeSyntax, "invalid integer suffix")
			return tval{}, 0, false
		}
		return tval{kind: 'i', num: string(line[start:i])}, i, true
	default:
		p.err(lineNo, i+1, "", CodeSyntax, "unexpected value")
		return tval{}, 0, false
	}
}

func (p *tomlParser) parseString(line []byte, i, lineNo int) (string, int, bool) {
	start := i
	i++ // opening quote
	var b strings.Builder
	for {
		if i >= len(line) {
			p.err(lineNo, start+1, "", CodeSyntax, "unterminated string")
			return "", 0, false
		}
		c := line[i]
		if c == '"' {
			return b.String(), i + 1, true
		}
		if c < 0x20 {
			p.err(lineNo, i+1, "", CodeSyntax, "control character in string")
			return "", 0, false
		}
		if c == '\\' {
			if i+1 >= len(line) {
				p.err(lineNo, i+1, "", CodeSyntax, "unterminated escape")
				return "", 0, false
			}
			switch line[i+1] {
			case '\\':
				b.WriteByte('\\')
				i += 2
			case '"':
				b.WriteByte('"')
				i += 2
			case 'n':
				b.WriteByte('\n')
				i += 2
			case 'r':
				b.WriteByte('\r')
				i += 2
			case 't':
				b.WriteByte('\t')
				i += 2
			case 'u':
				if i+6 > len(line) {
					p.err(lineNo, i+1, "", CodeSyntax, "short unicode escape")
					return "", 0, false
				}
				r, ok := hex4(line[i+2 : i+6])
				if !ok || (r >= 0xD800 && r <= 0xDFFF) {
					p.err(lineNo, i+1, "", CodeSyntax, "invalid unicode escape")
					return "", 0, false
				}
				b.WriteRune(r)
				i += 6
			default:
				p.err(lineNo, i+1, "", CodeSyntax, "invalid escape")
				return "", 0, false
			}
		} else {
			b.WriteByte(c)
			i++
		}
		if b.Len() > 256 {
			p.err(lineNo, start+1, "", CodeSyntax, "string exceeds 256 bytes")
			return "", 0, false
		}
	}
}

func (p *tomlParser) parseStringArray(line []byte, i, lineNo int) ([]string, int, bool) {
	start := i
	i++ // '['
	arr := []string{}
	for {
		i = skipWS(line, i)
		if i >= len(line) {
			p.err(lineNo, start+1, "", CodeSyntax, "unterminated array")
			return nil, 0, false
		}
		if line[i] == ']' {
			return arr, i + 1, true
		}
		if line[i] != '"' {
			p.err(lineNo, i+1, "", CodeSyntax, "expected string in array")
			return nil, 0, false
		}
		s, next, ok := p.parseString(line, i, lineNo)
		if !ok {
			return nil, 0, false
		}
		if len(arr) >= 32 {
			p.err(lineNo, i+1, "", CodeSyntax, "array exceeds 32 elements")
			return nil, 0, false
		}
		arr = append(arr, s)
		i = skipWS(line, next)
		if i < len(line) && line[i] == ',' {
			i++
			continue
		}
		if i < len(line) && line[i] == ']' {
			return arr, i + 1, true
		}
		p.err(lineNo, i+1, "", CodeSyntax, "expected comma or closing bracket")
		return nil, 0, false
	}
}

func hex4(b []byte) (rune, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v rune
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func parseU64Token(tok string) (uint64, int) {
	neg := false
	s := tok
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	if s == "" {
		return 0, 3
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, 3
		}
		d := uint64(c - '0')
		if v > (math.MaxUint64-d)/10 {
			return 0, 2
		}
		v = v*10 + d
	}
	if neg {
		if v == 0 {
			return 0, 0
		}
		return 0, 1
	}
	return v, 0
}

// parseNonNegI64Token accepts only non-negative integers that fit in int64.
func parseNonNegI64Token(tok string) (int64, int) {
	v, st := parseU64Token(tok)
	if st != 0 {
		return 0, st
	}
	if v > math.MaxInt64 {
		return 0, 2
	}
	return int64(v), 0
}

func rangeMessage(status int) string {
	switch status {
	case 1:
		return "negative value not allowed"
	case 2:
		return "integer out of range"
	default:
		return "invalid integer"
	}
}

func (p *tomlParser) assign(key string, v tval, lineNo, keyCol, valCol int) bool {
	if !p.inRule {
		return p.assignTop(key, v, lineNo, keyCol, valCol)
	}
	return p.assignRule(key, v, lineNo, keyCol, valCol)
}

func (p *tomlParser) assignTop(key string, v tval, lineNo, keyCol, valCol int) bool {
	field := key
	switch key {
	case "policy_epoch", "authority_epoch", "min_policy_epoch", "lease_ttl", "max_escrow_ticks":
		if v.kind != 'i' {
			p.err(lineNo, valCol, field, CodeField, "expected integer")
			return false
		}
		n, st := parseU64Token(v.num)
		if st != 0 {
			p.err(lineNo, valCol, field, CodeRange, rangeMessage(st))
			return false
		}
		var bit uint32
		switch key {
		case "policy_epoch":
			bit = pfPolicyEpoch
			if n < 1 {
				p.err(lineNo, valCol, field, CodeRange, "policy_epoch must be at least 1")
				return false
			}
		case "authority_epoch":
			bit = pfAuthorityEpoch
			if n < 1 {
				p.err(lineNo, valCol, field, CodeRange, "authority_epoch must be at least 1")
				return false
			}
		case "min_policy_epoch":
			bit = pfMinPolicyEpoch
		case "lease_ttl":
			bit = pfLeaseTTL
			if n < 1 || n > 3600000 {
				p.err(lineNo, valCol, field, CodeRange, "lease_ttl must be 1..3600000")
				return false
			}
		case "max_escrow_ticks":
			bit = pfMaxEscrowTicks
			if n < 1 || n > 86400000 {
				p.err(lineNo, valCol, field, CodeRange, "max_escrow_ticks must be 1..86400000")
				return false
			}
		}
		if p.raw.seen&bit != 0 {
			p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
			return false
		}
		p.raw.seen |= bit
		switch key {
		case "policy_epoch":
			p.raw.policyEpoch = n
		case "authority_epoch":
			p.raw.authorityEpoch = n
		case "min_policy_epoch":
			p.raw.minPolicyEpoch = n
			p.raw.minLine, p.raw.minCol = lineNo, valCol
		case "lease_ttl":
			p.raw.leaseTTL = n
		case "max_escrow_ticks":
			p.raw.maxEscrowTicks = n
		}
		return true
	case "default_allowed_ops":
		if v.kind != 'a' {
			p.err(lineNo, valCol, field, CodeField, "expected string array")
			return false
		}
		if p.raw.seen&pfDefaultOps != 0 {
			p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
			return false
		}
		mask, ok := OpMask(v.arr)
		if !ok {
			p.err(lineNo, valCol, field, CodeField, "unknown op name")
			return false
		}
		p.raw.seen |= pfDefaultOps
		p.raw.defaultOps = mask
		return true
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
}

func (p *tomlParser) assignRule(key string, v tval, lineNo, keyCol, valCol int) bool {
	r := &p.raw.rules[p.ruleIdx]
	field := "rules[" + itoa(p.ruleIdx) + "]." + key
	switch key {
	case "resource_id", "rate_limit", "max_amount_minor", "spend_limit_minor", "escrow_threshold_minor",
		"auto_release_after_ms", "max_calls_per_window", "max_spend_micros_per_window", "window_ms",
		"max_request_bytes":
		if v.kind != 'i' {
			p.err(lineNo, valCol, field, CodeField, "expected integer")
			return false
		}
		if key == "resource_id" || key == "rate_limit" || key == "auto_release_after_ms" ||
			key == "max_calls_per_window" || key == "max_spend_micros_per_window" || key == "window_ms" ||
			key == "max_request_bytes" {
			n, st := parseU64Token(v.num)
			if st != 0 {
				p.err(lineNo, valCol, field, CodeRange, rangeMessage(st))
				return false
			}
			bits := map[string]uint32{
				"resource_id": rfResourceID, "rate_limit": rfRateLimit,
				"auto_release_after_ms": rfAutoRelease, "max_calls_per_window": rfMaxCalls,
				"max_spend_micros_per_window": rfMaxSpend, "window_ms": rfWindowMs,
				"max_request_bytes": rfMaxRequest,
			}
			bit := bits[key]
			if key == "resource_id" && n < 1 {
				p.err(lineNo, valCol, field, CodeRange, "resource_id must be at least 1")
				return false
			}
			if r.seen&bit != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= bit
			switch key {
			case "resource_id":
				r.resourceID = n
				r.idLine, r.idCol = lineNo, keyCol
			case "rate_limit":
				r.rateLimit = n
			case "auto_release_after_ms":
				r.autoReleaseMs = n
			case "max_calls_per_window":
				r.maxCalls = n
			case "max_spend_micros_per_window":
				r.maxSpendMicros = n
			case "window_ms":
				r.windowMs = n
			case "max_request_bytes":
				r.maxRequestBytes = n
			}
			return true
		}
		n, st := parseNonNegI64Token(v.num)
		if st != 0 {
			p.err(lineNo, valCol, field, CodeRange, rangeMessage(st))
			return false
		}
		switch key {
		case "max_amount_minor":
			if r.seen&rfMaxAmount != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= rfMaxAmount
			r.maxAmount = n
		case "spend_limit_minor":
			if r.seen&rfSpendLimit != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= rfSpendLimit
			r.spendLimit = n
		case "escrow_threshold_minor":
			if r.seen&rfEscrowThreshold != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= rfEscrowThreshold
			r.escrowThreshold = n
			r.esLine, r.esCol = lineNo, valCol
		}
		return true
	case "ops":
		if v.kind != 'a' {
			p.err(lineNo, valCol, field, CodeField, "expected string array")
			return false
		}
		if r.seen&rfOps != 0 {
			p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
			return false
		}
		mask, ok := OpMask(v.arr)
		if !ok {
			p.err(lineNo, valCol, field, CodeField, "unknown op name")
			return false
		}
		r.seen |= rfOps
		r.ops = mask
		return true
	case "allowed_content_types", "deny_body_patterns":
		if v.kind != 'a' {
			p.err(lineNo, valCol, field, CodeField, "expected string array")
			return false
		}
		if key == "allowed_content_types" {
			if r.seen&rfContentTypes != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= rfContentTypes
			r.contentTypes = append([]string(nil), v.arr...)
		} else {
			if r.seen&rfDenyPatterns != 0 {
				p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
				return false
			}
			r.seen |= rfDenyPatterns
			r.denyPatterns = append([]string(nil), v.arr...)
		}
		return true
	case "require_escrow":
		if v.kind != 'b' {
			p.err(lineNo, valCol, field, CodeField, "expected boolean")
			return false
		}
		if r.seen&rfRequireEscrow != 0 {
			p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
			return false
		}
		r.seen |= rfRequireEscrow
		r.requireEscrow = v.b
		return true
	case "label":
		if v.kind != 's' {
			p.err(lineNo, valCol, field, CodeField, "expected string")
			return false
		}
		if r.seen&rfLabel != 0 {
			p.err(lineNo, keyCol, field, CodeDuplicateKey, "duplicate key")
			return false
		}
		if len(v.str) > MaxLabelBytes {
			p.err(lineNo, valCol, field, CodeRange, "label exceeds 128 bytes")
			return false
		}
		r.seen |= rfLabel
		r.label = v.str
		return true
	default:
		p.err(lineNo, keyCol, field, CodeUnknownKey, "unknown key")
		return false
	}
}
