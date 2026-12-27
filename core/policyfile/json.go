// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package policyfile

import "strings"

type jmember struct {
	key             string
	keyLine, keyCol int
	val             jval
}

type jval struct {
	kind      byte // 'o' object, 'a' array, 's' string, 'n' number, 'b' bool, 'z' null
	str       string
	num       string
	b         bool
	arr       []jval
	obj       []jmember
	line, col int
}

type jsonParser struct {
	src   []byte
	pos   int
	line  int
	col   int
	raw   rawPolicy
	diags []Diagnostic
}

func (p *jsonParser) err(line, col int, field, code, msg string) {
	p.diags = append(p.diags, Diagnostic{Line: line, Column: col, Field: field, Code: code, Message: msg})
}

func (p *jsonParser) eof() bool { return p.pos >= len(p.src) }

func (p *jsonParser) peek() byte { return p.src[p.pos] }

func (p *jsonParser) advance() {
	if p.pos >= len(p.src) {
		return
	}
	if p.src[p.pos] == '\n' {
		p.line++
		p.col = 1
	} else {
		p.col++
	}
	p.pos++
}

func (p *jsonParser) skipWS() {
	for !p.eof() {
		switch p.peek() {
		case ' ', '\t', '\r', '\n':
			p.advance()
		default:
			return
		}
	}
}

func (p *jsonParser) parse() {
	p.skipWS()
	if p.eof() {
		p.err(1, 1, "", CodeSyntax, "empty document")
		return
	}
	v, ok := p.parseValue(1)
	if !ok {
		return
	}
	p.skipWS()
	if !p.eof() {
		p.err(p.line, p.col, "", CodeSyntax, "trailing characters")
		return
	}
	if v.kind != 'o' {
		p.err(v.line, v.col, "", CodeField, "top-level value must be object")
		return
	}
	if !p.convert(v) {
		return
	}
}

func (p *jsonParser) parseValue(depth int) (jval, bool) {
	p.skipWS()
	if p.eof() {
		p.err(p.line, p.col, "", CodeSyntax, "unexpected end of input")
		return jval{}, false
	}
	line, col := p.line, p.col
	c := p.peek()
	switch {
	case c == '{':
		if depth > MaxNestingDepth {
			p.err(line, col, "", CodeSyntax, "nesting depth exceeds 4")
			return jval{}, false
		}
		return p.parseObject(depth)
	case c == '[':
		if depth > MaxNestingDepth {
			p.err(line, col, "", CodeSyntax, "nesting depth exceeds 4")
			return jval{}, false
		}
		return p.parseArray(depth)
	case c == '"':
		s, ok := p.parseString()
		if !ok {
			return jval{}, false
		}
		return jval{kind: 's', str: s, line: line, col: col}, true
	case c == 't':
		if p.consumeLiteral("true") {
			return jval{kind: 'b', b: true, line: line, col: col}, true
		}
		p.err(line, col, "", CodeSyntax, "invalid literal")
		return jval{}, false
	case c == 'f':
		if p.consumeLiteral("false") {
			return jval{kind: 'b', b: false, line: line, col: col}, true
		}
		p.err(line, col, "", CodeSyntax, "invalid literal")
		return jval{}, false
	case c == 'n':
		if p.consumeLiteral("null") {
			return jval{kind: 'z', line: line, col: col}, true
		}
		p.err(line, col, "", CodeSyntax, "invalid literal")
		return jval{}, false
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		p.err(line, col, "", CodeSyntax, "unexpected character")
		return jval{}, false
	}
}

func (p *jsonParser) consumeLiteral(lit string) bool {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return false
	}
	for i := 0; i < len(lit); i++ {
		p.advance()
	}
	return true
}

func (p *jsonParser) parseObject(depth int) (jval, bool) {
	line, col := p.line, p.col
	p.advance() // '{'
	v := jval{kind: 'o', line: line, col: col}
	p.skipWS()
	if !p.eof() && p.peek() == '}' {
		p.advance()
		return v, true
	}
	for {
		p.skipWS()
		if p.eof() || p.peek() != '"' {
			p.err(p.line, p.col, "", CodeSyntax, "expected object key")
			return jval{}, false
		}
		keyLine, keyCol := p.line, p.col
		key, ok := p.parseString()
		if !ok {
			return jval{}, false
		}
		for _, m := range v.obj {
			if m.key == key {
				p.err(keyLine, keyCol, key, CodeDuplicateKey, "duplicate key")
				return jval{}, false
			}
		}
		p.skipWS()
		if p.eof() || p.peek() != ':' {
			p.err(p.line, p.col, key, CodeSyntax, "expected colon")
			return jval{}, false
		}
		p.advance()
		val, ok := p.parseValue(depth + 1)
		if !ok {
			return jval{}, false
		}
		v.obj = append(v.obj, jmember{key: key, keyLine: keyLine, keyCol: keyCol, val: val})
		if len(v.obj) > 64 {
			p.err(p.line, p.col, "", CodeTooLarge, "object exceeds 64 members")
			return jval{}, false
		}
		p.skipWS()
		if p.eof() {
			p.err(p.line, p.col, "", CodeSyntax, "unterminated object")
			return jval{}, false
		}
		if p.peek() == ',' {
			p.advance()
			p.skipWS()
			if !p.eof() && p.peek() == '}' {
				p.err(p.line, p.col, "", CodeSyntax, "trailing comma")
				return jval{}, false
			}
			continue
		}
		if p.peek() == '}' {
			p.advance()
			return v, true
		}
		p.err(p.line, p.col, "", CodeSyntax, "expected comma or closing brace")
		return jval{}, false
	}
}

func (p *jsonParser) parseArray(depth int) (jval, bool) {
	line, col := p.line, p.col
	p.advance() // '['
	v := jval{kind: 'a', line: line, col: col}
	p.skipWS()
	if !p.eof() && p.peek() == ']' {
		p.advance()
		return v, true
	}
	for {
		val, ok := p.parseValue(depth + 1)
		if !ok {
			return jval{}, false
		}
		v.arr = append(v.arr, val)
		if len(v.arr) > 256 {
			p.err(line, col, "", CodeTooLarge, "array exceeds 256 elements")
			return jval{}, false
		}
		p.skipWS()
		if p.eof() {
			p.err(p.line, p.col, "", CodeSyntax, "unterminated array")
			return jval{}, false
		}
		if p.peek() == ',' {
			p.advance()
			p.skipWS()
			if !p.eof() && p.peek() == ']' {
				p.err(p.line, p.col, "", CodeSyntax, "trailing comma")
				return jval{}, false
			}
			continue
		}
		if p.peek() == ']' {
			p.advance()
			return v, true
		}
		p.err(p.line, p.col, "", CodeSyntax, "expected comma or closing bracket")
		return jval{}, false
	}
}

func (p *jsonParser) parseString() (string, bool) {
	line, col := p.line, p.col
	p.advance() // opening quote
	var b strings.Builder
	for {
		if p.eof() {
			p.err(line, col, "", CodeSyntax, "unterminated string")
			return "", false
		}
		c := p.peek()
		if c == '"' {
			p.advance()
			return b.String(), true
		}
		if c < 0x20 {
			p.err(p.line, p.col, "", CodeSyntax, "control character in string")
			return "", false
		}
		if c == '\\' {
			p.advance()
			if p.eof() {
				p.err(p.line, p.col, "", CodeSyntax, "unterminated escape")
				return "", false
			}
			e := p.peek()
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
				p.advance()
			case 'b':
				b.WriteByte(0x08)
				p.advance()
			case 'f':
				b.WriteByte(0x0c)
				p.advance()
			case 'n':
				b.WriteByte('\n')
				p.advance()
			case 'r':
				b.WriteByte('\r')
				p.advance()
			case 't':
				b.WriteByte('\t')
				p.advance()
			case 'u':
				if p.pos+5 > len(p.src) {
					p.err(p.line, p.col, "", CodeSyntax, "short unicode escape")
					return "", false
				}
				r, ok := hex4(p.src[p.pos+1 : p.pos+5])
				if !ok || (r >= 0xD800 && r <= 0xDFFF) {
					p.err(p.line, p.col, "", CodeSyntax, "invalid unicode escape")
					return "", false
				}
				for i := 0; i < 5; i++ {
					p.advance()
				}
				b.WriteRune(r)
			default:
				p.err(p.line, p.col, "", CodeSyntax, "invalid escape")
				return "", false
			}
		} else {
			b.WriteByte(c)
			p.advance()
		}
		if b.Len() > 256 {
			p.err(line, col, "", CodeSyntax, "string exceeds 256 bytes")
			return "", false
		}
	}
}

func (p *jsonParser) parseNumber() (jval, bool) {
	line, col := p.line, p.col
	start := p.pos
	if p.peek() == '-' {
		p.advance()
		if p.eof() || p.peek() < '0' || p.peek() > '9' {
			p.err(line, col, "", CodeSyntax, "invalid number")
			return jval{}, false
		}
	}
	if p.peek() == '0' {
		p.advance()
		if !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			p.err(line, col, "", CodeSyntax, "leading zero")
			return jval{}, false
		}
	} else {
		for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			p.advance()
		}
	}
	if !p.eof() && (p.peek() == '.' || p.peek() == 'e' || p.peek() == 'E') {
		p.err(line, col, "", CodeSyntax, "only integers supported")
		return jval{}, false
	}
	if !p.eof() {
		c := p.peek()
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != ',' && c != '}' && c != ']' {
			p.err(line, col, "", CodeSyntax, "invalid number suffix")
			return jval{}, false
		}
	}
	num := string(p.src[start:p.pos])
	if num == "-0" {
		p.err(line, col, "", CodeSyntax, "negative zero not allowed")
		return jval{}, false
	}
	return jval{kind: 'n', num: num, line: line, col: col}, true
}

func (p *jsonParser) convert(root jval) bool {
	for _, m := range root.obj {
		field := m.key
		switch m.key {
		case "policy_epoch", "authority_epoch", "min_policy_epoch", "lease_ttl", "max_escrow_ticks":
			if m.val.kind != 'n' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected integer")
				return false
			}
			n, st := parseU64Token(m.val.num)
			if st != 0 {
				p.err(m.val.line, m.val.col, field, CodeRange, rangeMessage(st))
				return false
			}
			switch m.key {
			case "policy_epoch":
				if n < 1 {
					p.err(m.val.line, m.val.col, field, CodeRange, "policy_epoch must be at least 1")
					return false
				}
				p.raw.policyEpoch = n
				p.raw.seen |= pfPolicyEpoch
			case "authority_epoch":
				if n < 1 {
					p.err(m.val.line, m.val.col, field, CodeRange, "authority_epoch must be at least 1")
					return false
				}
				p.raw.authorityEpoch = n
				p.raw.seen |= pfAuthorityEpoch
			case "min_policy_epoch":
				p.raw.minPolicyEpoch = n
				p.raw.seen |= pfMinPolicyEpoch
				p.raw.minLine, p.raw.minCol = m.keyLine, m.keyCol
			case "lease_ttl":
				if n < 1 || n > 3600000 {
					p.err(m.val.line, m.val.col, field, CodeRange, "lease_ttl must be 1..3600000")
					return false
				}
				p.raw.leaseTTL = n
				p.raw.seen |= pfLeaseTTL
			case "max_escrow_ticks":
				if n < 1 || n > 86400000 {
					p.err(m.val.line, m.val.col, field, CodeRange, "max_escrow_ticks must be 1..86400000")
					return false
				}
				p.raw.maxEscrowTicks = n
				p.raw.seen |= pfMaxEscrowTicks
			}
		case "default_allowed_ops":
			if m.val.kind != 'a' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected string array")
				return false
			}
			names := make([]string, 0, len(m.val.arr))
			for _, e := range m.val.arr {
				if e.kind != 's' {
					p.err(e.line, e.col, field, CodeField, "expected string element")
					return false
				}
				names = append(names, e.str)
			}
			mask, ok := OpMask(names)
			if !ok {
				p.err(m.val.line, m.val.col, field, CodeField, "unknown op name")
				return false
			}
			p.raw.defaultOps = mask
			p.raw.seen |= pfDefaultOps
		case "rules":
			if m.val.kind != 'a' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected array")
				return false
			}
			if len(m.val.arr) > maxPolicy2Rules {
				p.err(m.val.line, m.val.col, "rules", CodeTooManyRules, "policy exceeds 100000 rules")
				return false
			}
			for i, e := range m.val.arr {
				if e.kind != 'o' {
					p.err(e.line, e.col, "rules["+itoa(i)+"]", CodeField, "expected object")
					return false
				}
				if !p.convertRule(e, i) {
					return false
				}
			}
		default:
			p.err(m.keyLine, m.keyCol, field, CodeUnknownKey, "unknown key")
			return false
		}
	}
	return true
}

func (p *jsonParser) convertRule(v jval, idx int) bool {
	prefix := "rules[" + itoa(idx) + "]."
	r := rawRule{line: v.line, col: v.col}
	for _, m := range v.obj {
		field := prefix + m.key
		switch m.key {
		case "resource_id", "rate_limit", "max_amount_minor", "spend_limit_minor", "escrow_threshold_minor",
			"auto_release_after_ms", "max_calls_per_window", "max_spend_micros_per_window", "window_ms",
			"max_request_bytes":
			if m.val.kind != 'n' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected integer")
				return false
			}
			if m.key == "resource_id" || m.key == "rate_limit" || m.key == "auto_release_after_ms" ||
				m.key == "max_calls_per_window" || m.key == "max_spend_micros_per_window" || m.key == "window_ms" ||
				m.key == "max_request_bytes" {
				n, st := parseU64Token(m.val.num)
				if st != 0 {
					p.err(m.val.line, m.val.col, field, CodeRange, rangeMessage(st))
					return false
				}
				switch m.key {
				case "resource_id":
					if n < 1 {
						p.err(m.val.line, m.val.col, field, CodeRange, "resource_id must be at least 1")
						return false
					}
					r.resourceID = n
					r.seen |= rfResourceID
					r.idLine, r.idCol = m.keyLine, m.keyCol
				case "rate_limit":
					r.rateLimit = n
					r.seen |= rfRateLimit
				case "auto_release_after_ms":
					r.autoReleaseMs = n
					r.seen |= rfAutoRelease
				case "max_calls_per_window":
					r.maxCalls = n
					r.seen |= rfMaxCalls
				case "max_spend_micros_per_window":
					r.maxSpendMicros = n
					r.seen |= rfMaxSpend
				case "window_ms":
					r.windowMs = n
					r.seen |= rfWindowMs
				case "max_request_bytes":
					r.maxRequestBytes = n
					r.seen |= rfMaxRequest
				}
			} else {
				n, st := parseNonNegI64Token(m.val.num)
				if st != 0 {
					p.err(m.val.line, m.val.col, field, CodeRange, rangeMessage(st))
					return false
				}
				switch m.key {
				case "max_amount_minor":
					r.maxAmount = n
					r.seen |= rfMaxAmount
				case "spend_limit_minor":
					r.spendLimit = n
					r.seen |= rfSpendLimit
				case "escrow_threshold_minor":
					r.escrowThreshold = n
					r.seen |= rfEscrowThreshold
					r.esLine, r.esCol = m.keyLine, m.keyCol
				}
			}
		case "ops":
			if m.val.kind != 'a' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected string array")
				return false
			}
			names := make([]string, 0, len(m.val.arr))
			for _, e := range m.val.arr {
				if e.kind != 's' {
					p.err(e.line, e.col, field, CodeField, "expected string element")
					return false
				}
				names = append(names, e.str)
			}
			mask, ok := OpMask(names)
			if !ok {
				p.err(m.val.line, m.val.col, field, CodeField, "unknown op name")
				return false
			}
			r.ops = mask
			r.seen |= rfOps
		case "allowed_content_types", "deny_body_patterns":
			if m.val.kind != 'a' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected string array")
				return false
			}
			names := make([]string, 0, len(m.val.arr))
			for _, e := range m.val.arr {
				if e.kind != 's' {
					p.err(e.line, e.col, field, CodeField, "expected string element")
					return false
				}
				names = append(names, e.str)
			}
			if m.key == "allowed_content_types" {
				r.contentTypes = names
				r.seen |= rfContentTypes
			} else {
				r.denyPatterns = names
				r.seen |= rfDenyPatterns
			}
		case "require_escrow":
			if m.val.kind != 'b' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected boolean")
				return false
			}
			r.requireEscrow = m.val.b
			r.seen |= rfRequireEscrow
		case "label":
			if m.val.kind != 's' {
				p.err(m.val.line, m.val.col, field, CodeField, "expected string")
				return false
			}
			if len(m.val.str) > MaxLabelBytes {
				p.err(m.val.line, m.val.col, field, CodeRange, "label exceeds 128 bytes")
				return false
			}
			r.label = m.val.str
			r.seen |= rfLabel
		default:
			p.err(m.keyLine, m.keyCol, field, CodeUnknownKey, "unknown key")
			return false
		}
	}
	p.raw.rules = append(p.raw.rules, r)
	return true
}
