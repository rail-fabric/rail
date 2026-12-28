// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"strings"
)

// SPEC-027 confused-deputy and secret-echo egress guard.
//
// Evaluation is deterministic, bounded, allocation-free on the deny/pattern
// path, and uses no regular expressions.

func asciiFoldEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// containsBytes reports whether body contains pat using a bounded
// deterministic search (no allocations, no regex).
func containsBytes(body []byte, pat string) bool {
	n := len(pat)
	if n == 0 || len(body) < n {
		return false
	}
	first := pat[0]
	off := 0
	for off+n <= len(body) {
		i := bytes.IndexByte(body[off:], first)
		if i < 0 {
			return false
		}
		pos := off + i
		if pos+n > len(body) {
			return false
		}
		j := 1
		for j < n && body[pos+j] == pat[j] {
			j++
		}
		if j == n {
			return true
		}
		off = pos + 1
	}
	return false
}

func guardHeaderValue(headers []EgressHeader, name string) (string, bool) {
	for _, h := range headers {
		if asciiFoldEqual(h.Name, name) {
			return h.Value, true
		}
	}
	return "", false
}

func contentTypesAllow(list, contentType string) bool {
	// Strip parameters after ';' and trim surrounding whitespace.
	ct := contentType
	for i := 0; i < len(ct); i++ {
		if ct[i] == ';' {
			ct = ct[:i]
			break
		}
	}
	start, end := 0, len(ct)
	for start < end && (ct[start] == ' ' || ct[start] == '\t') {
		start++
	}
	for end > start && (ct[end-1] == ' ' || ct[end-1] == '\t') {
		end--
	}
	ct = ct[start:end]
	if ct == "" {
		return false
	}
	for _, token := range strings.Split(list, ",") {
		if asciiFoldEqual(ct, token) {
			return true
		}
	}
	return false
}

// CheckEgressGuard evaluates a rule's egress guard against a request. It
// returns nil when the request is allowed, or EGRESS_GUARD_BLOCKED.
func CheckEgressGuard(rule *PolicyRule, headers []EgressHeader, body []byte, canaryTokens []string, secretValues [][]byte) *Error {
	if rule == nil {
		return nil
	}
	if rule.MaxRequestBytes > 0 && len(body) > int(rule.MaxRequestBytes) {
		return errCode(ErrEgressGuardBlocked, "max_request_bytes")
	}
	if rule.AllowedContentTypes != "" {
		ct, ok := guardHeaderValue(headers, "content-type")
		if !ok || !contentTypesAllow(rule.AllowedContentTypes, ct) {
			return errCode(ErrEgressGuardBlocked, "allowed_content_types")
		}
	}
	if rule.DenyBodyPatterns != "" {
		pats := rule.DenyBodyPatterns
		for len(pats) > 0 {
			idx := strings.IndexByte(pats, '\n')
			var pat string
			if idx < 0 {
				pat = pats
				pats = ""
			} else {
				pat = pats[:idx]
				pats = pats[idx+1:]
			}
			if containsBytes(body, pat) {
				return errCode(ErrEgressGuardBlocked, "deny_body_patterns")
			}
		}
	}
	for _, token := range canaryTokens {
		if token == "" {
			continue
		}
		if containsBytes(body, token) {
			return errCode(ErrEgressGuardBlocked, "canary_token")
		}
		for _, h := range headers {
			if strings.Contains(h.Value, token) {
				return errCode(ErrEgressGuardBlocked, "canary_token")
			}
		}
	}
	for _, val := range secretValues {
		if len(val) == 0 {
			continue
		}
		s := string(val)
		if containsBytes(body, s) {
			return errCode(ErrEgressGuardBlocked, "secret_echo")
		}
		for _, h := range headers {
			if strings.Contains(h.Value, s) {
				return errCode(ErrEgressGuardBlocked, "secret_echo")
			}
		}
	}
	return nil
}

// ScrubSecretValues replaces occurrences of each value in data with
// [REDACTED]. It returns a new slice and never mutates the input.
func ScrubSecretValues(data []byte, values [][]byte) []byte {
	out := append([]byte(nil), data...)
	repl := []byte("[REDACTED]")
	for _, v := range values {
		if len(v) == 0 {
			continue
		}
		out = bytesReplaceAll(out, v, repl)
	}
	return out
}

func bytesReplaceAll(data, old, repl []byte) []byte {
	if len(old) == 0 || len(data) < len(old) {
		return data
	}
	// Count matches first to allocate once.
	count := 0
	for i := 0; i+len(old) <= len(data); {
		if matchAt(data, i, old) {
			count++
			i += len(old)
		} else {
			i++
		}
	}
	if count == 0 {
		return data
	}
	out := make([]byte, 0, len(data)+count*(len(repl)-len(old)))
	for i := 0; i < len(data); {
		if i+len(old) <= len(data) && matchAt(data, i, old) {
			out = append(out, repl...)
			i += len(old)
		} else {
			out = append(out, data[i])
			i++
		}
	}
	return out
}

func matchAt(data []byte, off int, pat []byte) bool {
	for j := range pat {
		if data[off+j] != pat[j] {
			return false
		}
	}
	return true
}

// ScrubEgressResult scrubs body and header values of an upstream response.
func ScrubEgressResult(res *EgressResult, values [][]byte) {
	if res == nil || len(values) == 0 {
		return
	}
	if len(res.Body) > 0 {
		res.Body = ScrubSecretValues(res.Body, values)
	}
	if len(res.Headers) > 0 {
		headers := make([]EgressHeader, len(res.Headers))
		for i, h := range res.Headers {
			headers[i] = EgressHeader{Name: h.Name, Value: string(ScrubSecretValues([]byte(h.Value), values))}
		}
		res.Headers = headers
	}
}
