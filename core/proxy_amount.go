// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// proxyAmountMinor resolves the monetary amount for a proxy request. Amounts
// are accepted only from a top-level JSON object (amount and/or amount_minor)
// or application/x-www-form-urlencoded body with top-level amount/amount_minor.
// Bodyless GET requires an explicit operator-configured default amount.
func (p *ProxyHandler) proxyAmountMinor(method, path string, headers http.Header, body []byte) (int64, *Error) {
	if err := rejectQueryAmount(path); err != nil {
		return 0, err
	}
	if err := rejectNonIdentityEncoding(headers); err != nil {
		return 0, err
	}
	if len(body) == 0 {
		if strings.EqualFold(method, "GET") {
			if p.cfg.DefaultAmountMinor != nil {
				if *p.cfg.DefaultAmountMinor < 0 {
					return 0, errCode(ErrAmountInvalid, "negative default_amount_minor")
				}
				return *p.cfg.DefaultAmountMinor, nil
			}
		}
		return 0, errCode(ErrAmountInvalid, "missing amount")
	}
	ct := strings.TrimSpace(headers.Get("Content-Type"))
	if ct == "" {
		return 0, errCode(ErrAmountInvalid, "content-type required")
	}
	mediaType, params, merr := mime.ParseMediaType(ct)
	if merr != nil {
		return 0, errCode(ErrAmountInvalid, "content-type invalid")
	}
	for k, v := range params {
		if !strings.EqualFold(k, "charset") || !strings.EqualFold(v, "utf-8") {
			return 0, errCode(ErrAmountInvalid, "content-type parameter rejected")
		}
	}
	switch strings.ToLower(mediaType) {
	case "application/json":
		return parseJSONProxyAmount(body)
	case "application/x-www-form-urlencoded":
		return parseFormProxyAmount(body)
	default:
		return 0, errCode(ErrAmountInvalid, "content-type must be json or form urlencoded")
	}
}

func rejectQueryAmount(path string) *Error {
	q := ""
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		q = path[idx+1:]
	}
	if q == "" {
		return nil
	}
	values, err := url.ParseQuery(q)
	if err != nil {
		if strings.Contains(strings.ToLower(q), "amount") {
			return errCode(ErrAmountInvalid, "query-string amount rejected")
		}
		return nil
	}
	for k := range values {
		if strings.Contains(strings.ToLower(k), "amount") {
			return errCode(ErrAmountInvalid, "query-string amount rejected")
		}
	}
	return nil
}

func rejectNonIdentityEncoding(headers http.Header) *Error {
	for _, hv := range headers.Values("Content-Encoding") {
		for _, part := range strings.Split(hv, ",") {
			enc := strings.ToLower(strings.TrimSpace(part))
			if enc != "" && enc != "identity" {
				return errCode(ErrAmountInvalid, "non-identity content-encoding rejected")
			}
		}
	}
	return nil
}

func scanProxyAmountKeys(v any, depth int) *Error {
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			lk := strings.ToLower(k)
			if lk == "amount" || lk == "amount_minor" {
				if depth != 0 || k != lk {
					return errCode(ErrAmountInvalid, "amount key must be top-level lowercase")
				}
			}
			if err := scanProxyAmountKeys(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range tv {
			if err := scanProxyAmountKeys(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseJSONProxyAmount(body []byte) (int64, *Error) {
	trimmed := bytes.Trim(body, " \t\r\n")
	if len(trimmed) == 0 {
		return 0, errCode(ErrAmountInvalid, "empty json body")
	}
	if bytes.HasPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF}) {
		return 0, errCode(ErrAmountInvalid, "BOM rejected")
	}
	val, jerr := parseStrictJSON(trimmed)
	if jerr != nil {
		return 0, errCode(ErrAmountInvalid, "json amount parse failed")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return 0, errCode(ErrAmountInvalid, "json body must be an object")
	}
	if err := scanProxyAmountKeys(obj, 0); err != nil {
		return 0, err
	}
	rawAmount, hasAmount := obj["amount"]
	rawMinor, hasMinor := obj["amount_minor"]
	if !hasAmount && !hasMinor {
		return 0, errCode(ErrAmountInvalid, "missing amount")
	}
	if hasAmount && hasMinor {
		a, aok := jsonIntegerMinor(rawAmount)
		b, bok := jsonIntegerMinor(rawMinor)
		if !aok || !bok || a != b {
			return 0, errCode(ErrAmountInvalid, "amount and amount_minor disagree or are invalid")
		}
		return a, nil
	}
	if hasAmount {
		amt, iok := jsonIntegerMinor(rawAmount)
		if !iok {
			return 0, errCode(ErrAmountInvalid, "amount must be a non-negative integer")
		}
		return amt, nil
	}
	amt, iok := jsonIntegerMinor(rawMinor)
	if !iok {
		return 0, errCode(ErrAmountInvalid, "amount_minor must be a non-negative integer")
	}
	return amt, nil
}

func parseFormProxyAmount(body []byte) (int64, *Error) {
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return 0, errCode(ErrAmountInvalid, "form parse failed")
	}
	var amount, minor int64
	var hasAmount, hasMinor bool
	for k, vals := range values {
		lk := strings.ToLower(k)
		if !strings.Contains(lk, "amount") {
			continue
		}
		if k != "amount" && k != "amount_minor" {
			return 0, errCode(ErrAmountInvalid, "form amount key must be top-level lowercase")
		}
		if len(vals) != 1 {
			return 0, errCode(ErrAmountInvalid, "duplicate amount key")
		}
		raw := vals[0]
		if raw == "" || len(raw) > 19 {
			return 0, errCode(ErrAmountInvalid, "form amount invalid")
		}
		for i := 0; i < len(raw); i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return 0, errCode(ErrAmountInvalid, "form amount must be a non-negative integer")
			}
		}
		parsed, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || parsed < 0 {
			return 0, errCode(ErrAmountInvalid, "form amount overflow")
		}
		if k == "amount" {
			amount, hasAmount = parsed, true
		} else {
			minor, hasMinor = parsed, true
		}
	}
	if !hasAmount && !hasMinor {
		return 0, errCode(ErrAmountInvalid, "missing amount")
	}
	if hasAmount && hasMinor && amount != minor {
		return 0, errCode(ErrAmountInvalid, "amount and amount_minor disagree")
	}
	if hasAmount {
		return amount, nil
	}
	return minor, nil
}

func newProxyIdempotencyKey() ([16]byte, *Error) {
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return key, errCode(ErrEgressRequestInvalid, "proxy idempotency entropy")
	}
	if key == ([16]byte{}) {
		key[0] = 1
	}
	return key, nil
}

// jsonNumberIsAmount is a compile-time reference to keep json.Number imported
// in this file when build tags vary.
var _ = json.Number("")
