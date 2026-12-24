// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// CapabilitySchema is a compiled, deterministic JSON-schema subset used to
// pin structured request bodies to a secret capability (SPEC-007 §3.11).
//
// Supported keywords: type, properties, required, additionalProperties,
// items, minItems, maxItems, minLength, maxLength, pattern, enum, const,
// minimum, maximum, minProperties, maxProperties. Unknown keywords are
// rejected at compile time so a schema can never silently fail open.
type CapabilitySchema struct {
	raw       []byte
	hash      [32]byte
	root      *schemaNode
	nodeCount int
}

type schemaNode struct {
	types       []string
	hasTypes    bool
	properties  map[string]*schemaNode
	required    []string
	additional  *schemaNode
	denyExtra   bool
	items       *schemaNode
	minItems    int
	maxItems    int
	hasMinItems bool
	hasMaxItems bool
	minLength   int
	maxLength   int
	hasMinLen   bool
	hasMaxLen   bool
	pattern     *regexp.Regexp
	enum        []any
	hasEnum     bool
	hasConst    bool
	constVal    any
	minimum     float64
	maximum     float64
	hasMinimum  bool
	hasMaximum  bool
	minProps    int
	maxProps    int
	hasMinProps bool
	hasMaxProps bool
}

const (
	MaxCapabilitySchemaBytes = 65536
	maxSchemaDepth           = 16
	maxSchemaNodes           = 4096
	maxSchemaProperties      = 256
	maxSchemaEnum            = 256
	maxSchemaBodyBytes       = MaxStreamBodyBytes
	maxJSONDepth             = 32
	maxJSONNodes             = 200000
)

// CompileCapabilitySchema parses and validates a JSON schema document.
func CompileCapabilitySchema(raw []byte) (*CapabilitySchema, *Error) {
	if len(raw) == 0 || len(raw) > MaxCapabilitySchemaBytes {
		return nil, errCode(ErrInvalidArgument, "capability schema length")
	}
	val, err := parseStrictJSON(raw)
	if err != nil {
		return nil, errCode(ErrInvalidArgument, "capability schema json")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errCode(ErrInvalidArgument, "capability schema must be an object")
	}
	cs := &CapabilitySchema{raw: append([]byte(nil), raw...)}
	root, cerr := compileSchemaNode(obj, 0, cs)
	if cerr != nil {
		return nil, cerr
	}
	cs.root = root
	cs.hash = sha256.Sum256(raw)
	return cs, nil
}

// Hash returns the SHA-256 of the schema document.
func (s *CapabilitySchema) Hash() [32]byte {
	if s == nil {
		return [32]byte{}
	}
	return s.hash
}

// ValidateBody checks that body is strict JSON satisfying the schema.
func (s *CapabilitySchema) ValidateBody(body []byte) *Error {
	if s == nil || s.root == nil {
		return nil
	}
	if len(body) == 0 || len(body) > maxSchemaBodyBytes {
		return errCode(ErrCapabilityDenied, "capability body schema length")
	}
	val, err := parseStrictJSON(body)
	if err != nil {
		return errCode(ErrCapabilityDenied, "capability body not strict json")
	}
	if !validateSchemaNode(s.root, val) {
		return errCode(ErrCapabilityDenied, "capability body schema mismatch")
	}
	return nil
}

func compileSchemaNode(obj map[string]any, depth int, cs *CapabilitySchema) (*schemaNode, *Error) {
	if depth > maxSchemaDepth {
		return nil, errCode(ErrInvalidArgument, "capability schema depth")
	}
	cs.nodeCount++
	if cs.nodeCount > maxSchemaNodes {
		return nil, errCode(ErrInvalidArgument, "capability schema node count")
	}
	n := &schemaNode{}
	for k, v := range obj {
		switch k {
		case "type":
			n.hasTypes = true
			switch tv := v.(type) {
			case string:
				if !validSchemaType(tv) {
					return nil, errCode(ErrInvalidArgument, "capability schema type")
				}
				n.types = []string{tv}
			case []any:
				if len(tv) == 0 || len(tv) > 7 {
					return nil, errCode(ErrInvalidArgument, "capability schema type list")
				}
				for _, item := range tv {
					ts, ok := item.(string)
					if !ok || !validSchemaType(ts) {
						return nil, errCode(ErrInvalidArgument, "capability schema type item")
					}
					n.types = append(n.types, ts)
				}
			default:
				return nil, errCode(ErrInvalidArgument, "capability schema type value")
			}
		case "properties":
			pm, ok := v.(map[string]any)
			if !ok || len(pm) > maxSchemaProperties {
				return nil, errCode(ErrInvalidArgument, "capability schema properties")
			}
			n.properties = make(map[string]*schemaNode, len(pm))
			for name, sub := range pm {
				if len(name) == 0 || len(name) > 256 {
					return nil, errCode(ErrInvalidArgument, "capability schema property name")
				}
				subObj, ok := sub.(map[string]any)
				if !ok {
					return nil, errCode(ErrInvalidArgument, "capability schema property")
				}
				child, cerr := compileSchemaNode(subObj, depth+1, cs)
				if cerr != nil {
					return nil, cerr
				}
				n.properties[name] = child
			}
		case "required":
			arr, ok := v.([]any)
			if !ok || len(arr) > maxSchemaProperties {
				return nil, errCode(ErrInvalidArgument, "capability schema required")
			}
			seen := map[string]bool{}
			for _, item := range arr {
				rs, ok := item.(string)
				if !ok || len(rs) == 0 || len(rs) > 256 || seen[rs] {
					return nil, errCode(ErrInvalidArgument, "capability schema required item")
				}
				seen[rs] = true
				n.required = append(n.required, rs)
			}
		case "additionalProperties":
			switch av := v.(type) {
			case bool:
				if !av {
					n.denyExtra = true
				}
			case map[string]any:
				child, cerr := compileSchemaNode(av, depth+1, cs)
				if cerr != nil {
					return nil, cerr
				}
				n.additional = child
			default:
				return nil, errCode(ErrInvalidArgument, "capability schema additionalProperties")
			}
		case "items":
			im, ok := v.(map[string]any)
			if !ok {
				return nil, errCode(ErrInvalidArgument, "capability schema items")
			}
			child, cerr := compileSchemaNode(im, depth+1, cs)
			if cerr != nil {
				return nil, cerr
			}
			n.items = child
		case "minItems":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema minItems")
			}
			n.minItems, n.hasMinItems = iv, true
		case "maxItems":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema maxItems")
			}
			n.maxItems, n.hasMaxItems = iv, true
		case "minLength":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema minLength")
			}
			n.minLength, n.hasMinLen = iv, true
		case "maxLength":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema maxLength")
			}
			n.maxLength, n.hasMaxLen = iv, true
		case "pattern":
			ps, ok := v.(string)
			if !ok || len(ps) == 0 || len(ps) > 512 {
				return nil, errCode(ErrInvalidArgument, "capability schema pattern")
			}
			re, rerr := regexp.Compile(ps)
			if rerr != nil {
				return nil, errCode(ErrInvalidArgument, "capability schema pattern compile")
			}
			n.pattern = re
		case "enum":
			arr, ok := v.([]any)
			if !ok || len(arr) == 0 || len(arr) > maxSchemaEnum {
				return nil, errCode(ErrInvalidArgument, "capability schema enum")
			}
			n.enum, n.hasEnum = arr, true
		case "const":
			n.constVal, n.hasConst = v, true
		case "minimum":
			fv, ok := schemaFloat(v)
			if !ok || math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, errCode(ErrInvalidArgument, "capability schema minimum")
			}
			n.minimum, n.hasMinimum = fv, true
		case "maximum":
			fv, ok := schemaFloat(v)
			if !ok || math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, errCode(ErrInvalidArgument, "capability schema maximum")
			}
			n.maximum, n.hasMaximum = fv, true
		case "minProperties":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema minProperties")
			}
			n.minProps, n.hasMinProps = iv, true
		case "maxProperties":
			iv, ok := schemaInt(v)
			if !ok || iv < 0 {
				return nil, errCode(ErrInvalidArgument, "capability schema maxProperties")
			}
			n.maxProps, n.hasMaxProps = iv, true
		default:
			return nil, errCode(ErrInvalidArgument, "capability schema unknown keyword")
		}
	}
	if n.hasMinItems && n.hasMaxItems && n.minItems > n.maxItems {
		return nil, errCode(ErrInvalidArgument, "capability schema item bounds")
	}
	if n.hasMinLen && n.hasMaxLen && n.minLength > n.maxLength {
		return nil, errCode(ErrInvalidArgument, "capability schema length bounds")
	}
	if n.hasMinimum && n.hasMaximum && n.minimum > n.maximum {
		return nil, errCode(ErrInvalidArgument, "capability schema numeric bounds")
	}
	if n.hasMinProps && n.hasMaxProps && n.minProps > n.maxProps {
		return nil, errCode(ErrInvalidArgument, "capability schema property bounds")
	}
	return n, nil
}

func validSchemaType(t string) bool {
	switch t {
	case "object", "array", "string", "number", "integer", "boolean", "null":
		return true
	}
	return false
}

func schemaInt(v any) (int, bool) {
	f, ok := schemaFloat(v)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < 0 || f > math.MaxInt32 {
		return 0, false
	}
	return int(f), true
}

func schemaFloat(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func validateSchemaNode(n *schemaNode, val any) bool {
	if n.hasTypes && !matchesAnyType(n.types, val) {
		return false
	}
	if n.hasConst && !jsonEqual(n.constVal, val) {
		return false
	}
	if n.hasEnum {
		found := false
		for _, e := range n.enum {
			if jsonEqual(e, val) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	switch tv := val.(type) {
	case map[string]any:
		if n.hasMinProps && len(tv) < n.minProps {
			return false
		}
		if n.hasMaxProps && len(tv) > n.maxProps {
			return false
		}
		for _, req := range n.required {
			if _, ok := tv[req]; !ok {
				return false
			}
		}
		for k, sub := range tv {
			if child, ok := n.properties[k]; ok {
				if !validateSchemaNode(child, sub) {
					return false
				}
				continue
			}
			if n.denyExtra {
				return false
			}
			if n.additional != nil && !validateSchemaNode(n.additional, sub) {
				return false
			}
		}
	case []any:
		if n.hasMinItems && len(tv) < n.minItems {
			return false
		}
		if n.hasMaxItems && len(tv) > n.maxItems {
			return false
		}
		if n.items != nil {
			for _, item := range tv {
				if !validateSchemaNode(n.items, item) {
					return false
				}
			}
		}
	case string:
		if n.hasMinLen || n.hasMaxLen {
			runes := utf8.RuneCountInString(tv)
			if n.hasMinLen && runes < n.minLength {
				return false
			}
			if n.hasMaxLen && runes > n.maxLength {
				return false
			}
		}
		if n.pattern != nil && !n.pattern.MatchString(tv) {
			return false
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(tv), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return false
		}
		if n.hasMinimum && f < n.minimum {
			return false
		}
		if n.hasMaximum && f > n.maximum {
			return false
		}
	}
	return true
}

func matchesAnyType(types []string, val any) bool {
	for _, t := range types {
		switch t {
		case "object":
			if _, ok := val.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := val.([]any); ok {
				return true
			}
		case "string":
			if _, ok := val.(string); ok {
				return true
			}
		case "number":
			if _, ok := val.(json.Number); ok {
				return true
			}
		case "integer":
			if num, ok := val.(json.Number); ok {
				if r, ok := new(big.Rat).SetString(string(num)); ok && r.IsInt() {
					return true
				}
			}
		case "boolean":
			if _, ok := val.(bool); ok {
				return true
			}
		case "null":
			if val == nil {
				return true
			}
		}
	}
	return false
}

func jsonEqual(a, b any) bool {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			ov, exists := bv[k]
			if !exists || !jsonEqual(v, ov) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !jsonEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case json.Number:
		bv, ok := b.(json.Number)
		if !ok {
			return false
		}
		return jsonNumberEqual(av, bv)
	default:
		return a == b
	}
}

// jsonNumberEqual compares JSON numbers exactly using rational arithmetic so
// large integers (beyond float64's 53-bit mantissa) cannot collide and bypass
// const/enum constraints.
func jsonNumberEqual(a, b json.Number) bool {
	ar, aok := new(big.Rat).SetString(string(a))
	br, bok := new(big.Rat).SetString(string(b))
	if aok && bok {
		return ar.Cmp(br) == 0
	}
	return string(a) == string(b)
}

// parseStrictJSON decodes one JSON value with duplicate-key rejection, a
// depth bound, and a node bound. It returns numbers as json.Number.
func parseStrictJSON(raw []byte) (any, *Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	nodes := 0
	val, err := parseJSONValue(dec, 0, &nodes)
	if err != nil {
		return nil, err
	}
	if _, terr := dec.Token(); terr != io.EOF {
		return nil, errCode(ErrMalformed, "json trailing data")
	}
	return val, nil
}

func parseJSONValue(dec *json.Decoder, depth int, nodes *int) (any, *Error) {
	if depth > maxJSONDepth {
		return nil, errCode(ErrMalformed, "json depth")
	}
	*nodes++
	if *nodes > maxJSONNodes {
		return nil, errCode(ErrMalformed, "json node count")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errCode(ErrMalformed, "json token")
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, kerr := dec.Token()
				if kerr != nil {
					return nil, errCode(ErrMalformed, "json object key")
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errCode(ErrMalformed, "json object key type")
				}
				if _, dup := m[key]; dup {
					return nil, errCode(ErrMalformed, "json duplicate key")
				}
				v, verr := parseJSONValue(dec, depth+1, nodes)
				if verr != nil {
					return nil, verr
				}
				m[key] = v
			}
			if _, end := dec.Token(); end != nil {
				return nil, errCode(ErrMalformed, "json object end")
			}
			return m, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, verr := parseJSONValue(dec, depth+1, nodes)
				if verr != nil {
					return nil, verr
				}
				arr = append(arr, v)
			}
			if _, end := dec.Token(); end != nil {
				return nil, errCode(ErrMalformed, "json array end")
			}
			return arr, nil
		default:
			return nil, errCode(ErrMalformed, "json delimiter")
		}
	case string, bool, nil, json.Number:
		return t, nil
	default:
		return nil, errCode(ErrMalformed, "json token type")
	}
}

// canonicalSchemaSummary returns sorted top-level keyword names; used by
// diagnostics and tests.
func canonicalSchemaSummary(s *CapabilitySchema) []string {
	if s == nil {
		return nil
	}
	var out []string
	var walk func(map[string]any, int)
	walk = func(m map[string]any, depth int) {
		if depth > maxSchemaDepth {
			return
		}
		for k := range m {
			out = append(out, k)
			if sub, ok := m[k].(map[string]any); ok {
				walk(sub, depth+1)
			}
			if arr, ok := m[k].([]any); ok {
				for _, it := range arr {
					if sub, ok := it.(map[string]any); ok {
						walk(sub, depth+1)
					}
				}
			}
		}
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(s.raw))
	dec.UseNumber()
	if dec.Decode(&v) == nil {
		if m, ok := v.(map[string]any); ok {
			walk(m, 0)
		}
	}
	sort.Strings(out)
	return out
}
