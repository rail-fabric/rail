// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"strings"
	"testing"
)

const testToolSchema = `{
  "type": "object",
  "required": ["query"],
  "additionalProperties": false,
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 64},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
    "tags": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 4},
    "mode": {"enum": ["fast", "safe"]}
  }
}`

func TestCapabilitySchemaCompileAndValidate(t *testing.T) {
	s, err := CompileCapabilitySchema([]byte(testToolSchema))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if s.Hash() != s.Hash() || s.Hash() == ([32]byte{}) {
		t.Fatal("hash unstable")
	}
	good := []string{
		`{"query":"hello"}`,
		`{"query":"hello","limit":10,"tags":["a","b"],"mode":"fast"}`,
		`{"query":"x","limit":100,"tags":["z"]}`,
		` { "query" : "spaced" } `,
	}
	for _, body := range good {
		if verr := s.ValidateBody([]byte(body)); verr != nil {
			t.Fatalf("valid body %q rejected: %v", body, verr)
		}
	}
	bad := []string{
		``,
		`null`,
		`[]`,
		`{"limit":10}`,
		`{"query":""}`,
		`{"query":"` + strings.Repeat("a", 65) + `"}`,
		`{"query":123}`,
		`{"query":"ok","extra":true}`,
		`{"query":"ok","limit":0}`,
		`{"query":"ok","limit":101}`,
		`{"query":"ok","limit":1.5}`,
		`{"query":"ok","tags":[]}`,
		`{"query":"ok","tags":["a","b","c","d","e"]}`,
		`{"query":"ok","tags":[1]}`,
		`{"query":"ok","mode":"other"}`,
		`{"query":"ok","query":"dup"}`,
		`{"query":"ok"} trailing`,
		`{"query":"ok",}`,
		`not json`,
	}
	for _, body := range bad {
		if verr := s.ValidateBody([]byte(body)); verr == nil || verr.Code != ErrCapabilityDenied {
			t.Fatalf("invalid body %q: %v", body, verr)
		}
	}
	// Nil schema accepts everything (including empty).
	var nilSchema *CapabilitySchema
	if verr := nilSchema.ValidateBody([]byte("anything")); verr != nil {
		t.Fatalf("nil schema: %v", verr)
	}
	// Oversized body rejected before JSON parsing.
	big := `{"query":"` + strings.Repeat("a", MaxStreamBodyBytes) + `"}`
	if verr := s.ValidateBody([]byte(big)); verr == nil || verr.Code != ErrCapabilityDenied {
		t.Fatalf("oversized body: %v", verr)
	}
}

func TestCapabilitySchemaCompileRejections(t *testing.T) {
	bad := []string{
		``,
		`[]`,
		`"string"`,
		`{`,
		`{"type":"nope"}`,
		`{"type":[]}`,
		`{"type":["string","bad"]}`,
		`{"unknownKeyword":1}`,
		`{"properties":{"a":1}}`,
		`{"properties":{"":{}}}`,
		`{"required":["a","a"]}`,
		`{"required":[1]}`,
		`{"additionalProperties":1}`,
		`{"items":[]}`,
		`{"minItems":3,"maxItems":1}`,
		`{"minLength":3,"maxLength":1}`,
		`{"minimum":5,"maximum":1}`,
		`{"minProperties":2,"maxProperties":1}`,
		`{"pattern":"("}`,
		`{"pattern":""}`,
		`{"enum":[]}`,
		`{"minItems":-1}`,
		`{"type":"string","type":"integer"}`,
	}
	for _, raw := range bad {
		if _, err := CompileCapabilitySchema([]byte(raw)); err == nil || err.Code != ErrInvalidArgument {
			t.Fatalf("schema %q accepted: %v", raw, err)
		}
	}
	// Depth bound.
	deep := strings.Repeat(`{"properties":{"a":`, 20) + `{"type":"string"}` + strings.Repeat(`}}`, 20)
	if _, err := CompileCapabilitySchema([]byte(deep)); err == nil {
		t.Fatal("deep schema accepted")
	}
	// Size bound.
	tooBig := `{"const":"` + strings.Repeat("a", MaxCapabilitySchemaBytes) + `"}`
	if _, err := CompileCapabilitySchema([]byte(tooBig)); err == nil {
		t.Fatal("oversized schema accepted")
	}
}

func TestCapabilitySchemaInLease(t *testing.T) {
	att := newAttestEnv(t)
	cust, err := NewCustodian(CustodianConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cust.Close()
	schema, serr := CompileCapabilitySchema([]byte(testToolSchema))
	if serr != nil {
		t.Fatal(serr)
	}
	secretID := custID(0x62)
	capability := SecretCapability{
		Methods:      []uint8{EgressMethodPOST},
		PathPrefix:   "/v1/",
		MaxBodyBytes: 512,
		BodySchema:   schema,
	}
	if rerr := cust.RegisterSecretWithCapability(secretID, []byte("schema-secret-0123456789"), "X-Auth-Token", "", []string{"api.example.test"}, capability, 1000); rerr != nil {
		t.Fatal(rerr)
	}
	issue := func(idemByte byte) ([]byte, LeaseRequest) {
		ev, _ := att.evidence(t, 1000, 1000, 1000+MaxAttestationFreshness)
		res, verr := att.verifier.Verify(ev, 1000)
		if verr != nil {
			t.Fatal(verr)
		}
		req := LeaseRequest{
			WorkloadID: att.workload, SecretID: secretID,
			RequestDigest: custDigest(idemByte), IdempotencyKey: custID(idemByte),
			FencingToken: 1, PolicyEpoch: 1, AuthorityEpoch: 1,
		}
		tok, ierr := cust.IssueLease(res, req, 1000)
		if ierr != nil {
			t.Fatal(ierr)
		}
		return tok, req
	}
	egress := func(req LeaseRequest, body string) *EgressRequest {
		return &EgressRequest{
			Method: EgressMethodPOST, Scheme: 1, Host: "api.example.test", Port: 443,
			Path: "/v1/items", Body: []byte(body),
			WorkloadID: att.workload, SecretID: secretID,
			IdempotencyKey: req.IdempotencyKey, RequestDigest: req.RequestDigest,
		}
	}
	tok, req := issue(0x31)
	if _, uerr := cust.UseLease(tok, egress(req, `{"query":"hello","limit":5}`), NewMemorySender(nil), 1000); uerr != nil {
		t.Fatalf("schema-valid body denied: %v", uerr)
	}
	tok, req = issue(0x32)
	if _, uerr := cust.UseLease(tok, egress(req, `{"limit":5}`), NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("schema-invalid body accepted: %v", uerr)
	}
	tok, req = issue(0x33)
	if _, uerr := cust.UseLease(tok, egress(req, `{"query":"ok","extra":1}`), NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("additional property accepted: %v", uerr)
	}
	tok, req = issue(0x34)
	if _, uerr := cust.UseLease(tok, egress(req, `not json`), NewMemorySender(nil), 1000); uerr == nil || uerr.Code != ErrCapabilityDenied {
		t.Fatalf("non-json body accepted: %v", uerr)
	}
	// Registration rejects a schema placeholder with nil root.
	badCap := SecretCapability{BodySchema: &CapabilitySchema{}}
	if rerr := cust.RegisterSecretWithCapability(custID(0x63), []byte("bad-schema-secret"), "Authorization", "", []string{"api.example.test"}, badCap, 1000); rerr == nil || rerr.Code != ErrInvalidArgument {
		t.Fatalf("nil-root schema accepted: %v", rerr)
	}
	// Ensure bytes package remains referenced for future body helpers.
	_ = bytes.Equal
}
