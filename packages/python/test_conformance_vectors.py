# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
"""Cross-language conformance checks for shared golden vectors (phase1-phase4)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import unittest

VECTORS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "specs", "vectors"))


def load(name: str):
    with open(os.path.join(VECTORS, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def check_guard(rule: dict, content_type: str, body: str, canaries):
    limit = rule.get("max_request_bytes", 0)
    if limit and len(body.encode("utf-8")) > limit:
        return "max_request_bytes"
    allowed = rule.get("allowed_content_types", "")
    if allowed:
        ct = content_type.split(";")[0].strip().lower()
        types = [t.strip().lower() for t in allowed.split(",")]
        if not ct or ct not in types:
            return "allowed_content_types"
    patterns = rule.get("deny_body_patterns", "")
    if patterns:
        for pat in patterns.split("\n"):
            if pat and pat in body:
                return "deny_body_patterns"
    for token in canaries:
        if token and token in body:
            return "canary_token"
    return None


def scrub(values, text: str) -> str:
    out = text
    for val in values:
        if val:
            out = out.replace(val, "[REDACTED]")
    return out


class ConformanceVectorsTest(unittest.TestCase):
    def test_phase1_envelope_vector(self):
        vec = load("phase1.json")["envelope"]
        raw = bytes.fromhex(vec["hex"])
        self.assertEqual(hashlib.sha256(b"RAIL-ACTION-V1" + raw).hexdigest(), vec["action_digest"])
        self.assertEqual(hashlib.sha256(vec["payload"].encode("utf-8")).hexdigest(), vec["request_digest"])
        self.assertEqual(len(raw), 150)
        self.assertIn(vec["payload"].encode("utf-8"), raw)

    def test_phase2_vector_schema(self):
        vec = load("phase2.json")
        for key in ("current_log_public_key", "previous_log_public_key", "revoked_key_id"):
            self.assertEqual(len(vec[key]), 64)
            int(vec[key], 16)
        eq = vec["equivocation"]
        for key in ("log_public_key",):
            self.assertEqual(len(eq[key]), 64)
            int(eq[key], 16)
        for pk in eq["witness_public_keys"]:
            self.assertEqual(len(pk), 64)
            int(pk, 16)
        for key in ("trust_bundle_expired", "trust_bundle_revoked", "trust_bundle_rotation"):
            bundle = json.loads(vec[key])
            self.assertEqual(bundle["version"], 1)
            self.assertEqual(len(bundle["signature"]), 128)
        self.assertIn("revoked_key_ids", json.loads(vec["trust_bundle_revoked"]))
        self.assertEqual(len(eq["witness_public_keys"]), 2)

    def test_phase3_webhook_hmac_vector(self):
        w = load("phase3.json")["webhook"]
        secret = bytes.fromhex(w["secret_hex"])
        msg = (w["timestamp"] + "." + w["body"]).encode("utf-8")
        mac = hmac.new(secret, msg, hashlib.sha256).hexdigest()
        self.assertEqual(mac, w["hmac_hex"])
        self.assertEqual(w["header_v1"], "v1=" + mac)
        self.assertIn("ed25519=", w["header_v1_ed25519"])
        tampered = hmac.new(secret, (w["timestamp"] + "." + w["tampered_body"]).encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertNotEqual(tampered, w["hmac_hex"])
        self.assertFalse(w["unknown_scheme_header"].startswith("v1="))

    def test_phase4_egress_guard_and_scrub(self):
        vec = load("phase4.json")
        for tc in vec["egress_guard"]:
            got = check_guard(tc["rule"], tc["content_type"], tc["body"], tc.get("canary_tokens", []))
            self.assertEqual(got is not None, tc["expect"]["blocked"], tc["name"])
            if tc["expect"].get("detail"):
                self.assertEqual(got, tc["expect"]["detail"], tc["name"])
        for tc in vec["scrub"]:
            self.assertEqual(scrub(tc["values"], tc["input"]), tc["output"], tc["name"])


if __name__ == "__main__":
    unittest.main()
