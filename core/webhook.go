// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SPEC-026 signed outbound webhook helpers.
//
// Signature header grammar:
//
//	Rail-Webhook-Signature: v1=<64 lowercase hex hmac_sha256>[, ed25519=<128 lowercase hex>]
//
// Both signatures cover timestamp + "." + body bytes.
const (
	WebhookHeaderID        = "Rail-Webhook-Id"
	WebhookHeaderTimestamp = "Rail-Webhook-Timestamp"
	WebhookHeaderSignature = "Rail-Webhook-Signature"
	WebhookSignatureV1     = "v1"
	WebhookSignatureEd     = "ed25519"
)

func webhookSigningInput(timestamp string, body []byte) []byte {
	out := make([]byte, 0, len(timestamp)+1+len(body))
	out = append(out, timestamp...)
	out = append(out, '.')
	out = append(out, body...)
	return out
}

// SignWebhookHMAC returns lowercase hex HMAC-SHA256 over timestamp+"."+body.
func SignWebhookHMAC(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(webhookSigningInput(timestamp, body))
	return hex.EncodeToString(mac.Sum(nil))
}

// BuildWebhookSignatureHeader formats the v1 HMAC signature and an optional
// custodian Ed25519 signature over timestamp+"."+body.
func BuildWebhookSignatureHeader(secret []byte, edSigner ed25519.PrivateKey, timestamp string, body []byte) string {
	header := WebhookSignatureV1 + "=" + SignWebhookHMAC(secret, timestamp, body)
	if len(edSigner) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(edSigner, webhookSigningInput(timestamp, body))
		header += ", " + WebhookSignatureEd + "=" + hex.EncodeToString(sig)
	}
	return header
}

// VerifyWebhookSignature verifies a Rail-Webhook-Signature header. When
// secret is non-empty the v1 HMAC must be present and match. When edPub is
// non-nil an ed25519 component must be present and verify.
func VerifyWebhookSignature(secret []byte, edPub ed25519.PublicKey, timestamp string, body []byte, header string) *Error {
	if strings.TrimSpace(timestamp) == "" || len(timestamp) > 32 {
		return errCode(ErrWebhookInvalid, "webhook timestamp")
	}
	for i := 0; i < len(timestamp); i++ {
		if timestamp[i] < '0' || timestamp[i] > '9' {
			return errCode(ErrWebhookInvalid, "webhook timestamp")
		}
	}
	header = strings.TrimSpace(header)
	if header == "" || len(header) > 512 {
		return errCode(ErrWebhookInvalid, "webhook signature header")
	}
	var v1, edSig string
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			return errCode(ErrWebhookInvalid, "webhook signature part")
		}
		k := part[:eq]
		v := part[eq+1:]
		switch k {
		case WebhookSignatureV1:
			if v1 != "" {
				return errCode(ErrWebhookInvalid, "webhook duplicate v1")
			}
			v1 = v
		case WebhookSignatureEd:
			if edSig != "" {
				return errCode(ErrWebhookInvalid, "webhook duplicate ed25519")
			}
			edSig = v
		default:
			return errCode(ErrWebhookInvalid, "webhook unknown signature scheme")
		}
	}
	if len(secret) > 0 {
		if len(v1) != 64 {
			return errCode(ErrWebhookInvalid, "webhook v1 missing")
		}
		want := SignWebhookHMAC(secret, timestamp, body)
		if !hmac.Equal([]byte(strings.ToLower(v1)), []byte(want)) {
			return errCode(ErrWebhookInvalid, "webhook v1 mismatch")
		}
	}
	if edPub != nil {
		if len(edPub) != ed25519.PublicKeySize {
			return errCode(ErrWebhookInvalid, "webhook ed25519 key")
		}
		if len(edSig) != 128 {
			return errCode(ErrWebhookInvalid, "webhook ed25519 missing")
		}
		sig, err := hex.DecodeString(strings.ToLower(edSig))
		if err != nil || len(sig) != ed25519.SignatureSize {
			return errCode(ErrWebhookInvalid, "webhook ed25519 encoding")
		}
		if !ed25519.Verify(edPub, webhookSigningInput(timestamp, body), sig) {
			return errCode(ErrWebhookInvalid, "webhook ed25519 mismatch")
		}
	} else if edSig != "" {
		return errCode(ErrWebhookInvalid, "webhook ed25519 key required")
	}
	if len(secret) == 0 && len(v1) > 0 && len(v1) != 64 {
		return errCode(ErrWebhookInvalid, "webhook v1 encoding")
	}
	if len(secret) == 0 && edPub == nil {
		return errCode(ErrWebhookInvalid, "webhook verification key required")
	}
	return nil
}
