// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func FuzzWALInspectBytes(f *testing.F) {
	img := fuzzWALImage(64, 2)
	f.Add(img)
	f.Add(img[:len(img)-5])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = parseWALBytes(data, WALMaxPayload)
	})
}

func FuzzEgressGuard(f *testing.F) {
	f.Add("AKIA\nBEGIN PRIVATE KEY", "application/json", "hello", "CANARY")
	f.Add("", "", "", "")
	f.Fuzz(func(t *testing.T, patterns, contentType, body, canary string) {
		rule := PolicyRule{AllowedContentTypes: contentType, DenyBodyPatterns: patterns, MaxRequestBytes: 1024}
		var headers []EgressHeader
		if contentType != "" {
			headers = []EgressHeader{{Name: "content-type", Value: contentType}}
		}
		_ = CheckEgressGuard(&rule, headers, []byte(body), []string{canary}, nil)
		_ = ScrubSecretValues([]byte(body), [][]byte{[]byte(canary)})
	})
}
