// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func FuzzEscrowTicketState(f *testing.F) {
	seed, _ := encodeEscrowTicketState(&escrowTicketState{Version: 1})
	f.Add(seed)
	f.Add([]byte("RAILETK1"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeEscrowTicketState(data)
	})
}

func FuzzWebhookSignatureHeader(f *testing.F) {
	f.Add("v1=0000000000000000000000000000000000000000000000000000000000000000", "1766851200000", []byte("body"))
	f.Add("v1=x, ed25519=y", "1", []byte{})
	f.Fuzz(func(t *testing.T, header, ts string, body []byte) {
		_ = VerifyWebhookSignature([]byte("rail-fuzz-secret-0123456789"), nil, ts, body, header)
	})
}

func FuzzClearingStatementExtension(f *testing.F) {
	f.Add([]byte{0x98, 0x1a})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeClearingStatement(data)
	})
}
