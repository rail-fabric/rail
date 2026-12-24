// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"rail/core"
)

func benchReceiptFixture(b *testing.B) (receiptFile, entryFile, pubHex string) {
	b.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	entry := &core.ReceiptEntry{Sequence: 1, FencingToken: 1, AuthorityEpoch: 1, OutcomeCode: core.OutcomeCommitted}
	entry.ActionDigest[0] = 1
	entry.DecisionDigest[0] = 2
	entry.PolicyHash[0] = 3
	entry.IdempotencyKey[0] = 4
	entryRaw, eerr := core.EncodeReceiptEntryAlloc(entry)
	if eerr != nil {
		b.Fatal(eerr)
	}
	receipt, rerr := core.BuildInclusionReceipt(entryRaw, 1, 0, nil, core.EmitAlg, priv)
	if rerr != nil {
		b.Fatal(rerr)
	}
	dir := b.TempDir()
	receiptFile = filepath.Join(dir, "receipt.bin")
	entryFile = filepath.Join(dir, "entry.bin")
	if err := os.WriteFile(receiptFile, receipt, 0o600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(entryFile, entryRaw, 0o600); err != nil {
		b.Fatal(err)
	}
	return receiptFile, entryFile, hex.EncodeToString(pub)
}

func silenceStdout(b *testing.B) func() {
	b.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		b.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = devnull
	return func() {
		os.Stdout = old
		_ = devnull.Close()
	}
}

func BenchmarkVerifyReceiptCLI(b *testing.B) {
	receiptFile, entryFile, pubHex := benchReceiptFixture(b)
	args := []string{"verify", "receipt", "--receipt", receiptFile, "--entry", entryFile, "--pub", pubHex, "--json"}
	restore := silenceStdout(b)
	defer restore()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := run(args); code != exitOK {
			b.Fatalf("verify receipt exit %d", code)
		}
	}
}

func BenchmarkVerifyEntryCLI(b *testing.B) {
	_, entryFile, _ := benchReceiptFixture(b)
	args := []string{"verify", "entry", "--entry", entryFile, "--json"}
	restore := silenceStdout(b)
	defer restore()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := run(args); code != exitOK {
			b.Fatalf("verify entry exit %d", code)
		}
	}
}
