// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoopDetectorCircuitBreaksIdenticalCalls(t *testing.T) {
	d := NewLoopDetector(15, 10*time.Second)
	now := time.Unix(1_800_000_000, 0)
	key := NewLoopKey("POST", "api.example.com", "/v1/charge", []byte(`{"amount":1}`))
	for i := 1; i <= 15; i++ {
		if d.Observe(now.Add(time.Duration(i)*100*time.Millisecond), key) {
			t.Fatalf("tripped at call %d, want >15", i)
		}
	}
	if !d.Observe(now.Add(2*time.Second), key) {
		t.Fatal("16th identical call did not trip LOOP_DETECTED")
	}
	// Different body hash is independent.
	other := NewLoopKey("POST", "api.example.com", "/v1/charge", []byte(`{"amount":2}`))
	if d.Observe(now.Add(2*time.Second), other) {
		t.Fatal("different body hash tripped")
	}
	// Window expiry clears the run.
	future := now.Add(20 * time.Second)
	if d.Observe(future, key) {
		t.Fatal("stale window calls still tripped")
	}
}

func TestBaselineRecordAndBlastRadiusClassifier(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".rail", "baseline.json")
	b, err := RecordBaselineCall(path, "API.Example.com", "GET")
	if err != nil {
		t.Fatal(err)
	}
	if !BaselineHasHost(b, "api.example.com") || !IsReadMethod("HEAD") || IsReadMethod("POST") {
		t.Fatalf("baseline invalid: %+v", b)
	}
	if got := ClassifyBlastRadius(b, "GET", "api.example.com", 0, 1000); got != "ALLOW" {
		t.Fatalf("read classify=%s", got)
	}
	if got := ClassifyBlastRadius(b, "GET", "169.254.169.254", 0, 1000); got != "DENY" {
		t.Fatalf("metadata classify=%s", got)
	}
	if got := ClassifyBlastRadius(b, "DELETE", "api.example.com", 0, 1000); got != "ESCROW_REQUIRED" {
		t.Fatalf("delete classify=%s", got)
	}
	if got := ClassifyBlastRadius(b, "PUT", "api.example.com", 0, 1000); got != "ESCROW_REQUIRED" {
		t.Fatalf("put classify=%s", got)
	}
	if got := ClassifyBlastRadius(b, "POST", "api.example.com", 5000, 1000); got != "ESCROW_REQUIRED" {
		t.Fatalf("over-policy spend classify=%s", got)
	}
	if got := ClassifyBlastRadius(b, "POST", "api.example.com", 10, 1000); got != "ALLOW" {
		t.Fatalf("established host POST classify=%s", got)
	}
	loaded, lerr := LoadBaseline(path)
	if lerr != nil || !BaselineHasHost(loaded, "api.example.com") {
		t.Fatalf("baseline reload: %v %+v", lerr, loaded)
	}
}

func TestCompactReceiptsSealsCheckpointBeforePruning(t *testing.T) {
	dir := t.TempDir()
	receipts := filepath.Join(dir, ".rail", "receipts")
	if err := os.MkdirAll(filepath.Join(receipts, "archive"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(receipts, "archive", "old.bin")
	if err := os.WriteFile(old, make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(old, oldTime, oldTime)
	if err := os.WriteFile(filepath.Join(receipts, "meta.json"), []byte(`{"root":"`+string(make([]byte, 0))+`","sequence":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, gerr := ed25519.GenerateKey(rand.Reader)
	if gerr != nil {
		t.Fatal(gerr)
	}
	cp, compacted, cerr := CompactReceipts(receipts, RetentionConfig{MaxLocalMB: 1, RetainDays: 14}, priv, time.Now())
	if cerr != nil || !compacted || cp == nil {
		t.Fatalf("compact: compacted=%v cp=%+v err=%v", compacted, cp, cerr)
	}
	if cp.PrunedFiles != 1 || cp.FreedBytes < 2<<20 {
		t.Fatalf("unexpected checkpoint counts: %+v", cp)
	}
	if !VerifyRetentionCheckpoint(cp, pub) {
		t.Fatal("checkpoint signature invalid")
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old receipt not pruned: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(receipts, "checkpoints", "*.json"))
	if len(matches) != 1 {
		t.Fatalf("checkpoint file missing: %v", matches)
	}
	// Within limits: no-op.
	if _, again, _ := CompactReceipts(receipts, RetentionConfig{MaxLocalMB: 250, RetainDays: 14}, priv, time.Now()); again {
		t.Fatal("compact was not a no-op within limits")
	}
}
