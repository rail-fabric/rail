// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SPEC-045 autonomous storage lifecycle: seal a signed retention checkpoint
// before pruning expired/oversized raw receipt artifacts.

const (
	DefaultMaxLocalMB = 250
	DefaultRetainDays = 14
)

type RetentionConfig struct {
	MaxLocalMB int `json:"max_local_mb"`
	RetainDays int `json:"retain_days"`
}

func (c RetentionConfig) Normalized() RetentionConfig {
	if c.MaxLocalMB <= 0 {
		c.MaxLocalMB = DefaultMaxLocalMB
	}
	if c.RetainDays <= 0 {
		c.RetainDays = DefaultRetainDays
	}
	return c
}

type RetentionCheckpoint struct {
	Version     int    `json:"version"`
	Sequence    uint64 `json:"sequence"`
	Root        string `json:"root"`
	SealedAt    int64  `json:"sealed_at_unix"`
	PrunedFiles int    `json:"pruned_files"`
	FreedBytes  int64  `json:"freed_bytes"`
	Signature   string `json:"signature,omitempty"`
}

func RetentionCheckpointSigningBytes(cp *RetentionCheckpoint) []byte {
	return []byte(fmt.Sprintf("RAIL-RETENTION-CHECKPOINT-V1|%d|%s|%d|%d|%d",
		cp.Sequence, cp.Root, cp.SealedAt, cp.PrunedFiles, cp.FreedBytes))
}

func SignRetentionCheckpoint(cp *RetentionCheckpoint, priv ed25519.PrivateKey) *Error {
	if cp == nil || len(priv) != ed25519.PrivateKeySize {
		return errCode(ErrInvalidArgument, "retention checkpoint signer invalid")
	}
	cp.Signature = hex.EncodeToString(ed25519.Sign(priv, RetentionCheckpointSigningBytes(cp)))
	return nil
}

func VerifyRetentionCheckpoint(cp *RetentionCheckpoint, pub ed25519.PublicKey) bool {
	if cp == nil || len(pub) != ed25519.PublicKeySize || len(cp.Signature) != 128 {
		return false
	}
	sig, err := hex.DecodeString(cp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, RetentionCheckpointSigningBytes(cp), sig)
}

func DirSize(path string) (int64, error) {
	var total int64
	err := filepath.WalkDir(path, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		total += fi.Size()
		return nil
	})
	return total, err
}

func latestReceiptRootSeq(receiptsDir string) (string, uint64) {
	raw, err := os.ReadFile(filepath.Join(receiptsDir, "meta.json"))
	if err == nil {
		var meta struct {
			Root     string `json:"root"`
			Sequence uint64 `json:"sequence"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Root != "" {
			return meta.Root, meta.Sequence
		}
	}
	return strings.Repeat("0", 64), 0
}

// CompactReceipts seals a signed checkpoint before pruning expired or
// oversized raw receipt files. It returns (nil, false, nil) when the directory
// is already within limits and has no expired entries.
func CompactReceipts(receiptsDir string, cfg RetentionConfig, signer ed25519.PrivateKey, now time.Time) (*RetentionCheckpoint, bool, *Error) {
	cfg = cfg.Normalized()
	fi, err := os.Stat(receiptsDir)
	if err != nil || !fi.IsDir() {
		return nil, false, nil
	}
	total, _ := DirSize(receiptsDir)
	limit := int64(cfg.MaxLocalMB) * 1024 * 1024
	cutoff := now.Add(-time.Duration(cfg.RetainDays) * 24 * time.Hour)

	type candidate struct {
		path string
		size int64
		mod  time.Time
	}
	protected := map[string]bool{
		"serve.wal": true, "serve-auth.state": true, "receipt.bin": true,
		"entry.bin": true, "log.pub": true, "mldsa.pub": true, "meta.json": true,
	}
	var expired, all []candidate
	_ = filepath.WalkDir(receiptsDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(receiptsDir, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasPrefix(relSlash, "checkpoints/") || strings.Contains(filepath.Base(relSlash), "checkpoint") {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		// Keep top-level latest artifacts, but allow pruning archived copies.
		if !strings.Contains(relSlash, "/") && protected[filepath.Base(relSlash)] {
			return nil
		}
		c := candidate{path: p, size: info.Size(), mod: info.ModTime()}
		all = append(all, c)
		if info.ModTime().Before(cutoff) {
			expired = append(expired, c)
		}
		return nil
	})
	if total <= limit && len(expired) == 0 {
		return nil, false, nil
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].mod.Equal(all[j].mod) {
			return all[i].path < all[j].path
		}
		return all[i].mod.Before(all[j].mod)
	})
	prune := map[string]candidate{}
	for _, c := range expired {
		prune[c.path] = c
	}
	freed := int64(0)
	for _, c := range prune {
		freed += c.size
	}
	remaining := total - freed
	for _, c := range all {
		if remaining <= limit {
			break
		}
		if _, ok := prune[c.path]; ok {
			continue
		}
		prune[c.path] = c
		remaining -= c.size
		freed += c.size
	}
	root, seq := latestReceiptRootSeq(receiptsDir)
	cp := &RetentionCheckpoint{
		Version: 1, Sequence: seq, Root: root, SealedAt: now.Unix(),
		PrunedFiles: len(prune), FreedBytes: freed,
	}
	if len(signer) == ed25519.PrivateKeySize {
		if serr := SignRetentionCheckpoint(cp, signer); serr != nil {
			return nil, false, serr
		}
	}
	cpDir := filepath.Join(receiptsDir, "checkpoints")
	if mkerr := os.MkdirAll(cpDir, 0o700); mkerr != nil {
		return nil, false, errCode("IO_ERROR", "checkpoint directory failed")
	}
	cpName := fmt.Sprintf("checkpoint-%d-%d.json", cp.Sequence, cp.SealedAt)
	raw, _ := json.MarshalIndent(cp, "", "  ")
	raw = append(raw, '\n')
	if werr := os.WriteFile(filepath.Join(cpDir, cpName), raw, 0o600); werr != nil {
		return nil, false, errCode("IO_ERROR", "checkpoint write failed")
	}
	for p := range prune {
		_ = os.Remove(p)
	}
	return cp, true, nil
}

// ReceiptsCheckpointDigest returns the SHA-256 of a checkpoint file for
// audit correlation.
func ReceiptsCheckpointDigest(cp *RetentionCheckpoint) string {
	raw, _ := json.Marshal(cp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
