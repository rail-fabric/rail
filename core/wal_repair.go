// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
)

// WALRepairReport describes an automated mid-log corruption repair
// (SPEC-007 §3.8). The valid prefix is preserved, the corrupt suffix is
// quarantined, and the digest binds what was removed for forensics.
type WALRepairReport struct {
	Repaired       bool
	ValidEntries   uint64
	ValidBytes     int64
	RemovedBytes   int64
	TornTailBytes  int64
	CorruptOffset  int64
	QuarantinePath string
	QuarantineSHA  [32]byte
	QuarantineLen  int64
}

// RepairWAL scans path, preserves the longest valid hash-chained prefix,
// quarantines the corrupt suffix to quarantinePath (when non-empty), and
// truncates the WAL to the valid prefix. It is idempotent on a clean WAL.
func RepairWAL(path, quarantinePath string) (WALRepairReport, *Error) {
	var rep WALRepairReport
	if path == "" {
		return rep, errCode(ErrInvalidArgument, "wal path required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return rep, errCode(ErrWALIOError, "wal read failed")
	}
	_, parsed, perr := parseWALBytes(data, WALMaxPayload)
	validBytes := parsed.ValidBytes
	if perr == nil && parsed.TornTailBytes == 0 {
		rep.ValidEntries = parsed.Entries
		rep.ValidBytes = int64(len(data))
		return rep, nil
	}
	if validBytes < 0 || validBytes > int64(len(data)) {
		return rep, errCode(ErrWALCorrupt, "wal repair offset")
	}
	return repairWALData(path, data, quarantinePath, validBytes, parsed)
}

func repairWALBytes(path string, data []byte, quarantinePath string, _ int) *Error {
	_, parsed, perr := parseWALBytes(data, WALMaxPayload)
	validBytes := parsed.ValidBytes
	if perr == nil && parsed.TornTailBytes == 0 {
		return nil
	}
	if validBytes < 0 || validBytes > int64(len(data)) {
		return errCode(ErrWALCorrupt, "wal repair offset")
	}
	_, rerr := repairWALData(path, data, quarantinePath, validBytes, parsed)
	return rerr
}

func repairWALData(path string, data []byte, quarantinePath string, validBytes int64, parsed RecoveryReport) (WALRepairReport, *Error) {
	var rep WALRepairReport
	suffix := data[validBytes:]
	rep.ValidEntries = parsed.Entries
	rep.ValidBytes = validBytes
	rep.RemovedBytes = int64(len(suffix))
	rep.TornTailBytes = parsed.TornTailBytes
	rep.CorruptOffset = parsed.CorruptOffset
	if len(suffix) > 0 && quarantinePath != "" {
		f, err := os.OpenFile(quarantinePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return rep, errCode(ErrWALIOError, "quarantine open failed")
		}
		if _, werr := f.Write(suffix); werr != nil {
			f.Close()
			return rep, errCode(ErrWALIOError, "quarantine write failed")
		}
		if serr := f.Sync(); serr != nil {
			f.Close()
			return rep, errCode(ErrWALIOError, "quarantine sync failed")
		}
		if cerr := f.Close(); cerr != nil {
			return rep, errCode(ErrWALIOError, "quarantine close failed")
		}
		rep.QuarantinePath = quarantinePath
		rep.QuarantineSHA = sha256.Sum256(suffix)
		rep.QuarantineLen = int64(len(suffix))
	} else if len(suffix) > 0 {
		rep.QuarantineSHA = sha256.Sum256(suffix)
		rep.QuarantineLen = int64(len(suffix))
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return rep, errCode(ErrWALIOError, "wal open for repair failed")
	}
	defer f.Close()
	if err := f.Truncate(validBytes); err != nil {
		return rep, errCode(ErrWALIOError, "wal repair truncate failed")
	}
	if err := f.Sync(); err != nil {
		return rep, errCode(ErrWALIOError, "wal repair sync failed")
	}
	// Best-effort directory fsync so the truncation is durable on POSIX
	// filesystems; Windows does not support opening directories for sync.
	if dir, derr := os.Open(filepath.Dir(path)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	rep.Repaired = true
	return rep, nil
}

// WALRepairDigest returns a stable hex digest of the quarantined suffix.
func (r WALRepairReport) WALRepairDigest() string {
	return hex.EncodeToString(r.QuarantineSHA[:])
}
