// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

const (
	operatorApprovalKeyEnv      = "RAIL_APPROVAL_KEY"
	operatorApprovalKeyDirName  = ".rail-operator"
	operatorApprovalKeyFileName = "approval.key"
)

// defaultOperatorApprovalKeyPath returns the default operator approval private
// key location outside any workspace .rail directory. RAIL_APPROVAL_KEY
// overrides it; the default is ~/.rail-operator/approval.key (or the user
// config directory when no home directory is available).
func defaultOperatorApprovalKeyPath() string {
	if p := strings.TrimSpace(os.Getenv(operatorApprovalKeyEnv)); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, operatorApprovalKeyDirName, operatorApprovalKeyFileName)
	}
	if cfg, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfg) != "" {
		return filepath.Join(cfg, "rail-operator", operatorApprovalKeyFileName)
	}
	return filepath.Join(".rail-operator", operatorApprovalKeyFileName)
}

func resolveOperatorApprovalKeyPath(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	return defaultOperatorApprovalKeyPath()
}

// loadOperatorApprovalKey loads (or, when create is true, generates and
// persists with 0600/owner-only permissions) the Ed25519 operator approval
// key. Symlinks are rejected.
func loadOperatorApprovalKey(path string, create bool) (ed25519.PrivateKey, ed25519.PublicKey, *core.Error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key path empty")
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key symlink rejected")
		}
		if !fi.Mode().IsRegular() {
			return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key not a regular file")
		}
		data, rerr := readLimited(path, 4096)
		if rerr != nil {
			return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key unreadable")
		}
		seed, derr := hex.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(seed) != ed25519.SeedSize {
			return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key invalid")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return priv, priv.Public().(ed25519.PublicKey), nil
	} else if !os.IsNotExist(err) {
		return nil, nil, errOf("IO_ERROR", "cannot stat operator approval key")
	}
	if !create {
		return nil, nil, errOf(core.ErrApprovalInvalid, "operator approval key not found")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, errOf("IO_ERROR", "cannot create operator approval key directory")
	}
	_, priv, gerr := ed25519.GenerateKey(rand.Reader)
	if gerr != nil {
		return nil, nil, errOf("IO_ERROR", "operator approval key generation failed")
	}
	seed := priv.Seed()
	if werr := writeFileAtomic(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); werr != nil {
		return nil, nil, errOf("IO_ERROR", "cannot write operator approval key")
	}
	_ = os.Chmod(path, 0o600)
	return priv, priv.Public().(ed25519.PublicKey), nil
}

func parseOperatorApprovalPubkey(hexKey string) (ed25519.PublicKey, *core.Error) {
	raw, derr := hex.DecodeString(strings.TrimSpace(hexKey))
	if derr != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errOf(core.ErrApprovalInvalid, "operator_approval_pubkey invalid")
	}
	return ed25519.PublicKey(raw), nil
}

func newWorkspaceID() (string, *core.Error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errOf("IO_ERROR", "workspace id generation failed")
	}
	return hex.EncodeToString(b[:]), nil
}
