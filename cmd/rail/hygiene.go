// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

// rejectSymlink fails closed when path exists as a symbolic link. Rail never
// follows symlinks for rail.secret, .rail/, or key material (SPEC-042 R3).
func rejectSymlink(path, label string) *core.Error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errOf(core.ErrInvalidArgument, "symlink rejected: "+label)
	}
	return nil
}

// validateWorkspaceHygiene rejects symlinked secret files and .rail state
// directories before any workspace state or secret is read.
func validateWorkspaceHygiene(baseDir string, cfg *workspaceConfig) *core.Error {
	if cfg == nil {
		return nil
	}
	if err := rejectSymlink(filepath.Join(baseDir, ".rail"), ".rail directory"); err != nil {
		return err
	}
	if cfg.SecretFile != "" {
		if err := rejectSymlink(resolvePath(baseDir, cfg.SecretFile), "rail.secret"); err != nil {
			return err
		}
	}
	for _, p := range []string{cfg.ApproverKeyFile, cfg.AttestKeyFile, cfg.ServeTLSKeyFile, cfg.WebhookSecretFile, cfg.WebhookSigningKeyFile} {
		if p == "" {
			continue
		}
		full := resolvePath(baseDir, p)
		if strings.HasPrefix(filepath.Clean(p), "."+string(filepath.Separator)+"rail") || strings.Contains(filepath.ToSlash(p), ".rail/") {
			if err := rejectSymlink(filepath.Join(baseDir, ".rail"), ".rail directory"); err != nil {
				return err
			}
		}
		if err := rejectSymlink(full, "key file"); err != nil {
			return err
		}
	}
	return nil
}
