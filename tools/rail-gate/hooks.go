// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
)

func hookScripts(binPath string) map[string]string {
	exe := filepath.ToSlash(binPath)
	exe = strings.ReplaceAll(exe, "'", `'\''`)
	return map[string]string{
		"pre-commit": "#!/bin/sh\nset -eu\nREPO=$(git rev-parse --show-toplevel)\nexec '" + exe + "' verify-staged --repo \"$REPO\"\n",
		"pre-push":   "#!/bin/sh\nset -eu\nREPO=$(git rev-parse --show-toplevel)\nexec '" + exe + "' verify-push --repo \"$REPO\" --remote \"$1\"\n",
	}
}

func InstallHooks(repoDir string, force bool, binPath string) (Verdict, int) {
	v := newVerdict()
	repo, err := OpenRepo(repoDir)
	if err != nil {
		return rejectVerdict(v, err)
	}
	hooksDir, err := repo.HooksDir()
	if err != nil {
		return rejectVerdict(v, err)
	}
	if binPath == "" {
		binPath, err = os.Executable()
		if err != nil {
			return rejectVerdict(v, gateErr("ENVIRONMENT", "cannot resolve rail-gate executable"))
		}
	}
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return rejectVerdict(v, gateErr("ENVIRONMENT", "cannot resolve rail-gate path"))
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot create hooks directory"))
	}
	scripts := hookScripts(absBin)
	names := []string{"pre-commit", "pre-push"}
	installed := 0
	for _, name := range names {
		path := filepath.Join(hooksDir, name)
		want := []byte(scripts[name])
		if existing, readErr := os.ReadFile(path); readErr == nil {
			if string(existing) == string(want) {
				installed++
				continue
			}
			if !force {
				return rejectVerdict(v, gateErr("HOOK_EXISTS", "existing different hook requires --force: "+name))
			}
		} else if !os.IsNotExist(readErr) {
			return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot read existing hook: "+name))
		}
		tmp := filepath.Join(hooksDir, "."+name+".rail-gate.tmp")
		if err := os.WriteFile(tmp, want, 0o755); err != nil {
			return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot write temporary hook: "+name))
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			_ = os.Remove(tmp)
			return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot chmod temporary hook: "+name))
		}
		if err := os.Rename(tmp, path); err != nil {
			if force {
				_ = os.Remove(path)
				if err2 := os.Rename(tmp, path); err2 != nil {
					_ = os.Remove(tmp)
					return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot install hook: "+name))
				}
			} else {
				_ = os.Remove(tmp)
				return rejectVerdict(v, gateErr("HOOK_INSTALL_FAILED", "cannot install hook: "+name))
			}
		}
		installed++
	}
	v.Code = "HOOKS_INSTALLED"
	v.FilesChecked = installed
	return passVerdict(v)
}
