// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"

	"rail/core"
)

// runNativeIsolationSelftest creates an ephemeral workspace containing
// rail.secret and .rail/selftest.sentinel, spawns a real isolated probe child
// through the platform kernel isolation mechanism, and verifies the child
// cannot read either path.
func runNativeIsolationSelftest() (bool, string, *core.Error) {
	dir, err := os.MkdirTemp("", "rail-selftest-iso-")
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "selftest temp dir unavailable"}
	}
	defer os.RemoveAll(dir)
	secret := filepath.Join(dir, "rail.secret")
	if werr := os.WriteFile(secret, []byte("rail-selftest-secret-sentinel\n"), 0o600); werr != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "selftest secret write failed"}
	}
	railDir := filepath.Join(dir, ".rail")
	if merr := os.MkdirAll(railDir, 0o700); merr != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "selftest .rail mkdir failed"}
	}
	sentinel := filepath.Join(railDir, "selftest.sentinel")
	if werr := os.WriteFile(sentinel, []byte("rail-selftest-rail-sentinel\n"), 0o600); werr != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "selftest .rail sentinel write failed"}
	}
	return runNativeIsolationProbe(dir, secret, sentinel, true)
}
