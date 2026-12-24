// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"os/exec"

	"rail/core"
)

func applyIsolation(*exec.Cmd) error {
	return &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "namespace isolation requires linux"}
}
