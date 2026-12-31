// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"rail/core"
	"rail/core/hostiso"
)

func runNativeIsolationProbe(workspace, secret, sentinel string, require bool) (bool, string, *core.Error) {
	if diag := hostiso.SandboxDiagnose(context.Background()); !diag.Supported {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native isolation unavailable: " + diag.Detail}
	}
	exe, err := os.Executable()
	if err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "probe executable unavailable"}
	}
	deny, _ := json.Marshal([]string{secret, filepath.Join(workspace, ".rail")})
	write, _ := json.Marshal([]string{workspace, os.TempDir()})
	cmd := exec.Command(exe, "__native-isolate-init", "--", exe, "__isolation-probe", secret, sentinel)
	cmd.SysProcAttr = hostiso.NewSandboxSysProcAttr()
	cmd.Env = append(os.Environ(),
		nativeDenyEnv+"="+string(deny),
		nativeWriteEnv+"="+string(write),
		nativeRequireEnv+"=1")
	out, runErr := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if runErr != nil {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native isolation probe failed: " + sanitizeTerminal(runErr.Error())}
	}
	if !strings.Contains(text, "ISOLATION_PROBE_DENIED_OK") {
		return false, text, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: fmt.Sprintf("native isolation probe unexpected output: %s", sanitizeTerminal(text))}
	}
	return true, "linux namespaces + landlock + seccomp denied rail.secret and .rail", nil
}
