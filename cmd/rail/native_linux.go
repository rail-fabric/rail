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
	"strconv"
	"strings"
	"syscall"

	"rail/core"
	"rail/core/hostiso"
	"rail/core/localipc"
)

const (
	nativeDenyEnv    = "RAIL_NATIVE_DENY_JSON"
	nativeWriteEnv   = "RAIL_NATIVE_WRITE_JSON"
	nativeRequireEnv = "RAIL_NATIVE_REQUIRE"
)

func nativeIsolationMechanism() string {
	return "linux-namespaces-landlock-seccomp"
}

func landlockABI() (int, error) {
	abi, _, errno := syscall.Syscall(landlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, fmt.Errorf("landlock unavailable: %v", errno)
	}
	return int(abi), nil
}

// nativeIsolationPreflight checks the same kernel primitives used by the
// native isolation helper. When require is true any missing primitive is a
// hard failure; otherwise the caller degrades with a structured warning.
// On Ubuntu 24.04 runners AppArmor restricts unprivileged CLONE_NEWUSER
// (kernel.apparmor_restrict_unprivileged_userns=1), which surfaces here as
// UNSUPPORTED_SUBSTRATE and must degrade cleanly unless --require-i1 is set.
func nativeIsolationPreflight(require bool) (bool, string, *core.Error) {
	unsupported := func(detail string) (bool, string, *core.Error) {
		if require {
			return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: detail}
		}
		return false, detail, nil
	}
	if _, ok := sandboxSyscallTable(); !ok {
		return unsupported("unsupported architecture for native isolation")
	}
	if err := hostiso.SandboxSupported(context.Background()); err != nil {
		return unsupported(err.Detail)
	}
	if _, lerr := landlockABI(); lerr != nil {
		if require {
			return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: lerr.Error()}
		}
		return true, lerr.Error(), nil
	}
	return true, "", nil
}

func nativeIsolationNeedsReadyPipe() bool { return true }

func newNativeIsolatedCommand(ctx context.Context, childArgs, deny, write []string) (*exec.Cmd, *core.Error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "native isolation executable path unavailable"}
	}
	args := append([]string{"__native-isolate-init", "--"}, childArgs...)
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = hostiso.NewSandboxSysProcAttr()
	return cmd, nil
}

func runNativeIsolateInit(args []string) int {
	if len(args) < 2 || args[0] != "--" {
		fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation init requires -- CMD")
		return sandboxSetupExitCode
	}
	childArgs := args[1:]
	if fdStr := os.Getenv("RAIL_NATIVE_READY_FD"); fdStr != "" {
		fd, aerr := strconv.Atoi(fdStr)
		if aerr != nil || fd < 3 {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation setup failed: invalid readiness fd")
			return sandboxSetupExitCode
		}
		ready := os.NewFile(uintptr(fd), "rail-native-ready")
		var b [1]byte
		n, rerr := ready.Read(b[:])
		_ = ready.Close()
		if rerr != nil || n != 1 {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation setup failed: parent readiness pipe closed")
			return sandboxSetupExitCode
		}
	}
	if err := setupNativeAndExec(childArgs); err != nil {
		fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation setup failed: "+sanitizeTerminal(err.Error()))
		return sandboxSetupExitCode
	}
	return sandboxSetupExitCode
}

func decodePathList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

// hidePath overmounts a sensitive path with an empty file or directory inside
// the child's private mount namespace so rail.secret and .rail are never
// reachable from the isolated child.
func hidePath(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	hideBase, err := os.MkdirTemp("", "rail-native-hide-")
	if err != nil {
		return err
	}
	var src string
	if fi.IsDir() {
		src = filepath.Join(hideBase, "empty-dir")
		if err := os.Mkdir(src, 0o700); err != nil {
			return err
		}
	} else {
		src = filepath.Join(hideBase, "empty-file")
		if err := os.WriteFile(src, nil, 0o600); err != nil {
			return err
		}
	}
	if err := syscall.Mount(src, path, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("hide %s: %w", path, err)
	}
	return nil
}

func setupNativeAndExec(childArgs []string) error {
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	denyPaths := decodePathList(os.Getenv(nativeDenyEnv))
	for _, p := range denyPaths {
		if p == "" {
			continue
		}
		if err := hidePath(p); err != nil {
			return err
		}
	}
	require := os.Getenv(nativeRequireEnv) == "1"
	writePaths := decodePathList(os.Getenv(nativeWriteEnv))
	if err := applyLandlock(writePaths); err != nil {
		if require {
			return err
		}
		fmt.Fprintln(os.Stderr, "WARNING: I1_NATIVE_DEGRADED: landlock unavailable: "+sanitizeTerminal(err.Error()))
	}
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		if strings.HasPrefix(k, "RAIL_NATIVE_") || strings.HasPrefix(k, "RAIL_SANDBOX_") || k == "RAIL_ATTEST_KEY_FILE" {
			continue
		}
		env = append(env, kv)
	}
	bin := childArgs[0]
	if !strings.Contains(bin, "/") {
		resolved, lerr := exec.LookPath(bin)
		if lerr != nil {
			return fmt.Errorf("command not found in isolation: %s", bin)
		}
		bin = resolved
	}
	if err := installSandboxSeccomp(); err != nil {
		return err
	}
	return syscall.Exec(bin, childArgs, env)
}

func nativeEnvExtras(deny, write []string, require bool) map[string]string {
	d, _ := json.Marshal(deny)
	w, _ := json.Marshal(write)
	req := "0"
	if require {
		req = "1"
	}
	return map[string]string{
		nativeDenyEnv:    string(d),
		nativeWriteEnv:   string(w),
		nativeRequireEnv: req,
	}
}

func platformNativeSpecialStart() bool { return false }

func platformNativeRun(ctx context.Context, cmd *exec.Cmd, baseDir, secretPath, sockPath, workingDir string,
	childArgs []string, requireI1 bool, beforeRun func(string),
	setupServices func() (*core.Custodian, *localipc.Server, int)) (bool, int, error) {
	return false, exitOK, nil
}
