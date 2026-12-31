// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	landlockCreateRuleset = 444
	landlockAddRule       = 445
	landlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1
	landlockRulePathBeneath      = 1

	llExecute    uint64 = 1 << 0
	llWriteFile  uint64 = 1 << 1
	llReadFile   uint64 = 1 << 2
	llReadDir    uint64 = 1 << 3
	llRemoveDir  uint64 = 1 << 4
	llRemoveFile uint64 = 1 << 5
	llMakeChar   uint64 = 1 << 6
	llMakeDir    uint64 = 1 << 7
	llMakeReg    uint64 = 1 << 8
	llMakeSock   uint64 = 1 << 9
	llMakeFifo   uint64 = 1 << 10
	llMakeBlock  uint64 = 1 << 11
	llMakeSym    uint64 = 1 << 12
	llRefer      uint64 = 1 << 13
	llTruncate   uint64 = 1 << 14

	oPathLinux = 0x200000
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
	Reserved      uint32
}

// applyLandlock installs a Landlock filesystem allow-list: read/execute is
// broadly allowed (rail.secret and .rail are hidden by mount overmounts), while
// writes/creates/removes are restricted to temp, workspace, and socket paths.
// It returns an error when Landlock is unavailable so the caller can decide
// between fail-closed (--require-i1) and degraded mode.
func applyLandlock(writePaths []string) error {
	abi, _, errno := syscall.Syscall(landlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return fmt.Errorf("landlock unavailable: %v", errno)
	}
	handled := uint64(1<<13) - 1 // ABI 1 filesystem rights
	if abi >= 2 {
		handled |= llRefer
	}
	if abi >= 3 {
		handled |= llTruncate
	}
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	rulesetFD, _, errno := syscall.Syscall(landlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock create ruleset: %v", errno)
	}
	defer syscall.Close(int(rulesetFD))

	addRule := func(path string, allowed uint64) error {
		if path == "" {
			return nil
		}
		fd, err := syscall.Open(path, oPathLinux|syscall.O_CLOEXEC, 0)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("landlock open %s: %w", path, err)
		}
		defer syscall.Close(fd)
		rule := landlockPathBeneathAttr{
			AllowedAccess: allowed & handled,
			ParentFD:      int32(fd),
		}
		_, _, rerrno := syscall.Syscall6(landlockAddRule, rulesetFD,
			landlockRulePathBeneath, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if rerrno != 0 {
			return fmt.Errorf("landlock add rule %s: %v", path, rerrno)
		}
		return nil
	}

	readExec := llExecute | llReadFile | llReadDir
	full := readExec | llWriteFile | llRemoveDir | llRemoveFile |
		llMakeDir | llMakeReg | llMakeSock | llMakeFifo | llMakeSym | llRefer | llTruncate

	if err := addRule("/", readExec); err != nil {
		return err
	}
	if err := addRule("/proc", readExec); err != nil {
		return err
	}
	if err := addRule("/dev", llReadFile|llReadDir|llWriteFile); err != nil {
		return err
	}
	writeRoots := []string{"/tmp", "/var/tmp", "/dev/shm", "/workspace"}
	writeRoots = append(writeRoots, writePaths...)
	seen := map[string]bool{}
	for _, p := range writeRoots {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if err := addRule(p, full); err != nil {
			return err
		}
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock no_new_privs: %v", errno)
	}
	if _, _, errno := syscall.Syscall(landlockRestrictSelf, rulesetFD, 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict_self: %v", errno)
	}
	return nil
}
