// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"rail/core"
	"rail/core/localipc"
)

const (
	procThreadAttributeSecurityCapabilities = 0x00020009
	appContainerAlreadyExistsHR             = 0x800700b7
)

type windowsSecurityCapabilities struct {
	Sid             *windows.SID
	Capabilities    uintptr
	CapabilityCount uint32
	Reserved        uint32
}

type nativeExitError struct {
	code int
}

func (e *nativeExitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }
func (e *nativeExitError) ExitCode() int { return e.code }

var (
	userenvDLL                      = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile   = userenvDLL.NewProc("CreateAppContainerProfile")
	procDeriveAppContainerSidByName = userenvDLL.NewProc("DeriveAppContainerSidFromAppContainerName")
)

func nativeIsolationMechanism() string { return "windows-appcontainer-job" }

func nativeIsolationNeedsReadyPipe() bool { return false }

func nativeEnvExtras(deny, write []string, require bool) map[string]string { return nil }

var (
	appContainerProbeOnce sync.Once
	appContainerProbeErr  error
)

// copyProbeExecutable copies the current executable into a small temporary
// directory so AppContainer ACL grants apply only to the probe image and its
// directory instead of a large repository/build directory.
func copyProbeExecutable(src string) (string, string, error) {
	dir, err := os.MkdirTemp("", "rail-ac-probe-")
	if err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	dst := filepath.Join(dir, "rail-probe.exe")
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return dir, dst, nil
}

// isolationProbeCommand builds the command (and helper env for Go test
// binaries) used to run the self-test probe child under Windows isolation.
func isolationProbeCommand(exe string, extraEnv []string) *exec.Cmd {
	base := strings.ToLower(filepath.Base(exe))
	if strings.Contains(base, ".test") {
		cmd := exec.Command(exe, "-test.run=^TestIsolationProbeChildHelper$")
		cmd.Env = append(os.Environ(), "RAIL_ISOLATION_PROBE=1")
		cmd.Env = append(cmd.Env, extraEnv...)
		return cmd
	}
	secret, sentinel := "", ""
	for _, kv := range extraEnv {
		if strings.HasPrefix(kv, "RAIL_ISOLATION_PROBE_SECRET=") {
			secret = strings.TrimPrefix(kv, "RAIL_ISOLATION_PROBE_SECRET=")
		}
		if strings.HasPrefix(kv, "RAIL_ISOLATION_PROBE_SENTINEL=") {
			sentinel = strings.TrimPrefix(kv, "RAIL_ISOLATION_PROBE_SENTINEL=")
		}
	}
	cmd := exec.Command(exe, "__isolation-probe", secret, sentinel)
	cmd.Env = append(os.Environ(), extraEnv...)
	return cmd
}

func isolationNoopCommand(exe string) *exec.Cmd {
	base := strings.ToLower(filepath.Base(exe))
	if strings.Contains(base, ".test") {
		cmd := exec.Command(exe, "-test.run=^TestIsolationProbeNoopHelper$")
		cmd.Env = append(os.Environ(), "RAIL_ISOLATION_NOOP=1")
		return cmd
	}
	return exec.Command(exe, "version")
}

// windowsAppContainerProbe verifies that an AppContainer child can actually
// start and exit 0 on this host before Rail relies on AppContainer isolation.
// It uses the rail binary itself as the probe image and grants the AppContainer
// SID plus ALL APPLICATION PACKAGES read+execute on the resolved executable and
// its directory, matching the workload launch ACL contract.
func windowsAppContainerProbe() error {
	appContainerProbeOnce.Do(func() {
		origExe, exeErr := os.Executable()
		if exeErr != nil || origExe == "" {
			appContainerProbeErr = fmt.Errorf("AppContainer probe executable unavailable")
			return
		}
		probeDir, probeExe, copyErr := copyProbeExecutable(origExe)
		if copyErr != nil {
			appContainerProbeErr = fmt.Errorf("AppContainer probe copy: %w", copyErr)
			return
		}
		defer os.RemoveAll(probeDir)
		sid, cerr := deriveOrCreateAppContainer("rail.iso.probe")
		if cerr != nil {
			appContainerProbeErr = fmt.Errorf("%s", cerr.Detail)
			return
		}
		if aclErr := grantIsolationAccess(sid, "", "", probeExe, probeDir, ""); aclErr != nil {
			appContainerProbeErr = fmt.Errorf("AppContainer probe acl: %s", aclErr.Detail)
			return
		}
		job, jerr := windows.CreateJobObject(nil, nil)
		if jerr != nil {
			appContainerProbeErr = fmt.Errorf("CreateJobObject: %w", jerr)
			return
		}
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, serr := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); serr != nil {
			_ = windows.CloseHandle(job)
			appContainerProbeErr = fmt.Errorf("SetInformationJobObject: %w", serr)
			return
		}
		plan := &windowsIsolationPlan{profileName: "rail.iso.probe", sid: sid, sidString: sid.String(), job: job}
		defer plan.close()
		cmd := isolationNoopCommand(probeExe)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		wait, cleanup, startErr := plan.start(cmd)
		if startErr != nil {
			if cleanup != nil {
				cleanup()
			}
			appContainerProbeErr = fmt.Errorf("AppContainer probe start: %w", startErr)
			return
		}
		err := wait()
		if cleanup != nil {
			cleanup()
		}
		if err != nil {
			appContainerProbeErr = fmt.Errorf("AppContainer probe failed: %w", err)
		}
	})
	return appContainerProbeErr
}

func nativeIsolationPreflight(require bool) (bool, string, *core.Error) {
	if err := windowsAppContainerProbe(); err != nil {
		return false, "", &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: err.Error()}
	}
	return true, "", nil
}

func newNativeIsolatedCommand(ctx context.Context, childArgs, deny, write []string) (*exec.Cmd, *core.Error) {
	// Windows isolation is applied at process start via windowsIsolationPlan.
	return exec.CommandContext(ctx, childArgs[0], childArgs[1:]...), nil
}

func runNativeIsolateInit(args []string) int {
	fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native isolation init is not used on windows")
	return sandboxSetupExitCode
}

// windowsIsolationPlan holds the AppContainer profile, its SID, and the job
// object used to launch one child workload under kernel-enforced isolation.
type windowsIsolationPlan struct {
	profileName string
	sid         *windows.SID
	sidString   string
	job         windows.Handle
}

func deriveOrCreateAppContainer(profileName string) (*windows.SID, *core.Error) {
	namePtr, _ := windows.UTF16PtrFromString(profileName)
	dispPtr, _ := windows.UTF16PtrFromString("Rail workload isolation")
	descPtr, _ := windows.UTF16PtrFromString("Rail AppContainer isolation profile")
	var sid *windows.SID
	hr, _, _ := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(dispPtr)),
		uintptr(unsafe.Pointer(descPtr)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if hr == 0 && sid != nil {
		return sid, nil
	}
	if uint32(hr) != appContainerAlreadyExistsHR {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate,
			Detail: fmt.Sprintf("CreateAppContainerProfile failed: hr=0x%x", hr)}
	}
	r1, _, _ := procDeriveAppContainerSidByName.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&sid)))
	if r1 != 0 || sid == nil {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate,
			Detail: fmt.Sprintf("DeriveAppContainerSidFromAppContainerName failed: hr=0x%x", r1)}
	}
	return sid, nil
}

func addExplicitAce(path string, sid *windows.SID, mode windows.ACCESS_MODE, mask windows.ACCESS_MASK, inheritance uint32) error {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	pinner.Pin(sid)
	defer pinner.Unpin()
	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        mode,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}
	acl, err := windows.ACLFromEntries(entries, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// grantIsolationAccess applies the Windows AppContainer ACL contract for one
// launch: read+execute for the AppContainer SID and ALL APPLICATION PACKAGES on
// the resolved child executable, read+execute/write on the working/workspace
// directories (excluding rail.secret and .rail/), and explicit deny ACEs on
// rail.secret and .rail/ so the container can never read them.
func grantIsolationAccess(sid *windows.SID, baseDir, secretPath, exePath, workDir, sockDir string) *core.Error {
	rxMask := windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE)
	rwMask := windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE)
	inherit := uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	sids := []*windows.SID{sid}
	if allPkg, serr := windows.StringToSid("S-1-15-2-1"); serr == nil && allPkg != nil {
		sids = append(sids, allPkg)
	}
	grant := func(path string, mask windows.ACCESS_MASK, inheritance uint32) *core.Error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		for _, s := range sids {
			if err := addExplicitAce(path, s, windows.GRANT_ACCESS, mask, inheritance); err != nil {
				return &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "appcontainer grant acl " + path + ": " + err.Error()}
			}
		}
		return nil
	}
	deny := func(path string) *core.Error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		for _, s := range sids {
			if err := addExplicitAce(path, s, windows.DENY_ACCESS, rwMask, inherit); err != nil {
				return &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "appcontainer deny acl " + path + ": " + err.Error()}
			}
		}
		return nil
	}
	// Explicitly allow the resolved child executable path (read+execute only)
	// and its directory for DLL/sibling resolution.
	if exePath != "" {
		if err := grant(exePath, rxMask, uint32(windows.NO_INHERITANCE)); err != nil {
			return err
		}
		if err := grant(filepath.Dir(exePath), rxMask, uint32(windows.NO_INHERITANCE)); err != nil {
			return err
		}
	}
	if workDir != "" {
		if err := grant(workDir, rxMask, uint32(windows.NO_INHERITANCE)); err != nil {
			return err
		}
	}
	if sockDir != "" {
		if err := grant(sockDir, rwMask, inherit); err != nil {
			return err
		}
	}
	if baseDir != "" {
		if err := grant(baseDir, rwMask, inherit); err != nil {
			return err
		}
	}
	// Deny rail.secret and .rail/ for both SIDs after the workspace grant.
	for _, p := range []string{secretPath, filepath.Join(baseDir, ".rail")} {
		if baseDir == "" && p == string(filepath.Separator)+".rail" {
			continue
		}
		if err := deny(p); err != nil {
			return err
		}
	}
	return nil
}

// prepareWindowsIsolation creates (or reuses) a per-workspace AppContainer
// profile, applies the ACL contract for executable/working directory, denies
// rail.secret and .rail/, and creates a kill-on-close Job Object.
func prepareWindowsIsolation(baseDir, secretPath, exePath, workDir, sockDir string) (*windowsIsolationPlan, *core.Error) {
	sum := sha256.Sum256([]byte(filepath.Clean(baseDir)))
	profileName := "rail.iso." + hex.EncodeToString(sum[:8])
	sid, cerr := deriveOrCreateAppContainer(profileName)
	if cerr != nil {
		return nil, cerr
	}
	if aclErr := grantIsolationAccess(sid, baseDir, secretPath, exePath, workDir, sockDir); aclErr != nil {
		return nil, aclErr
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "CreateJobObject: " + err.Error()}
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return nil, &core.Error{Code: core.ErrUnsupportedSubstrate, Detail: "SetInformationJobObject: " + err.Error()}
	}
	return &windowsIsolationPlan{
		profileName: profileName, sid: sid, sidString: sid.String(), job: job,
	}, nil
}

func (p *windowsIsolationPlan) close() {
	if p != nil && p.job != 0 {
		_ = windows.CloseHandle(p.job)
		p.job = 0
	}
}

func makeWindowsEnvBlock(env []string) *uint16 {
	cp := append([]string(nil), env...)
	sort.SliceStable(cp, func(i, j int) bool {
		return strings.ToLower(cp[i]) < strings.ToLower(cp[j])
	})
	joined := strings.Join(cp, "\x00") + "\x00\x00"
	u := utf16.Encode([]rune(joined))
	return &u[0]
}

func makeInheritablePipe() (windows.Handle, windows.Handle, error) {
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, &sa, 0); err != nil {
		return 0, 0, err
	}
	return r, w, nil
}

// start launches cmd under the AppContainer SID with only the standard handles
// inherited and assigns it to the kill-on-close job object.
func (p *windowsIsolationPlan) start(cmd *exec.Cmd) (func() error, func(), error) {
	exePath := cmd.Path
	if exePath == "" {
		return nil, nil, fmt.Errorf("missing executable path")
	}
	cmdline := windows.ComposeCommandLine(cmd.Args)
	cmdlinePtr, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return nil, nil, err
	}
	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, nil, err
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	envPtr := makeWindowsEnvBlock(env)
	var cwdPtr *uint16
	if cmd.Dir != "" {
		cwdPtr, _ = windows.UTF16PtrFromString(cmd.Dir)
	}
	rIn, wIn, err := makeInheritablePipe()
	if err != nil {
		return nil, nil, err
	}
	rOut, wOut, err := makeInheritablePipe()
	if err != nil {
		_ = windows.CloseHandle(rIn)
		_ = windows.CloseHandle(wIn)
		return nil, nil, err
	}
	rErr, wErr, err := makeInheritablePipe()
	if err != nil {
		_ = windows.CloseHandle(rIn)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		_ = windows.CloseHandle(wOut)
		return nil, nil, err
	}
	closeAll := func() {
		for _, h := range []windows.Handle{rIn, wIn, rOut, wOut, rErr, wErr} {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
		}
	}
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("attrlist: %w", err)
	}
	defer al.Delete()
	sc := windowsSecurityCapabilities{Sid: p.sid}
	if err := al.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&sc), unsafe.Sizeof(sc)); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("attr security: %w", err)
	}
	inheritHandles := []windows.Handle{rIn, wOut, wErr}
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&inheritHandles[0]), uintptr(len(inheritHandles))*unsafe.Sizeof(inheritHandles[0])); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("attr handles: %w", err)
	}
	si := &windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Cb:        uint32(unsafe.Sizeof(windows.StartupInfoEx{})),
			Flags:     windows.STARTF_USESTDHANDLES,
			StdInput:  rIn,
			StdOutput: wOut,
			StdErr:    wErr,
		},
		ProcThreadAttributeList: al.List(),
	}
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcess(exePtr, cmdlinePtr, nil, nil, true, flags, envPtr, cwdPtr, &si.StartupInfo, &pi); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("CreateProcess(%s, %s): %w", exePath, cmdline, err)
	}
	runtime.KeepAlive(inheritHandles)
	runtime.KeepAlive(envPtr)
	if err := windows.AssignProcessToJobObject(p.job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		closeAll()
		return nil, nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		closeAll()
		return nil, nil, fmt.Errorf("ResumeThread: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	// Close child ends in the parent.
	_ = windows.CloseHandle(rIn)
	_ = windows.CloseHandle(wOut)
	_ = windows.CloseHandle(wErr)
	rIn, wOut, wErr = 0, 0, 0
	stdinFile := os.NewFile(uintptr(wIn), "rail-isolated-stdin")
	stdoutFile := os.NewFile(uintptr(rOut), "rail-isolated-stdout")
	stderrFile := os.NewFile(uintptr(rErr), "rail-isolated-stderr")
	wIn, rOut, rErr = 0, 0, 0
	var wg sync.WaitGroup
	if cmd.Stdout != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(cmd.Stdout, stdoutFile)
		}()
	}
	if cmd.Stderr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(cmd.Stderr, stderrFile)
		}()
	}
	if cmd.Stdin != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(stdinFile, cmd.Stdin)
			_ = stdinFile.Close()
		}()
	} else {
		_ = stdinFile.Close()
	}
	wait := func() error {
		_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		_ = windows.CloseHandle(pi.Process)
		wg.Wait()
		_ = stdoutFile.Close()
		_ = stderrFile.Close()
		if code != 0 {
			return &nativeExitError{code: int(code)}
		}
		return nil
	}
	cleanup := func() {
		closeAll()
		p.close()
	}
	return wait, cleanup, nil
}

// windowsStartIsolated launches cmd under the prepared AppContainer plan.
// If the plan is nil it falls back to cmd.Start()/cmd.Wait().
func windowsStartIsolated(plan *windowsIsolationPlan, cmd *exec.Cmd) (func() error, func(), error) {
	if plan == nil {
		if err := cmd.Start(); err != nil {
			return nil, nil, err
		}
		return cmd.Wait, func() {}, nil
	}
	return plan.start(cmd)
}

func platformNativeSpecialStart() bool { return true }

// platformNativeRun starts the child under AppContainer + Job Object, runs the
// custodian setup and beforeRun callback, and waits for completion. It falls
// back to a normal unisolated launch when AppContainer setup fails and
// requireI1 is false.
func platformNativeRun(ctx context.Context, cmd *exec.Cmd, baseDir, secretPath, sockPath, workingDir string,
	childArgs []string, requireI1 bool, beforeRun func(string),
	setupServices func() (*core.Custodian, *localipc.Server, int)) (bool, int, error) {
	cust, ipcServer, code := setupServices()
	if code != exitOK {
		return true, code, nil
	}
	plan, perr := prepareWindowsIsolation(baseDir, secretPath, cmd.Path, cmd.Dir, filepath.Dir(sockPath))
	if perr != nil {
		if requireI1 {
			fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
			return true, exitVerify, nil
		}
		printNativeIsolationWarning(perr.Detail)
		plan = nil
	}
	wait, cleanup, serr := windowsStartIsolated(plan, cmd)
	if serr != nil {
		if cleanup != nil {
			cleanup()
		}
		if requireI1 {
			fmt.Fprintln(os.Stderr, core.ErrUnsupportedSubstrate+": native kernel isolation launch failed: "+sanitizeTerminal(serr.Error()))
			return true, exitVerify, nil
		}
		printNativeIsolationWarning(serr.Error())
		fb := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
		fb.Env = cmd.Env
		fb.Stdin = cmd.Stdin
		fb.Stdout = cmd.Stdout
		fb.Stderr = cmd.Stderr
		if workingDir != "" {
			fb.Dir = workingDir
		}
		if beforeRun != nil {
			beforeRun(sockPath)
		}
		err := fb.Run()
		_ = cust
		_ = ipcServer
		return true, exitOK, err
	}
	if beforeRun != nil {
		beforeRun(sockPath)
	}
	err := wait()
	if cleanup != nil {
		cleanup()
	}
	_ = cust
	_ = ipcServer
	return true, exitOK, err
}
