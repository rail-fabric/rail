// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"rail/core"
	"rail/core/hostiso"
	"rail/core/localipc"
	"rail/core/policyfile"
)

const (
	doctorPass = "PASS"
	doctorWarn = "WARN"
	doctorFail = "FAIL"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Action string `json:"action,omitempty"`
}

type doctorReport struct {
	Healthy   bool          `json:"healthy"`
	Workspace string        `json:"workspace"`
	OS        string        `json:"os"`
	Arch      string        `json:"arch"`
	Checks    []doctorCheck `json:"checks"`
	Fixes     []string      `json:"fixes,omitempty"`
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	fix := fs.Bool("fix", false, "auto-repair missing directories, stale lockfiles, and uncompiled policy")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	var fixes []string
	if *fix {
		fixes = repairWorkspace(*workspace)
	}
	report := buildDoctorReport(*workspace)
	report.Fixes = fixes
	if *jsonOut {
		emitJSON(report)
	} else {
		for _, c := range report.Checks {
			fmt.Printf("%s %-16s %s\n", c.Status, sanitizeTerminal(c.Name), sanitizeTerminal(c.Detail))
			if c.Action != "" {
				fmt.Printf("     next: %s\n", sanitizeTerminal(c.Action))
			}
		}
		failed, warned := 0, 0
		for _, c := range report.Checks {
			switch c.Status {
			case doctorFail:
				failed++
			case doctorWarn:
				warned++
			}
		}
		fmt.Printf("healthy=%v checks=%d failed=%d warnings=%d\n", report.Healthy, len(report.Checks), failed, warned)
	}
	if report.Healthy {
		return exitOK
	}
	return exitVerify
}

// repairWorkspace implements `rail doctor --fix` (SPEC-045 §3.3).
func repairWorkspace(workspace string) []string {
	baseDir := workspace
	if strings.TrimSpace(baseDir) == "" {
		baseDir = "."
	}
	if fi, err := os.Stat(baseDir); err == nil && !fi.IsDir() {
		baseDir = filepath.Dir(baseDir)
	}
	fixes := []string{}
	for _, rel := range []string{".rail", ".rail/receipts", ".rail/pending", ".rail/secrets", ".rail/ca", ".rail/receipts/checkpoints"} {
		p := filepath.Join(baseDir, filepath.FromSlash(rel))
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if os.MkdirAll(p, 0o700) == nil {
				fixes = append(fixes, "created "+rel)
			}
		}
	}
	for _, pattern := range []string{filepath.Join(baseDir, ".rail", "*.lock"), filepath.Join(baseDir, ".rail", "pending", "*.lock"), filepath.Join(baseDir, ".rail", "receipts", "*.lock")} {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			if os.Remove(m) == nil {
				fixes = append(fixes, "removed stale lock "+filepath.ToSlash(m))
			}
		}
	}
	tomlPath := filepath.Join(baseDir, "rail.toml")
	binPath := filepath.Join(baseDir, ".rail", "policy.bin")
	if raw, err := os.ReadFile(tomlPath); err == nil {
		need := false
		if fi, serr := os.Stat(binPath); serr != nil {
			need = true
		} else if ti, terr := os.Stat(tomlPath); terr == nil && ti.ModTime().After(fi.ModTime()) {
			need = true
		}
		if need {
			res := policyfile.CompileAuto(filepath.Base(tomlPath), raw)
			if len(res.Diagnostics) == 0 && writeFileAtomic(binPath, res.Policy, 0o600) == nil {
				fixes = append(fixes, "recompiled .rail/policy.bin")
			}
		}
	}
	return fixes
}

// keyPermissionsRemediation returns copy-pasteable key-file permission
// remediation for the target OS. Windows includes concrete NTFS icacls
// commands alongside the POSIX chmod 600 guidance.
func keyPermissionsRemediation(goos string) string {
	const posix = "chmod 600 rail.secret .rail/approver.key .rail/attest.key .rail/mldsa.key"
	if goos != "windows" {
		return posix
	}
	return `on Windows restrict key files with NTFS ACLs: ` +
		`icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)" && ` +
		`icacls .rail\approver.key /inheritance:r /grant:r "%USERNAME%:(R,W)" && ` +
		`icacls .rail\attest.key /inheritance:r /grant:r "%USERNAME%:(R,W)" && ` +
		`icacls .rail\mldsa.key /inheritance:r /grant:r "%USERNAME%:(R,W)"; ` +
		`on POSIX run: ` + posix
}

func buildDoctorReport(workspace string) doctorReport {
	baseDir := workspace
	configPath := filepath.Join(baseDir, "rail.workspace.json")
	if workspace == "" {
		baseDir = "."
		configPath = "rail.workspace.json"
	} else if fi, err := os.Stat(workspace); err == nil && !fi.IsDir() {
		baseDir = filepath.Dir(workspace)
		configPath = workspace
	}
	report := doctorReport{
		Healthy:   true,
		Workspace: baseDir,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Checks:    []doctorCheck{},
	}
	add := func(c doctorCheck) {
		report.Checks = append(report.Checks, c)
		report.Healthy = doctorHealthy(report.Checks)
	}

	// 1. OS substrate and peer credential support.
	peerDetail := "SO_PEERCRED peer-UID enforcement active"
	peerStatus := doctorPass
	peerAction := ""
	if !localipc.PeerCredSupported() {
		peerStatus = doctorWarn
		peerDetail = "SO_PEERCRED unavailable on " + runtime.GOOS + "/" + runtime.GOARCH + "; socket path and filesystem permissions are the trust boundary"
		peerAction = "run the custodian on Linux for SO_PEERCRED enforcement, or rely on verifiable kernel isolation (I1-Native AppContainer/Seatbelt or an external isolation substrate)"
	}
	add(doctorCheck{Name: "substrate", Status: peerStatus, Detail: runtime.GOOS + "/" + runtime.GOARCH + "; " + peerDetail, Action: peerAction})

	// 1b. Linux user-namespace availability for rail exec --sandbox.
	if runtime.GOOS == "linux" {
		nsDiag := hostiso.SandboxDiagnose(context.Background())
		if nsDiag.Supported {
			add(doctorCheck{Name: "user_namespaces", Status: doctorPass, Detail: nsDiag.Detail})
		} else {
			add(doctorCheck{Name: "user_namespaces", Status: doctorWarn, Detail: nsDiag.Detail, Action: nsDiag.Action})
		}
	}

	// 2. Memory locking.
	selftest := core.RunSubstrateSelfTest(core.SelfTestConfig{})
	if selftest.MemoryLocked {
		add(doctorCheck{Name: "memory_lock", Status: doctorPass, Detail: "locked secret memory available"})
	} else {
		add(doctorCheck{Name: "memory_lock", Status: doctorFail, Detail: "memory locking unavailable or failed",
			Action: "raise RLIMIT_MEMLOCK / grant CAP_IPC_LOCK on Linux, or run on a supported OS"})
	}

	// 3. Monotonic and wall clock sanity.
	bootAvail := core.BootTimeClockAvailable()
	wall0 := time.Now()
	boot0 := core.BootTick()
	time.Sleep(30 * time.Millisecond)
	wall1 := time.Now()
	boot1 := core.BootTick()
	wallDelta := wall1.Sub(wall0)
	bootDelta := int64(boot1) - int64(boot0)
	if !bootAvail {
		if runtime.GOOS == "darwin" {
			// SPEC-007 §3.1: darwin has no suspend-advancing boot clock; the
			// monotonic process-uptime fallback is documented and production
			// secret classes are refused. Report as a warning so a repaired
			// workspace is healthy on macOS.
			add(doctorCheck{Name: "clock", Status: doctorWarn,
				Detail: "boot-advancing clock unavailable on darwin; monotonic process-uptime fallback active",
				Action: "darwin lacks a suspend-advancing boot clock; use Linux CLOCK_BOOTTIME or Windows QueryInterruptTimePrecise for production secret classes"})
		} else {
			add(doctorCheck{Name: "clock", Status: doctorFail, Detail: "boot-advancing clock unavailable",
				Action: "use Linux CLOCK_BOOTTIME or Windows QueryInterruptTimePrecise; do not rely on wall clock for expiry"})
		}
	} else if wall1.Before(wall0) || boot1 < boot0 {
		add(doctorCheck{Name: "clock", Status: doctorFail, Detail: "clock moved backwards during sample",
			Action: "check host NTP/VM clock configuration and reboot if needed"})
	} else if bootDelta <= 0 {
		add(doctorCheck{Name: "clock", Status: doctorFail, Detail: "boot clock did not advance while wall clock advanced",
			Action: "verify the platform boot-clock implementation and avoid suspended/restored VMs without fencing"})
	} else {
		drift := bootDelta - wallDelta.Milliseconds()
		if drift < 0 {
			drift = -drift
		}
		status := doctorPass
		detail := fmt.Sprintf("boot clock available; wall_delta_ms=%d boot_delta_ms=%d drift_ms=%d", wallDelta.Milliseconds(), bootDelta, drift)
		if drift > 1000 {
			status = doctorWarn
			detail += "; wall/boot skew exceeds 1s"
		}
		add(doctorCheck{Name: "clock", Status: status, Detail: detail,
			Action: map[bool]string{true: "", false: "check NTP and VM clock sources; expiry uses the boot clock and denies on discontinuity"}[status == doctorPass]})
	}

	// 4. Workspace config.
	var cfg *workspaceConfig
	cfgOK := false
	if raw, rerr := readLimited(configPath, 65536); rerr != nil {
		add(doctorCheck{Name: "config", Status: doctorFail, Detail: "rail.workspace.json missing or unreadable",
			Action: "run: rail init --dir " + shellQuote(baseDir)})
	} else if lerr := json.Unmarshal(raw, &cfg); lerr != nil {
		add(doctorCheck{Name: "config", Status: doctorFail, Detail: "rail.workspace.json is not valid JSON",
			Action: "restore rail.workspace.json from backup or re-run: rail init --dir " + shellQuote(baseDir)})
		cfg = nil
	} else {
		cfgOK = true
		add(doctorCheck{Name: "config", Status: doctorPass, Detail: "rail.workspace.json valid"})
	}

	// 5. Key file permissions.
	keyFiles := []struct {
		rel      string
		required bool
	}{
		{"rail.secret", true},
		{filepath.Join(".rail", "approver.key"), false},
		{filepath.Join(".rail", "attest.key"), false},
		{filepath.Join(".rail", "mldsa.key"), false},
	}
	keyFailures := []string{}
	keyWarnings := []string{}
	keyChecked := 0
	for _, k := range keyFiles {
		p := filepath.Join(baseDir, k.rel)
		fi, err := os.Stat(p)
		if err != nil {
			if k.required && cfgOK {
				keyFailures = append(keyFailures, k.rel+" missing")
			} else if cfgOK {
				keyWarnings = append(keyWarnings, k.rel+" absent (optional)")
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			keyFailures = append(keyFailures, k.rel+" is not a regular file")
			continue
		}
		keyChecked++
		if runtime.GOOS == "windows" {
			keyWarnings = append(keyWarnings, k.rel+" mode not enforceable via POSIX bits on windows")
			continue
		}
		if fi.Mode().Perm()&0o077 != 0 {
			keyFailures = append(keyFailures, fmt.Sprintf("%s mode %04o (want 0600)", k.rel, fi.Mode().Perm()))
		}
	}
	switch {
	case !cfgOK:
		add(doctorCheck{Name: "key_permissions", Status: doctorFail, Detail: "no workspace keys inspected",
			Action: "initialize the workspace first: rail init --dir " + shellQuote(baseDir)})
	case len(keyFailures) > 0:
		add(doctorCheck{Name: "key_permissions", Status: doctorFail, Detail: strings.Join(keyFailures, "; "),
			Action: "restore missing keys or run: " + keyPermissionsRemediation(runtime.GOOS)})
	case len(keyWarnings) > 0:
		add(doctorCheck{Name: "key_permissions", Status: doctorWarn,
			Detail: fmt.Sprintf("%d key files checked; %s", keyChecked, strings.Join(keyWarnings, "; ")),
			Action: keyPermissionsRemediation(runtime.GOOS)})
	default:
		add(doctorCheck{Name: "key_permissions", Status: doctorPass,
			Detail: fmt.Sprintf("%d key files have mode 0600", keyChecked)})
	}

	// 6. TLS/CA and corporate proxy environment.
	envFindings := []string{}
	envFailures := []string{}
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY"} {
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			continue
		}
		if name == "NO_PROXY" {
			envFindings = append(envFindings, name+" set")
			continue
		}
		sanitized, hadCreds := sanitizeProxyEnv(val)
		if hadCreds {
			envFindings = append(envFindings, name+"="+sanitized+" (credentials redacted)")
		} else {
			envFindings = append(envFindings, name+"="+sanitized)
		}
	}
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			continue
		}
		if _, err := os.Stat(val); err != nil {
			envFailures = append(envFailures, name+" path is not readable")
			continue
		}
		envFindings = append(envFindings, name+" set and readable")
	}
	if cfgOK && cfg != nil && cfg.TLSCAFile != "" {
		caPath := resolvePath(baseDir, cfg.TLSCAFile)
		if _, err := os.Stat(caPath); err != nil {
			envFailures = append(envFailures, "tls_ca_file is not readable")
		} else {
			envFindings = append(envFindings, "tls_ca_file set and readable")
		}
	}
	if len(envFindings) == 0 && len(envFailures) == 0 {
		envFindings = append(envFindings, "no proxy or custom CA environment detected; system trust store used")
	}
	if len(envFailures) > 0 {
		add(doctorCheck{Name: "tls_ca_proxy", Status: doctorFail,
			Detail: strings.Join(append(envFailures, envFindings...), "; "),
			Action: "point SSL_CERT_FILE / tls_ca_file at a readable PEM CA bundle; never disable TLS verification"})
	} else {
		add(doctorCheck{Name: "tls_ca_proxy", Status: doctorPass, Detail: strings.Join(envFindings, "; ")})
	}

	// 7. Read-only root filesystem and writable state paths.
	railDir := filepath.Join(baseDir, ".rail")
	receiptsDir := filepath.Join(railDir, "receipts")
	pendingDir := filepath.Join(railDir, "pending")
	if cfgOK && cfg != nil {
		if cfg.ReceiptsDir != "" {
			receiptsDir = resolvePath(baseDir, cfg.ReceiptsDir)
		}
		if cfg.PendingDir != "" {
			pendingDir = resolvePath(baseDir, cfg.PendingDir)
		}
	}
	stateDirs := []string{railDir, receiptsDir, pendingDir}
	stateFailures := []string{}
	for _, dir := range stateDirs {
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			stateFailures = append(stateFailures, filepath.ToSlash(dir)+" missing")
			continue
		}
		if err := probeWritable(dir); err != nil {
			stateFailures = append(stateFailures, filepath.ToSlash(dir)+" not writable (read-only rootfs or permissions)")
		}
	}
	if len(stateFailures) > 0 {
		add(doctorCheck{Name: "state_paths", Status: doctorFail, Detail: strings.Join(stateFailures, "; "),
			Action: "run rail init --dir " + shellQuote(baseDir) + " and mount a writable volume for .rail (works with --read-only rootfs)"})
	} else {
		add(doctorCheck{Name: "state_paths", Status: doctorPass, Detail: "state directories exist and are writable"})
	}

	// 8. Durable WAL, authority, and freeze state health.
	durableFailures := []string{}
	durableNotes := []string{}
	checkWAL := func(label, path string) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			durableNotes = append(durableNotes, label+" absent")
			return
		}
		records, _, werr := core.ReadWALRecords(path)
		if werr != nil {
			durableFailures = append(durableFailures, label+" corrupt ("+werr.Code+")")
			return
		}
		durableNotes = append(durableNotes, fmt.Sprintf("%s valid (%d entries)", label, len(records)))
	}
	checkWAL("cli.wal", filepath.Join(railDir, "cli.wal"))
	checkWAL("serve.wal", filepath.Join(receiptsDir, "serve.wal"))
	statePath := filepath.Join(receiptsDir, "serve-auth.state")
	if _, err := os.Stat(statePath); os.IsNotExist(err) {
		durableNotes = append(durableNotes, "serve-auth.state absent")
	} else if present, verr := core.ValidateAuthorityStateFile(statePath); verr != nil {
		durableFailures = append(durableFailures, "serve-auth.state corrupt ("+verr.Code+")")
	} else if present {
		durableNotes = append(durableNotes, "serve-auth.state checksum valid")
	}
	freezePath := filepath.Join(railDir, "freeze")
	if fi, err := os.Stat(freezePath); err == nil && fi.Mode().IsRegular() {
		durableNotes = append(durableNotes, "freeze marker present (mutations frozen)")
	} else {
		durableNotes = append(durableNotes, "freeze marker absent (mutations not frozen)")
	}
	if len(durableFailures) > 0 {
		add(doctorCheck{Name: "durable_state", Status: doctorFail, Detail: strings.Join(append(durableFailures, durableNotes...), "; "),
			Action: "preserve the corrupt file for forensics and restore the last known-good state backup; do not delete receipts"})
	} else {
		add(doctorCheck{Name: "durable_state", Status: doctorPass, Detail: strings.Join(durableNotes, "; ")})
	}

	report.Healthy = doctorHealthy(report.Checks)
	return report
}

// doctorHealthy fails closed: a report is healthy only when every check is
// PASS or WARN; FAIL or any unknown status is unhealthy.
func doctorHealthy(checks []doctorCheck) bool {
	for _, c := range checks {
		if c.Status != doctorPass && c.Status != doctorWarn {
			return false
		}
	}
	return true
}

// probeWritable creates and removes a uniquely named temporary file. It never
// leaves state behind and reports read-only mounts or permission failures.
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".rail-doctor-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// sanitizeProxyEnv strips userinfo, query, and fragment from proxy URLs so
// injected credentials never reach doctor output.
func sanitizeProxyEnv(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[unparseable proxy value redacted]", true
	}
	hadCreds := u.User != nil
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), hadCreds
}

// redactHexValue is a defensive helper used by doctor tests: it reports only
// whether a value looks like key material, never the value itself.
func redactHexValue(v string) string {
	b, err := hex.DecodeString(strings.TrimSpace(v))
	if err != nil || len(b) < 16 {
		return "[redacted]"
	}
	return fmt.Sprintf("[redacted %d bytes]", len(b))
}
