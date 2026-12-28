// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package hostiso

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"rail/core"
)

func TestClassifyUnshareFailureEPERMAppArmor(t *testing.T) {
	runErr := errors.New("exit status 1")
	cases := []struct {
		name     string
		stderr   string
		runErr   error
		apparmor bool
		want     string
	}{
		{
			name:     "ubuntu24 apparmor eperm",
			stderr:   "unshare: unshare failed: Operation not permitted\n",
			runErr:   runErr,
			apparmor: true,
			want:     "linux sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)",
		},
		{
			name:   "kernel eperm without sysctl",
			stderr: "unshare: unshare failed: Operation not permitted\n",
			runErr: runErr,
			want:   "linux sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)",
		},
		{
			name:   "run error eperm text",
			stderr: "",
			runErr: errors.New("fork/exec unshare: operation not permitted"),
			want:   "linux sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)",
		},
		{
			name:     "apparmor sysctl restricted without eperm text",
			stderr:   "unshare: failed to set uid mappings: Invalid argument\n",
			runErr:   runErr,
			apparmor: true,
			want:     "linux sandbox namespace probe failed (unprivileged user namespaces restricted by kernel/AppArmor: apparmor_restrict_unprivileged_userns=1)",
		},
	}
	for _, tc := range cases {
		got, restricted := classifyUnshareFailure(SandboxProbeFailedPrefix, tc.stderr, tc.runErr, tc.apparmor)
		if got != tc.want || !restricted {
			t.Fatalf("%s: got (%q,%v), want (%q,true)", tc.name, got, restricted, tc.want)
		}
	}
}

func TestClassifyUnshareFailureGenericIsBoundedAndPrintable(t *testing.T) {
	long := strings.Repeat("X", 400) + "\x00\x1b[31m\nsecond line"
	got, restricted := classifyUnshareFailure(SandboxProbeFailedPrefix, long, errors.New("exit status 1"), false)
	if restricted {
		t.Fatalf("generic failure marked restricted: %q", got)
	}
	if !strings.HasPrefix(got, SandboxProbeFailedPrefix+" (") || !strings.HasSuffix(got, ")") {
		t.Fatalf("generic detail format: %q", got)
	}
	for i := 0; i < len(got); i++ {
		if got[i] < 0x20 || got[i] > 0x7e {
			t.Fatalf("non-printable byte %q in detail %q", got[i], got)
		}
	}
	if len(got) > len(SandboxProbeFailedPrefix)+3+160 {
		t.Fatalf("generic detail not bounded: %d bytes", len(got))
	}
	plain, _ := classifyUnshareFailure(SandboxProbeFailedPrefix, "", nil, false)
	if plain != SandboxProbeFailedPrefix {
		t.Fatalf("empty failure detail: %q", plain)
	}
}

func TestSandboxDiagnoseNonLinuxFailsClosed(t *testing.T) {
	diag := SandboxDiagnose(context.Background())
	if runtime.GOOS == "linux" {
		if diag.Supported && diag.Status != "available" {
			t.Fatalf("supported diag status=%q", diag.Status)
		}
		if !diag.Supported && diag.Code != core.ErrUnsupportedSubstrate {
			t.Fatalf("unsupported diag code=%q", diag.Code)
		}
		return
	}
	if diag.Supported || diag.Status != "unsupported" || diag.Code != core.ErrUnsupportedSubstrate {
		t.Fatalf("non-linux diag = %+v", diag)
	}
	if !strings.Contains(diag.Detail, "linux") {
		t.Fatalf("non-linux detail = %q", diag.Detail)
	}
	if err := SandboxSupported(context.Background()); err == nil || err.Code != core.ErrUnsupportedSubstrate {
		t.Fatalf("SandboxSupported non-linux = %v", err)
	}
	if ok, detail := SandboxEvidence(context.Background()); ok || !strings.Contains(detail, core.ErrUnsupportedSubstrate) {
		t.Fatalf("SandboxEvidence non-linux = %v %q", ok, detail)
	}
}

func TestSandboxDiagnoseForceEPERMHook(t *testing.T) {
	t.Setenv(SandboxForceEPERMEnv, "1")
	want := "linux sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)"
	diag := SandboxDiagnose(context.Background())
	if diag.Supported || diag.Status != "restricted" || diag.Code != core.ErrUnsupportedSubstrate {
		t.Fatalf("forced diag = %+v", diag)
	}
	if diag.Detail != want {
		t.Fatalf("forced detail = %q, want %q", diag.Detail, want)
	}
	if diag.Action == "" {
		t.Fatal("forced diag missing action")
	}
	err := SandboxSupported(context.Background())
	if err == nil || err.Code != core.ErrUnsupportedSubstrate || err.Detail != want {
		t.Fatalf("SandboxSupported forced = %v", err)
	}
	ok, detail := SandboxEvidence(context.Background())
	if ok || detail != core.ErrUnsupportedSubstrate+": "+want {
		t.Fatalf("SandboxEvidence forced = %v %q", ok, detail)
	}
}
