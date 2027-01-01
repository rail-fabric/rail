// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Injectable hooks keep native notification dispatch deterministic in tests
// across darwin, linux, and windows.
var (
	notifyRunner   = func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	notifyLookPath = exec.LookPath
	notifyGetenv   = os.Getenv
	notifyGOOS     = runtime.GOOS
)

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func osaQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// buildNotifyCommand returns the native notification command for goos
// (SPEC-044 §3.4). ok is false for unknown platforms or empty messages.
func buildNotifyCommand(goos, title, message string) (string, []string, bool) {
	if strings.TrimSpace(message) == "" {
		message = "Rail escrow approval required"
	}
	if strings.TrimSpace(title) == "" {
		title = "Rail"
	}
	switch goos {
	case "darwin":
		script := "display notification " + osaQuote(message) + " with title " + osaQuote(title)
		return "osascript", []string{"-e", script}, true
	case "linux":
		return "notify-send", []string{title, message}, true
	case "windows":
		script := "Add-Type -AssemblyName System.Windows.Forms; " +
			"Add-Type -AssemblyName System.Drawing; " +
			"$n = New-Object System.Windows.Forms.NotifyIcon; " +
			"$n.Icon = [System.Drawing.SystemIcons]::Information; " +
			"$n.BalloonTipTitle = " + psQuote(title) + "; " +
			"$n.BalloonTipText = " + psQuote(message) + "; " +
			"$n.Visible = $true; " +
			"$n.ShowBalloonTip(5000); " +
			"Start-Sleep -Milliseconds 600; " +
			"$n.Dispose()"
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command", script}, true
	default:
		return "", nil, false
	}
}

// runDesktopNotify performs the headless checks and executes the native
// notification command synchronously. It returns true only when a command was
// actually invoked (best effort; failures are silent no-ops).
func runDesktopNotify(goos, title, message string) bool {
	if strings.TrimSpace(notifyGetenv("CI")) != "" {
		return false
	}
	name, args, ok := buildNotifyCommand(goos, title, message)
	if !ok {
		return false
	}
	if goos == "linux" {
		if strings.TrimSpace(notifyGetenv("DISPLAY")) == "" && strings.TrimSpace(notifyGetenv("WAYLAND_DISPLAY")) == "" {
			return false
		}
		if _, err := notifyLookPath(name); err != nil {
			return false
		}
	}
	_ = notifyRunner(name, args...)
	return true
}

// dispatchDesktopNotify fires the notification without blocking the caller.
func dispatchDesktopNotify(goos, title, message string) {
	go runDesktopNotify(goos, title, message)
}
