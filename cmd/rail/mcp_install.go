// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const mcpMaxConfigBytes = 8 << 20

type mcpInstallResult struct {
	Client   string   `json:"client"`
	Config   string   `json:"config"`
	Exists   bool     `json:"exists"`
	Changed  bool     `json:"changed"`
	Restored bool     `json:"restored"`
	Restore  bool     `json:"restore"`
	DryRun   bool     `json:"dry_run"`
	Backup   string   `json:"backup,omitempty"`
	Wrapped  []string `json:"wrapped"`
	Skipped  []string `json:"skipped"`
	Error    string   `json:"error,omitempty"`
}

type mcpInstallOutput struct {
	DryRun  bool               `json:"dry_run"`
	Restore bool               `json:"restore"`
	Changed int                `json:"changed"`
	Results []mcpInstallResult `json:"results"`
}

type mcpTarget struct {
	client   string
	path     string
	explicit bool
}

func runMCP(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: mcp install [--client claude|cursor|windsurf|cline|all] [--config PATH] [--workspace D] [--dry-run] [--restore] [--json]")
		return exitUsage
	}
	switch args[0] {
	case "install":
		return runMCPInstall(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: mcp install [--client claude|cursor|windsurf|cline|all] [--config PATH] [--workspace D] [--dry-run] [--restore] [--json]")
		return exitUsage
	}
}

func mcpClientConfigPath(client string) (string, bool) {
	home, herr := os.UserHomeDir()
	appData := strings.TrimSpace(os.Getenv("APPDATA"))
	if appData == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil {
			appData = cfgDir
		}
	}
	switch client {
	case "claude":
		if runtime.GOOS == "windows" {
			if appData == "" {
				return "", false
			}
			return filepath.Join(appData, "Claude", "claude_desktop_config.json"), true
		}
		if herr != nil || home == "" {
			return "", false
		}
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), true
		}
		return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), true
	case "cursor":
		if herr != nil || home == "" {
			return "", false
		}
		return filepath.Join(home, ".cursor", "mcp.json"), true
	case "windsurf":
		if herr != nil || home == "" {
			return "", false
		}
		return filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), true
	case "cline":
		if runtime.GOOS == "windows" {
			if appData == "" {
				return "", false
			}
			return filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), true
		}
		if herr != nil || home == "" {
			return "", false
		}
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), true
		}
		return filepath.Join(home, ".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), true
	}
	return "", false
}

func isRailWrapped(command string, args []string) bool {
	base := strings.ToLower(filepath.Base(command))
	if base != "rail" && base != "rail.exe" {
		return false
	}
	return len(args) > 0 && args[0] == "wrap"
}

func runMCPInstall(args []string) int {
	fs := flag.NewFlagSet("mcp install", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	client := fs.String("client", "", "client: claude|cursor|windsurf|cline|all")
	configFlag := fs.String("config", "", "explicit MCP config JSON path")
	workspace := fs.String("workspace", ".", "workspace directory")
	dryRun := fs.Bool("dry-run", false, "print planned changes without touching disk")
	restore := fs.Bool("restore", false, "restore original JSON from .bak backups")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	cfgPath := strings.TrimSpace(*configFlag)
	clientName := strings.ToLower(strings.TrimSpace(*client))
	if cfgPath != "" && clientName != "" {
		fmt.Fprintln(os.Stderr, "USAGE: --client and --config are mutually exclusive")
		return exitUsage
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = "."
	}
	absWS, aerr := filepath.Abs(ws)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot resolve workspace")
		return exitUsage
	}
	var targets []mcpTarget
	if cfgPath != "" {
		targets = append(targets, mcpTarget{client: "custom", path: cfgPath, explicit: true})
	} else {
		clients := []string{"claude", "cursor", "windsurf", "cline"}
		if clientName != "" && clientName != "all" {
			valid := false
			for _, c := range clients {
				if c == clientName {
					valid = true
				}
			}
			if !valid {
				fmt.Fprintln(os.Stderr, "USAGE: --client must be claude|cursor|windsurf|cline|all")
				return exitUsage
			}
			clients = []string{clientName}
		}
		for _, c := range clients {
			p, ok := mcpClientConfigPath(c)
			if !ok {
				continue
			}
			targets = append(targets, mcpTarget{client: c, path: p})
		}
	}
	out := mcpInstallOutput{DryRun: *dryRun, Restore: *restore, Results: []mcpInstallResult{}}
	exitCode := exitOK
	for _, t := range targets {
		var res mcpInstallResult
		if *restore {
			res = restoreMCPConfig(t, *dryRun)
			if res.Error != "" && t.explicit {
				exitCode = exitUsage
			}
		} else {
			res = installMCPConfig(t, absWS, *dryRun)
			if res.Error != "" {
				exitCode = exitUsage
			}
		}
		if res.Changed {
			out.Changed++
		}
		out.Results = append(out.Results, res)
	}
	if *jsonOut {
		emitJSON(out)
		return exitCode
	}
	for _, res := range out.Results {
		if res.Error != "" {
			fmt.Fprintf(os.Stderr, "%s: %s: %s\n", sanitizeTerminal(res.Client), sanitizeTerminal(res.Config), sanitizeTerminal(res.Error))
			continue
		}
		if res.Restored {
			fmt.Printf("%s: restored %s from %s\n", sanitizeTerminal(res.Client), sanitizeTerminal(res.Config), sanitizeTerminal(res.Backup))
			continue
		}
		if !res.Exists {
			fmt.Printf("%s: skipped (config not found: %s)\n", sanitizeTerminal(res.Client), sanitizeTerminal(res.Config))
			continue
		}
		verb := "wrapped"
		if *dryRun {
			verb = "would wrap"
		}
		if !res.Changed {
			fmt.Printf("%s: no changes (%s)\n", sanitizeTerminal(res.Client), sanitizeTerminal(res.Config))
			continue
		}
		fmt.Printf("%s: %s %d server(s) [%s] in %s\n", sanitizeTerminal(res.Client), verb, len(res.Wrapped), sanitizeTerminal(strings.Join(res.Wrapped, ", ")), sanitizeTerminal(res.Config))
	}
	return exitCode
}

func installMCPConfig(t mcpTarget, absWS string, dryRun bool) mcpInstallResult {
	res := mcpInstallResult{
		Client: t.client, Config: filepath.ToSlash(t.path), DryRun: dryRun,
		Wrapped: []string{}, Skipped: []string{},
	}
	fi, serr := os.Stat(t.path)
	if serr != nil {
		if t.explicit {
			res.Error = "IO_ERROR: cannot stat config"
		}
		return res
	}
	if fi.IsDir() {
		res.Error = "IO_ERROR: config is a directory"
		return res
	}
	res.Exists = true
	orig, rerr := readLimited(t.path, mcpMaxConfigBytes)
	if rerr != nil {
		res.Error = rerr.Code + ": cannot read config"
		return res
	}
	var top map[string]json.RawMessage
	if jerr := json.Unmarshal(orig, &top); jerr != nil || top == nil {
		res.Error = "INVALID_CONFIG: config is not a JSON object"
		return res
	}
	serversRaw, hasServers := top["mcpServers"]
	if !hasServers {
		return res
	}
	var servers map[string]json.RawMessage
	if jerr := json.Unmarshal(serversRaw, &servers); jerr != nil || servers == nil {
		res.Error = "INVALID_CONFIG: mcpServers is not an object"
		return res
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var srv map[string]json.RawMessage
		if jerr := json.Unmarshal(servers[name], &srv); jerr != nil || srv == nil {
			res.Error = "INVALID_CONFIG: server entry is not an object"
			return res
		}
		var command string
		if raw, ok := srv["command"]; ok {
			if jerr := json.Unmarshal(raw, &command); jerr != nil {
				res.Error = "INVALID_CONFIG: server command is not a string"
				return res
			}
		}
		var args []string
		if raw, ok := srv["args"]; ok {
			if jerr := json.Unmarshal(raw, &args); jerr != nil {
				res.Error = "INVALID_CONFIG: server args is not a string array"
				return res
			}
		}
		if strings.TrimSpace(command) == "" {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		if isRailWrapped(command, args) {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		newArgs := []string{"wrap", "--workspace", filepath.ToSlash(absWS), "--", command}
		newArgs = append(newArgs, args...)
		cmdRaw, _ := json.Marshal("rail")
		argsRaw, _ := json.Marshal(newArgs)
		srv["command"] = cmdRaw
		srv["args"] = argsRaw
		srvRaw, jerr := json.Marshal(srv)
		if jerr != nil {
			res.Error = "IO_ERROR: cannot encode server entry"
			return res
		}
		servers[name] = srvRaw
		res.Wrapped = append(res.Wrapped, name)
	}
	if len(res.Wrapped) == 0 {
		return res
	}
	res.Changed = true
	if dryRun {
		return res
	}
	serversBytes, jerr := json.Marshal(servers)
	if jerr != nil {
		res.Error = "IO_ERROR: cannot encode mcpServers"
		res.Changed = false
		return res
	}
	top["mcpServers"] = serversBytes
	newBytes, jerr := json.MarshalIndent(top, "", "  ")
	if jerr != nil {
		res.Error = "IO_ERROR: cannot encode config"
		res.Changed = false
		return res
	}
	newBytes = append(newBytes, '\n')
	perm := fi.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	backup := t.path + ".bak"
	if _, berr := os.Stat(backup); os.IsNotExist(berr) {
		if werr := writeFileAtomic(backup, orig, 0o600); werr != nil {
			res.Error = "IO_ERROR: cannot write backup"
			res.Changed = false
			return res
		}
	}
	if werr := writeFileAtomic(t.path, newBytes, perm); werr != nil {
		res.Error = "IO_ERROR: cannot write config"
		res.Changed = false
		return res
	}
	res.Backup = filepath.ToSlash(backup)
	return res
}

func restoreMCPConfig(t mcpTarget, dryRun bool) mcpInstallResult {
	res := mcpInstallResult{
		Client: t.client, Config: filepath.ToSlash(t.path), DryRun: dryRun, Restore: true,
		Wrapped: []string{}, Skipped: []string{},
	}
	if _, serr := os.Stat(t.path); serr == nil {
		res.Exists = true
	}
	backup := t.path + ".bak"
	bak, berr := readLimited(backup, mcpMaxConfigBytes)
	if berr != nil {
		if t.explicit {
			res.Error = "IO_ERROR: no backup to restore"
		}
		return res
	}
	if dryRun {
		res.Changed = true
		res.Restored = true
		res.Backup = filepath.ToSlash(backup)
		return res
	}
	perm := os.FileMode(0o644)
	if fi, err := os.Stat(t.path); err == nil {
		perm = fi.Mode().Perm()
	}
	if werr := writeFileAtomic(t.path, bak, perm); werr != nil {
		res.Error = "IO_ERROR: cannot restore config"
		return res
	}
	if rerr := os.Remove(backup); rerr != nil {
		res.Error = "IO_ERROR: cannot remove backup"
		return res
	}
	res.Exists = true
	res.Changed = true
	res.Restored = true
	res.Backup = filepath.ToSlash(backup)
	return res
}
