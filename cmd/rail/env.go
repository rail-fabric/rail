// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"rail/core"
)

const (
	envMaxFileBytes = 1 << 20
	envMaxEntries   = 1024
)

type envEntry struct {
	Key   string
	Value []byte
}

type envImportOutput struct {
	ImportedCount int      `json:"imported_count"`
	Keys          []string `json:"keys"`
	DeletedSource bool     `json:"deleted_source"`
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runEnv(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: env import <file> [--workspace D] [--allow-host HOST] [--delete] [--json]")
		return exitUsage
	}
	switch args[0] {
	case "import":
		return runEnvImport(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: env import <file> [--workspace D] [--allow-host HOST] [--delete] [--json]")
		return exitUsage
	}
}

// extractFirstPositional pulls the single positional <file> argument out of
// args so flags may appear before or after it.
func extractFirstPositional(args []string, valueFlags map[string]bool) (string, []string, bool) {
	file := ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if valueFlags[a] {
			rest = append(rest, a)
			if i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			rest = append(rest, a)
			continue
		}
		if file != "" {
			return "", nil, false
		}
		file = a
	}
	return file, rest, true
}

func runEnvImport(args []string) int {
	fileArg, flagArgs, ok := extractFirstPositional(args, map[string]bool{"--workspace": true, "--allow-host": true})
	if !ok {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected positional argument")
		return exitUsage
	}
	fs := flag.NewFlagSet("env import", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	var allowHosts stringListFlag
	fs.Var(&allowHosts, "allow-host", "allowlist host to bind to imported secrets (repeatable)")
	deleteSource := fs.Bool("delete", false, "zero-overwrite and remove the source .env file after import")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, flagArgs); !ok {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": unexpected argument "+sanitizeTerminal(fs.Arg(0)))
		return exitUsage
	}
	file := strings.TrimSpace(fileArg)
	if file == "" {
		fmt.Fprintln(os.Stderr, "USAGE: env import <file> [--workspace D] [--allow-host HOST] [--delete] [--json]")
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
	hosts, herr := normalizeAllowHosts(allowHosts)
	if herr != nil {
		fmt.Fprintln(os.Stderr, herr.Code+": "+sanitizeTerminal(herr.Detail))
		return exitUsage
	}
	if fi, lerr := os.Lstat(file); lerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot stat env file")
		return exitUsage
	} else if fi.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": symlink env file rejected")
		return exitUsage
	} else if !fi.Mode().IsRegular() {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": env file is not a regular file")
		return exitUsage
	}
	raw, rerr := readLimited(file, envMaxFileBytes)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, rerr.Code+": "+sanitizeTerminal(rerr.Detail))
		return exitUsage
	}
	entries, perr := parseDotEnv(raw)
	for i := range raw {
		raw[i] = 0
	}
	if perr != nil {
		fmt.Fprintln(os.Stderr, perr.Code+": "+sanitizeTerminal(perr.Detail))
		return exitUsage
	}
	// Ensure the workspace exists (zero-config bootstrap) and validate hygiene.
	needInit := false
	anyExists := false
	for _, rel := range []string{"rail.workspace.json", "rail.secret"} {
		if _, err := os.Stat(filepath.Join(absWS, rel)); err != nil {
			needInit = true
		} else {
			anyExists = true
		}
	}
	if needInit {
		if _, code := initWorkspace(absWS, anyExists, "", initStarterTOML, false); code != exitOK {
			if code == exitVerify {
				return exitVerify
			}
			return exitUsage
		}
	}
	cfgPath := filepath.Join(absWS, "rail.workspace.json")
	cfg, cerr := loadWorkspaceConfig(cfgPath)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, cerr.Code+": "+sanitizeTerminal(cerr.Detail))
		return exitUsage
	}
	if herr := validateWorkspaceHygiene(absWS, cfg); herr != nil {
		fmt.Fprintln(os.Stderr, herr.Code+": "+sanitizeTerminal(herr.Detail))
		return exitUsage
	}
	secretsDir := filepath.Join(absWS, ".rail", "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot create secret store")
		return exitUsage
	}
	if err := rejectSymlink(secretsDir, "secret store"); err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitUsage
	}
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.Key)
	}
	sort.Strings(keys)
	for _, e := range entries {
		target := filepath.Join(secretsDir, e.Key)
		if err := rejectSymlink(target, "secret file"); err != nil {
			fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
			return exitUsage
		}
		if werr := writeFileAtomic(target, e.Value, 0o600); werr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write secret store entry")
			return exitUsage
		}
		for i := range e.Value {
			e.Value[i] = 0
		}
	}
	if len(hosts) > 0 {
		for _, h := range hosts {
			if !containsString(cfg.Hosts, h) {
				cfg.Hosts = append(cfg.Hosts, h)
			}
		}
	}
	for _, key := range keys {
		ref := envSecretRef{Name: key, File: ".rail/secrets/" + key}
		if len(hosts) > 0 {
			ref.Hosts = append([]string(nil), hosts...)
		}
		updated := false
		for i := range cfg.EnvSecrets {
			if cfg.EnvSecrets[i].Name == key {
				if len(ref.Hosts) == 0 {
					ref.Hosts = cfg.EnvSecrets[i].Hosts
				}
				cfg.EnvSecrets[i] = ref
				updated = true
				break
			}
		}
		if !updated {
			cfg.EnvSecrets = append(cfg.EnvSecrets, ref)
		}
	}
	sort.Slice(cfg.EnvSecrets, func(i, j int) bool { return cfg.EnvSecrets[i].Name < cfg.EnvSecrets[j].Name })
	cfgBytes, jerr := json.MarshalIndent(cfg, "", "  ")
	if jerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: workspace config encode failed")
		return exitUsage
	}
	cfgBytes = append(cfgBytes, '\n')
	if werr := writeFileAtomic(cfgPath, cfgBytes, 0o644); werr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write workspace config")
		return exitUsage
	}
	deleted := false
	if *deleteSource {
		if derr := zeroAndRemove(file); derr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot delete env file")
			return exitUsage
		}
		deleted = true
	}
	out := envImportOutput{ImportedCount: len(entries), Keys: keys, DeletedSource: deleted}
	if *jsonOut {
		emitJSON(out)
	} else {
		fmt.Printf("imported %d secret(s) into workspace secret store: %s\n", out.ImportedCount, sanitizeTerminal(strings.Join(out.Keys, ", ")))
		if out.DeletedSource {
			fmt.Println("deleted source env file (zero-overwritten)")
		}
	}
	return exitOK
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func normalizeAllowHosts(in []string) ([]string, *core.Error) {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" || len(h) > 255 {
			return nil, errOf(core.ErrInvalidArgument, "invalid --allow-host")
		}
		if strings.Contains(h, "://") || strings.ContainsAny(h, "/\\@ \t\r\n") {
			return nil, errOf(core.ErrInvalidArgument, "invalid --allow-host")
		}
		for i := 0; i < len(h); i++ {
			c := h[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '[' || c == ']'
			if !ok {
				return nil, errOf(core.ErrInvalidArgument, "invalid --allow-host")
			}
		}
		if !containsString(out, h) {
			out = append(out, h)
		}
	}
	return out, nil
}

// zeroAndRemove overwrites the file bytes with zeros, syncs, then removes it
// so plaintext secrets do not remain on disk.
func zeroAndRemove(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	fi, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return serr
	}
	size := fi.Size()
	zeros := make([]byte, 4096)
	remaining := size
	for remaining > 0 {
		n := int64(len(zeros))
		if remaining < n {
			n = remaining
		}
		if _, werr := f.Write(zeros[:n]); werr != nil {
			_ = f.Close()
			return werr
		}
		remaining -= n
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		return serr
	}
	if cerr := f.Close(); cerr != nil {
		return cerr
	}
	return os.Remove(path)
}

func validEnvKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// parseDotEnv parses KEY=VALUE lines with # comments, optional `export `
// prefix, and single/double-quoted values (SPEC-043 §3.2).
func parseDotEnv(raw []byte) ([]envEntry, *core.Error) {
	s := string(raw)
	s = strings.TrimPrefix(s, "\ufeff")
	lines := strings.Split(s, "\n")
	entries := make([]envEntry, 0)
	index := map[string]int{}
	for lineNo, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		body := trimmed
		if strings.HasPrefix(body, "export") && len(body) > 6 && (body[6] == ' ' || body[6] == '\t') {
			body = strings.TrimLeft(body[6:], " \t")
		}
		eq := strings.IndexByte(body, '=')
		if eq <= 0 {
			return nil, errOf(core.ErrInvalidArgument, fmt.Sprintf("env syntax error at line %d", lineNo+1))
		}
		key := strings.TrimSpace(body[:eq])
		if !validEnvKey(key) {
			return nil, errOf(core.ErrInvalidArgument, fmt.Sprintf("invalid env key at line %d", lineNo+1))
		}
		valStr := strings.TrimLeft(body[eq+1:], " \t")
		val, perr := parseEnvValue(valStr)
		if perr != nil {
			return nil, errOf(core.ErrInvalidArgument, fmt.Sprintf("%s at line %d", perr.Detail, lineNo+1))
		}
		if idx, exists := index[key]; exists {
			for i := range entries[idx].Value {
				entries[idx].Value[i] = 0
			}
			entries[idx].Value = []byte(val)
		} else {
			index[key] = len(entries)
			entries = append(entries, envEntry{Key: key, Value: []byte(val)})
		}
		if len(entries) > envMaxEntries {
			return nil, errOf(core.ErrResourceExhausted, "too many env entries")
		}
	}
	return entries, nil
}

func parseEnvValue(v string) (string, *core.Error) {
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '"':
		var b strings.Builder
		i := 1
		closed := false
		for i < len(v) {
			c := v[i]
			if c == '\\' {
				if i+1 >= len(v) {
					return "", errOf(core.ErrInvalidArgument, "unterminated escape")
				}
				i++
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				case '$':
					b.WriteByte('$')
				default:
					return "", errOf(core.ErrInvalidArgument, "unsupported escape")
				}
				i++
				continue
			}
			if c == '"' {
				closed = true
				i++
				break
			}
			b.WriteByte(c)
			i++
		}
		if !closed {
			return "", errOf(core.ErrInvalidArgument, "unterminated double-quoted value")
		}
		tail := strings.TrimSpace(v[i:])
		if tail != "" && !strings.HasPrefix(tail, "#") {
			return "", errOf(core.ErrInvalidArgument, "trailing characters after quoted value")
		}
		return b.String(), nil
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", errOf(core.ErrInvalidArgument, "unterminated single-quoted value")
		}
		val := v[1 : 1+end]
		tail := strings.TrimSpace(v[2+end:])
		if tail != "" && !strings.HasPrefix(tail, "#") {
			return "", errOf(core.ErrInvalidArgument, "trailing characters after quoted value")
		}
		return val, nil
	default:
		cut := len(v)
		for i := 0; i < len(v); i++ {
			if v[i] == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
				cut = i
				break
			}
		}
		return strings.TrimRight(v[:cut], " \t"), nil
	}
}
