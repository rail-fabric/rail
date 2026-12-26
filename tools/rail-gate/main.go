// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

const versionString = "rail-gate 1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: rail-gate <verify|verify-range|verify-staged|verify-push|install-hooks|version|help> [flags]")
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, versionString)
		return 0
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "rail-gate verify --repo <dir> [--base <commit>] [--head <commit>] [--json]")
		fmt.Fprintln(stdout, "rail-gate verify-range --repo <dir> --base <commit> --head <commit> [--allow-merge-commits|--merge-group] [--json]")
		fmt.Fprintln(stdout, "rail-gate verify-staged --repo <dir> [--json]")
		fmt.Fprintln(stdout, "rail-gate verify-push --repo <dir> [--remote <name>] [--json]")
		fmt.Fprintln(stdout, "rail-gate install-hooks --repo <dir> [--force] [--json]")
		fmt.Fprintln(stdout, "rail-gate version")
		return 0
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", ".", "repository path")
		base := fs.String("base", "", "base commit")
		head := fs.String("head", "HEAD", "head commit")
		jsonOut := fs.Bool("json", false, "emit JSON verdict")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "unexpected positional arguments")
			return 2
		}
		v, code := VerifyCommit(*repo, *base, *head)
		return emit(v, code, *jsonOut, stdout, stderr)
	case "verify-range":
		fs := flag.NewFlagSet("verify-range", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", ".", "repository path")
		base := fs.String("base", "", "base commit id")
		head := fs.String("head", "", "head commit id")
		allowMerges := fs.Bool("allow-merge-commits", false, "skip merge commits in the range")
		mergeGroup := fs.Bool("merge-group", false, "verify non-merge commits in a GitHub merge_group range")
		jsonOut := fs.Bool("json", false, "emit JSON verdict")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "unexpected positional arguments")
			return 2
		}
		if *base == "" || *head == "" {
			fmt.Fprintln(stderr, "verify-range requires --base and --head")
			return 2
		}
		if *mergeGroup && *allowMerges {
			fmt.Fprintln(stderr, "--merge-group and --allow-merge-commits are mutually exclusive")
			return 2
		}
		var v Verdict
		var code int
		if *mergeGroup {
			v, code = VerifyMergeGroupRange(*repo, *base, *head)
		} else {
			v, code = VerifyRange(*repo, *base, *head, *allowMerges)
		}
		return emit(v, code, *jsonOut, stdout, stderr)
	case "verify-staged":
		fs := flag.NewFlagSet("verify-staged", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", ".", "repository path")
		jsonOut := fs.Bool("json", false, "emit JSON verdict")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "unexpected positional arguments")
			return 2
		}
		v, code := VerifyStaged(*repo)
		return emit(v, code, *jsonOut, stdout, stderr)
	case "verify-push":
		fs := flag.NewFlagSet("verify-push", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", ".", "repository path")
		remote := fs.String("remote", "", "remote name")
		jsonOut := fs.Bool("json", false, "emit JSON verdict")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "unexpected positional arguments")
			return 2
		}
		v, code := VerifyPush(*repo, *remote, stdin)
		return emit(v, code, *jsonOut, stdout, stderr)
	case "install-hooks":
		fs := flag.NewFlagSet("install-hooks", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", ".", "repository path")
		force := fs.Bool("force", false, "overwrite different existing hooks")
		jsonOut := fs.Bool("json", false, "emit JSON verdict")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "unexpected positional arguments")
			return 2
		}
		v, code := InstallHooks(*repo, *force, "")
		return emit(v, code, *jsonOut, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func emit(v Verdict, code int, jsonOut bool, stdout, stderr io.Writer) int {
	if v.Specs == nil {
		v.Specs = []SpecSummary{}
	}
	if v.Reasons == nil {
		v.Reasons = []Reason{}
	}
	if jsonOut {
		b, err := json.Marshal(v)
		if err != nil {
			fmt.Fprintln(stderr, "cannot encode verdict")
			return 3
		}
		_, _ = stdout.Write(append(b, '\n'))
		return code
	}
	if v.Verdict == "PASS" {
		fmt.Fprintf(stdout, "PASS %s change=%s gate=%s files=%d\n", v.Code, v.ChangeID, v.Gate, v.FilesChecked)
		return code
	}
	detail := ""
	if len(v.Reasons) > 0 {
		detail = v.Reasons[0].Code + ": " + v.Reasons[0].Detail
	}
	fmt.Fprintf(stderr, "REJECT %s\n", detail)
	return code
}
