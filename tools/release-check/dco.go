// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
var signoffRe = regexp.MustCompile(`(?mi)^Signed-off-by:\s*(.+?)\s*<([^<>\s]+)>\s*$`)

func gitOutput(repo string, args ...string) (string, error) {
	full := append([]string{"-C", repo}, args...)
	out, err := exec.Command("git", full...).Output()
	return string(out), err
}

func checkDCO(repo, base, head string) *result {
	res := newResult("dco")
	if !shaRe.MatchString(base) {
		res.reject("BASE_INVALID")
		return res
	}
	if !shaRe.MatchString(head) {
		res.reject("HEAD_INVALID")
		return res
	}
	out, err := gitOutput(repo, "rev-list", "--no-merges", base+".."+head)
	if err != nil {
		res.reject("GIT_RANGE_INVALID")
		return res
	}
	commits := []string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) != "" {
			commits = append(commits, strings.TrimSpace(line))
		}
	}
	if len(commits) == 0 {
		res.reject("NO_COMMITS_IN_RANGE")
		res.Details = map[string]any{"commits_checked": 0}
		return res
	}
	checked := 0
	for _, sha := range commits {
		info, ierr := gitOutput(repo, "show", "-s", "--format=%an%x00%ae%x00%B", sha)
		if ierr != nil {
			res.reject("GIT_COMMIT_READ_ERROR " + sha)
			continue
		}
		parts := strings.SplitN(info, "\x00", 3)
		if len(parts) != 3 {
			res.reject("GIT_COMMIT_FORMAT_INVALID " + sha)
			continue
		}
		email := strings.TrimSpace(parts[1])
		body := parts[2]
		signed := false
		for _, m := range signoffRe.FindAllStringSubmatch(body, -1) {
			if strings.EqualFold(strings.TrimSpace(m[2]), email) {
				signed = true
			}
		}
		if !signed {
			res.reject("DCO_MISSING " + sha)
		}
		filesOut, ferr := gitOutput(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha)
		if ferr != nil {
			res.reject("GIT_DIFF_READ_ERROR " + sha)
			continue
		}
		touchesCore := false
		for _, f := range strings.Split(strings.TrimSpace(filesOut), "\n") {
			f = strings.TrimSpace(f)
			if strings.HasPrefix(f, "core/") {
				touchesCore = true
				break
			}
		}
		if touchesCore {
			cla := false
			for _, line := range strings.Split(body, "\n") {
				if strings.TrimSpace(line) == "Rail-CLA: v1" {
					cla = true
					break
				}
			}
			if !cla {
				res.reject("CLA_MISSING " + sha)
			}
		}
		checked++
	}
	res.Details = map[string]any{"commits_checked": checked}
	sort.Strings(res.Reasons)
	return res
}

func runDCO(args []string) int {
	fs := flag.NewFlagSet("dco", flag.ContinueOnError)
	repo := addRepoFlag(fs)
	base := fs.String("base", "", "base commit")
	head := fs.String("head", "", "head commit")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	if *base == "" || *head == "" {
		res := newResult("dco")
		res.reject("BASE_OR_HEAD_MISSING")
		res.emit(*jsonOut)
		return 2
	}
	res := checkDCO(*repo, *base, *head)
	res.emit(*jsonOut)
	if res.Verdict == "PASS" {
		return 0
	}
	return 1
}
