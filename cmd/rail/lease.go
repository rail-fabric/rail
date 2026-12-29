// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rail/core"
)

func delegationStorePath(baseDir string) string {
	return filepath.Join(baseDir, ".rail", "delegations.json")
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runLease(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: lease delegate|issue|list|revoke [flags]")
		return exitUsage
	}
	switch args[0] {
	case "delegate":
		return runLeaseDelegate(args[1:], false)
	case "issue":
		return runLeaseDelegate(args[1:], true)
	case "list":
		return runLeaseList(args[1:])
	case "revoke":
		return runLeaseRevoke(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "USAGE: lease delegate|issue|list|revoke [flags]")
		return exitUsage
	}
}

func runLeaseDelegate(args []string, rootIssue bool) int {
	fs := flag.NewFlagSet("lease delegate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	parent := fs.String("parent", "", "parent lease id or root")
	spendLimit := fs.Uint64("spend-limit", 0, "child spend limit in micros")
	ttl := fs.Duration("ttl", 0, "child lease ttl (e.g. 30s, 5m)")
	var scopes stringList
	var methods stringList
	fs.Var(&scopes, "scope", "allowed scope pattern (repeatable)")
	fs.Var(&methods, "method", "allowed HTTP method (repeatable)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	if rootIssue && *parent == "" {
		*parent = "root"
	}
	if *parent == "" || *spendLimit == 0 || *ttl <= 0 {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": --parent, --spend-limit, and --ttl are required")
		return exitUsage
	}
	ttlMs := uint64((*ttl + time.Millisecond - 1) / time.Millisecond)
	lease, err := core.DelegateLease(delegationStorePath(*workspace), *parent, *spendLimit, ttlMs, scopes, methods, uint64(time.Now().UnixMilli()), core.MaxDelegationDepth)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(lease)
	} else {
		fmt.Printf("lease_id=%s parent=%s depth=%d spend_limit_micros=%d expires_at_unix_ms=%d\n",
			lease.LeaseID, lease.ParentLeaseID, lease.DelegationDepth, lease.SpendLimitMicros, lease.ExpiresAtUnixMs)
	}
	return exitOK
}

func runLeaseList(args []string) int {
	fs := flag.NewFlagSet("lease list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	leases, err := core.ListDelegationLeases(delegationStorePath(*workspace))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(map[string]any{"leases": leases})
		return exitOK
	}
	for _, l := range leases {
		fmt.Printf("lease_id=%s parent=%s depth=%d status=%s remaining=%d\n",
			l.LeaseID, l.ParentLeaseID, l.DelegationDepth, l.Status, l.RemainingBudgetMicros)
	}
	return exitOK
}

func runLeaseRevoke(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "USAGE: lease revoke <id> [--reason TEXT] [--workspace D] [--json]")
		return exitUsage
	}
	id := args[0]
	fs := flag.NewFlagSet("lease revoke", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	reason := fs.String("reason", "revoked", "revocation reason")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	n, err := core.RevokeDelegationLease(delegationStorePath(*workspace), id, *reason, uint64(time.Now().UnixMilli()))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Code+": "+sanitizeTerminal(err.Detail))
		return exitVerify
	}
	if *jsonOut {
		emitJSON(map[string]any{"revoked": n})
	} else {
		fmt.Printf("revoked=%d\n", n)
	}
	return exitOK
}
