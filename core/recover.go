// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"os"
	"path/filepath"
)

// SPEC-027 crash-consistency inspection and tail repair.
type WALInspection struct {
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	OK            bool   `json:"ok"`
	Entries       uint64 `json:"entries"`
	ValidBytes    int64  `json:"valid_bytes"`
	TornTailBytes int64  `json:"torn_tail_bytes"`
	CorruptOffset int64  `json:"corrupt_offset"`
	Code          string `json:"code,omitempty"`
	Detail        string `json:"detail,omitempty"`
	Repairable    bool   `json:"repairable"`
}

type StateInspection struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	OK      bool   `json:"ok"`
	Records int    `json:"records"`
	Code    string `json:"code,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type WorkspaceRecovery struct {
	Workspace     string          `json:"workspace"`
	OK            bool            `json:"ok"`
	WAL           []WALInspection `json:"wal"`
	EscrowTickets StateInspection `json:"escrow_tickets"`
	Delegation    StateInspection `json:"delegation"`
	Issues        []RecoveryIssue `json:"issues"`
}

type RecoveryIssue struct {
	Component  string `json:"component"`
	Path       string `json:"path"`
	Code       string `json:"code"`
	Detail     string `json:"detail"`
	Repairable bool   `json:"repairable"`
}

// InspectWALFile performs a read-only WAL validation without modifying bytes.
func InspectWALFile(path string) WALInspection {
	ins := WALInspection{Path: path, OK: true}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ins
	}
	if err != nil {
		ins.Exists = true
		ins.OK = false
		ins.Code = ErrWALIOError
		ins.Detail = "wal read failed"
		return ins
	}
	ins.Exists = true
	_, report, perr := parseWALBytes(data, WALMaxPayload)
	ins.Entries = report.Entries
	ins.ValidBytes = report.ValidBytes
	ins.TornTailBytes = report.TornTailBytes
	ins.CorruptOffset = report.CorruptOffset
	if perr != nil {
		ins.OK = false
		ins.Code = perr.Code
		ins.Detail = perr.Detail
		return ins
	}
	if report.TornTailBytes > 0 {
		ins.OK = false
		ins.Code = ErrWALTornTail
		ins.Detail = "wal torn tail present"
		ins.Repairable = true
		return ins
	}
	return ins
}

// RepairWALTail truncates an incomplete trailing WAL frame while preserving
// every intact prior frame. Mid-log corruption is never repaired here.
func RepairWALTail(path string) (WALInspection, *Error) {
	ins := InspectWALFile(path)
	if !ins.Exists {
		return ins, nil
	}
	if ins.OK {
		return ins, nil
	}
	if !ins.Repairable || ins.Code != ErrWALTornTail {
		return ins, errCode(ErrWALCorrupt, "wal corruption is not a repairable torn tail")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return ins, errCode(ErrWALIOError, "wal open failed")
	}
	if terr := f.Truncate(ins.ValidBytes); terr != nil {
		_ = f.Close()
		return ins, errCode(ErrWALIOError, "wal truncate failed")
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		return ins, errCode(ErrWALIOError, "wal truncate sync failed")
	}
	_ = f.Close()
	return InspectWALFile(path), nil
}

// InspectEscrowTicketsFile validates the checksummed escrow ticket store.
func InspectEscrowTicketsFile(path string) StateInspection {
	ins := StateInspection{Path: path, OK: true}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ins
	}
	if err != nil {
		ins.Exists = true
		ins.OK = false
		ins.Code = ErrAuthorityStateIO
		ins.Detail = "escrow ticket read failed"
		return ins
	}
	ins.Exists = true
	st, derr := decodeEscrowTicketState(raw)
	if derr != nil {
		ins.OK = false
		ins.Code = derr.Code
		ins.Detail = derr.Detail
		return ins
	}
	ins.Records = len(st.Tickets)
	return ins
}

// InspectDelegationFile validates the checksummed delegation store.
func InspectDelegationFile(path string) StateInspection {
	ins := StateInspection{Path: path, OK: true}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ins
	}
	if err != nil {
		ins.Exists = true
		ins.OK = false
		ins.Code = ErrAuthorityStateIO
		ins.Detail = "delegation state read failed"
		return ins
	}
	ins.Exists = true
	st, derr := decodeDelegationState(raw)
	if derr != nil {
		ins.OK = false
		ins.Code = derr.Code
		ins.Detail = derr.Detail
		return ins
	}
	ins.Records = len(st.Leases)
	return ins
}

// InspectWorkspace inspects .rail WAL files, escrow tickets, and delegation
// state deterministically without modifying anything.
func InspectWorkspace(baseDir string) WorkspaceRecovery {
	out := WorkspaceRecovery{Workspace: baseDir, OK: true, WAL: []WALInspection{}, Issues: []RecoveryIssue{}}
	walPaths := []string{
		filepath.Join(baseDir, ".rail", "cli.wal"),
		filepath.Join(baseDir, ".rail", "receipts", "serve.wal"),
	}
	for _, p := range walPaths {
		ins := InspectWALFile(p)
		out.WAL = append(out.WAL, ins)
		if ins.Exists && !ins.OK {
			out.Issues = append(out.Issues, RecoveryIssue{
				Component: "wal", Path: p, Code: ins.Code, Detail: ins.Detail, Repairable: ins.Repairable,
			})
		}
	}
	out.EscrowTickets = InspectEscrowTicketsFile(filepath.Join(baseDir, ".rail", "escrow-tickets.json"))
	if out.EscrowTickets.Exists && !out.EscrowTickets.OK {
		out.Issues = append(out.Issues, RecoveryIssue{
			Component: "escrow_tickets", Path: out.EscrowTickets.Path,
			Code: out.EscrowTickets.Code, Detail: out.EscrowTickets.Detail,
		})
	}
	out.Delegation = InspectDelegationFile(filepath.Join(baseDir, ".rail", "delegations.json"))
	if out.Delegation.Exists && !out.Delegation.OK {
		out.Issues = append(out.Issues, RecoveryIssue{
			Component: "delegation", Path: out.Delegation.Path,
			Code: out.Delegation.Code, Detail: out.Delegation.Detail,
		})
	}
	out.OK = len(out.Issues) == 0
	return out
}
