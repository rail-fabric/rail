// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// SPEC-025 Tier 1 time-delayed autonomous escrow ticket store.
//
// Tickets are persisted in a checksummed JSON envelope and shared between the
// serve process (which records and auto-releases tickets) and the CLI (which
// lists, vetoes, approves, and polls them). Cross-process updates are
// serialized with a short-lived lock file and atomic renames.
const (
	escrowTicketMagic   = "RAILETK1"
	escrowTicketHeader  = 16
	escrowTicketTrailer = 32
	escrowTicketMaxSize = 16 << 20
	escrowTicketMaxList = 4096

	EscrowStatusPending      = "PENDING"
	EscrowStatusApproved     = "APPROVED"
	EscrowStatusVetoed       = "VETOED"
	EscrowStatusAutoReleased = "AUTO_RELEASED"
	EscrowStatusFrozen       = "FROZEN"
	EscrowStatusExpired      = "EXPIRED"
)

// EscrowTicket is the deterministic escrow ticket record.
type EscrowTicket struct {
	EscrowID           string `json:"escrow_id"`
	RequestDigest      string `json:"request_digest"`
	IdempotencyKey     string `json:"idempotency_key"`
	WorkloadID         string `json:"workload_id"`
	Scope              string `json:"scope"`
	ResourceID         uint64 `json:"resource_id"`
	AmountMinor        int64  `json:"amount_minor"`
	FencingToken       uint64 `json:"fencing_token"`
	PolicyEpoch        uint64 `json:"policy_epoch"`
	AuthorityEpoch     uint64 `json:"authority_epoch"`
	CreatedMonoNs      uint64 `json:"created_mono_ns"`
	ReleaseAtUnixMs    uint64 `json:"release_at_unix_ms"`
	AutoReleaseAfterMs uint64 `json:"auto_release_after_ms"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	VetoedAtUnixMs     uint64 `json:"vetoed_at_unix_ms,omitempty"`
	ResolvedAtUnixMs   uint64 `json:"resolved_at_unix_ms,omitempty"`
	ReceiptSeq         uint64 `json:"receipt_seq,omitempty"`
	ReceiptFile        string `json:"receipt_file,omitempty"`
	Decision           string `json:"decision,omitempty"`
	EscrowResolution   string `json:"escrow_resolution,omitempty"`
	// Clearing statement template captured at escrow time.
	Method                  uint8  `json:"method"`
	Host                    string `json:"host"`
	Port                    uint16 `json:"port"`
	Path                    string `json:"path"`
	HeadersDigest           string `json:"headers_digest"`
	ContentDigest           string `json:"content_digest"`
	BodyLen                 uint64 `json:"body_len"`
	ActionDigest            string `json:"action_digest"`
	PolicyHash              string `json:"policy_hash"`
	AttestationLevel        uint8  `json:"attestation_level"`
	AttestationMeasurement  string `json:"attestation_measurement"`
	AttestationResultDigest string `json:"attestation_result_digest"`
	CredentialHeader        string `json:"credential_header"`
	RequestBindingDigest    string `json:"request_binding_digest"`
	IssuedAtMs              uint64 `json:"issued_at_ms"`
	ExpMs                   uint64 `json:"exp_ms"`
}

// EscrowTicketID derives the deterministic 32-hex escrow ticket id.
func EscrowTicketID(requestDigest [32]byte, idem [16]byte) string {
	h := sha256.New()
	h.Write([]byte("RAIL-ESCROW-ID-V1"))
	h.Write(requestDigest[:])
	h.Write(idem[:])
	var out [32]byte
	h.Sum(out[:0])
	return hex.EncodeToString(out[:16])
}

type escrowTicketState struct {
	Version int            `json:"version"`
	Tickets []EscrowTicket `json:"tickets"`
}

func encodeEscrowTicketState(st *escrowTicketState) ([]byte, *Error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "escrow ticket encode")
	}
	if len(payload) > escrowTicketMaxSize {
		return nil, errCode(ErrResourceExhausted, "escrow ticket state too large")
	}
	out := make([]byte, escrowTicketHeader+len(payload)+escrowTicketTrailer)
	copy(out[:8], escrowTicketMagic)
	binary.LittleEndian.PutUint64(out[8:16], uint64(len(payload)))
	copy(out[16:16+len(payload)], payload)
	sum := sha256.Sum256(out[:16+len(payload)])
	copy(out[16+len(payload):], sum[:])
	return out, nil
}

func decodeEscrowTicketState(raw []byte) (*escrowTicketState, *Error) {
	if len(raw) < escrowTicketHeader+escrowTicketTrailer || len(raw) > escrowTicketMaxSize+escrowTicketHeader+escrowTicketTrailer {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state length")
	}
	if string(raw[:8]) != escrowTicketMagic {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state magic")
	}
	n := binary.LittleEndian.Uint64(raw[8:16])
	if n == 0 || n > escrowTicketMaxSize || int(n)+escrowTicketHeader+escrowTicketTrailer != len(raw) {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state payload length")
	}
	sum := sha256.Sum256(raw[:16+int(n)])
	if !bytes.Equal(sum[:], raw[16+int(n):]) {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state checksum")
	}
	dec := json.NewDecoder(bytes.NewReader(raw[16 : 16+int(n)]))
	dec.DisallowUnknownFields()
	var st escrowTicketState
	if err := dec.Decode(&st); err != nil {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state trailing data")
	}
	if st.Version != 1 || len(st.Tickets) > escrowTicketMaxList {
		return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state version")
	}
	for _, t := range st.Tickets {
		if len(t.EscrowID) != 32 || len(t.RequestDigest) != 64 || len(t.IdempotencyKey) != 32 {
			return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state fields")
		}
		switch t.Status {
		case EscrowStatusPending, EscrowStatusApproved, EscrowStatusVetoed,
			EscrowStatusAutoReleased, EscrowStatusFrozen, EscrowStatusExpired:
		default:
			return nil, errCode(ErrAuthorityStateCorrupt, "escrow ticket state status")
		}
	}
	return &st, nil
}

var escrowStoreMu sync.Mutex

func lockEscrowStore(path string) (func(), *Error) {
	lockPath := path + ".lock"
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errCode(ErrAuthorityStateIO, "escrow ticket lock directory")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if time.Now().After(deadline) {
			return nil, errCode(ErrAuthorityStateIO, "escrow ticket lock timeout")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func loadEscrowTicketsLocked(path string) (*escrowTicketState, *Error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &escrowTicketState{Version: 1}, nil
	}
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "cannot read escrow ticket state")
	}
	return decodeEscrowTicketState(raw)
}

func saveEscrowTicketsLocked(path string, st *escrowTicketState) *Error {
	raw, err := encodeEscrowTicketState(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, terr := os.CreateTemp(dir, ".escrow-tickets-*")
	if terr != nil {
		return errCode(ErrAuthorityStateIO, "cannot create escrow ticket temp")
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, werr := tmp.Write(raw); werr != nil {
		_ = tmp.Close()
		return errCode(ErrAuthorityStateIO, "cannot write escrow ticket state")
	}
	if serr := tmp.Sync(); serr != nil {
		_ = tmp.Close()
		return errCode(ErrAuthorityStateIO, "cannot sync escrow ticket state")
	}
	if cerr := tmp.Close(); cerr != nil {
		return errCode(ErrAuthorityStateIO, "cannot close escrow ticket state")
	}
	if rerr := os.Rename(tmpName, path); rerr != nil {
		return errCode(ErrAuthorityStateIO, "cannot replace escrow ticket state")
	}
	cleanup = false
	return nil
}

func withEscrowStore(path string, fn func(st *escrowTicketState) *Error) *Error {
	if strings.TrimSpace(path) == "" {
		return errCode(ErrInvalidArgument, "escrow ticket store path required")
	}
	escrowStoreMu.Lock()
	defer escrowStoreMu.Unlock()
	unlock, lerr := lockEscrowStore(path)
	if lerr != nil {
		return lerr
	}
	defer unlock()
	st, err := loadEscrowTicketsLocked(path)
	if err != nil {
		return err
	}
	if fnErr := fn(st); fnErr != nil {
		return fnErr
	}
	return saveEscrowTicketsLocked(path, st)
}

// CreateEscrowTicket inserts a PENDING ticket or returns the existing ticket
// with the same deterministic escrow id and request digest.
func CreateEscrowTicket(path string, t EscrowTicket) (*EscrowTicket, *Error) {
	if len(t.EscrowID) != 32 || len(t.RequestDigest) != 64 || len(t.IdempotencyKey) != 32 {
		return nil, errCode(ErrInvalidArgument, "escrow ticket identifiers")
	}
	if t.AutoReleaseAfterMs < 100 || t.AutoReleaseAfterMs > 86400000 {
		return nil, errCode(ErrInvalidArgument, "escrow ticket auto release bound")
	}
	t.Status = EscrowStatusPending
	var out EscrowTicket
	err := withEscrowStore(path, func(st *escrowTicketState) *Error {
		for i := range st.Tickets {
			if st.Tickets[i].EscrowID == t.EscrowID {
				if st.Tickets[i].RequestDigest != t.RequestDigest {
					return errCode(ErrEscrowInvalid, "escrow id collision")
				}
				out = st.Tickets[i]
				return nil
			}
		}
		if len(st.Tickets) >= escrowTicketMaxList {
			return errCode(ErrEscrowTableFull, "escrow ticket table full")
		}
		st.Tickets = append(st.Tickets, t)
		out = t
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListEscrowTickets returns all tickets sorted by release time then id.
func ListEscrowTickets(path string) ([]EscrowTicket, *Error) {
	if strings.TrimSpace(path) == "" {
		return nil, errCode(ErrInvalidArgument, "escrow ticket store path required")
	}
	escrowStoreMu.Lock()
	defer escrowStoreMu.Unlock()
	unlock, lerr := lockEscrowStore(path)
	if lerr != nil {
		return nil, lerr
	}
	defer unlock()
	st, err := loadEscrowTicketsLocked(path)
	if err != nil {
		return nil, err
	}
	out := append([]EscrowTicket(nil), st.Tickets...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].ReleaseAtUnixMs != out[j].ReleaseAtUnixMs {
			return out[i].ReleaseAtUnixMs < out[j].ReleaseAtUnixMs
		}
		return out[i].EscrowID < out[j].EscrowID
	})
	return out, nil
}

// GetEscrowTicket returns one ticket by id.
func GetEscrowTicket(path, id string) (*EscrowTicket, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 32 {
		return nil, errCode(ErrInvalidArgument, "escrow id must be 32 hex chars")
	}
	list, err := ListEscrowTickets(path)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].EscrowID == id {
			cp := list[i]
			return &cp, nil
		}
	}
	return nil, errCode(ErrEscrowNotFound, "escrow ticket not found")
}

// VetoEscrowTicket transitions a PENDING/FROZEN ticket to VETOED and blocks
// auto-release permanently.
func VetoEscrowTicket(path, id, reason string, nowMs uint64) (*EscrowTicket, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	reason = strings.TrimSpace(reason)
	if len(id) != 32 || reason == "" || len(reason) > 256 {
		return nil, errCode(ErrInvalidArgument, "escrow veto arguments")
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] > 0x7e {
			return nil, errCode(ErrInvalidArgument, "escrow veto reason")
		}
	}
	var out EscrowTicket
	err := withEscrowStore(path, func(st *escrowTicketState) *Error {
		for i := range st.Tickets {
			t := &st.Tickets[i]
			if t.EscrowID != id {
				continue
			}
			switch t.Status {
			case EscrowStatusVetoed:
				out = *t
				return nil
			case EscrowStatusPending, EscrowStatusApproved, EscrowStatusFrozen:
				t.Status = EscrowStatusVetoed
				t.Reason = reason
				t.VetoedAtUnixMs = nowMs
				t.ResolvedAtUnixMs = nowMs
				t.Decision = "DENY"
				t.EscrowResolution = "VETOED"
				out = *t
				return nil
			default:
				return errCode(ErrEscrowInvalid, "escrow ticket not vetoable")
			}
		}
		return errCode(ErrEscrowNotFound, "escrow ticket not found")
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ApproveEscrowTicket requests immediate release of a pending or frozen ticket.
func ApproveEscrowTicket(path, id string, nowMs uint64) (*EscrowTicket, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 32 {
		return nil, errCode(ErrInvalidArgument, "escrow id must be 32 hex chars")
	}
	var out EscrowTicket
	err := withEscrowStore(path, func(st *escrowTicketState) *Error {
		for i := range st.Tickets {
			t := &st.Tickets[i]
			if t.EscrowID != id {
				continue
			}
			switch t.Status {
			case EscrowStatusApproved, EscrowStatusAutoReleased:
				out = *t
				return nil
			case EscrowStatusPending, EscrowStatusFrozen:
				t.Status = EscrowStatusApproved
				t.Reason = ""
				out = *t
				return nil
			default:
				return errCode(ErrEscrowInvalid, "escrow ticket not approvable")
			}
		}
		return errCode(ErrEscrowNotFound, "escrow ticket not found")
	})
	if err != nil {
		return nil, err
	}
	_ = nowMs
	return &out, nil
}

// FreezeEscrowTicketsByScope freezes all PENDING/APPROVED tickets for a scope
// (velocity circuit trip) with deterministic reason VELOCITY_TRIPPED.
func FreezeEscrowTicketsByScope(path, scopeHex, reason string, nowMs uint64) (int, *Error) {
	if strings.TrimSpace(path) == "" {
		return 0, nil
	}
	if reason == "" {
		reason = "VELOCITY_TRIPPED"
	}
	scopeHex = strings.ToLower(strings.TrimSpace(scopeHex))
	n := 0
	err := withEscrowStore(path, func(st *escrowTicketState) *Error {
		for i := range st.Tickets {
			t := &st.Tickets[i]
			if t.Scope != scopeHex {
				continue
			}
			if t.Status == EscrowStatusPending || t.Status == EscrowStatusApproved {
				t.Status = EscrowStatusFrozen
				t.Reason = reason
				t.ResolvedAtUnixMs = nowMs
				n++
			}
		}
		return nil
	})
	return n, err
}

// ResolveEscrowTicket records the terminal auto-release or veto state.
func ResolveEscrowTicket(path, id, status, decision, resolution string, receiptSeq uint64, receiptFile string, nowMs uint64) (*EscrowTicket, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 32 {
		return nil, errCode(ErrInvalidArgument, "escrow id must be 32 hex chars")
	}
	var out EscrowTicket
	err := withEscrowStore(path, func(st *escrowTicketState) *Error {
		for i := range st.Tickets {
			t := &st.Tickets[i]
			if t.EscrowID != id {
				continue
			}
			t.Status = status
			t.Decision = decision
			t.EscrowResolution = resolution
			t.ReceiptSeq = receiptSeq
			t.ReceiptFile = receiptFile
			t.ResolvedAtUnixMs = nowMs
			out = *t
			return nil
		}
		return errCode(ErrEscrowNotFound, "escrow ticket not found")
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DueEscrowTickets returns tickets that are eligible for release at nowMs:
// PENDING tickets whose release_at_unix_ms has elapsed, plus APPROVED tickets.
func DueEscrowTickets(path string, nowMs uint64) ([]EscrowTicket, *Error) {
	list, err := ListEscrowTickets(path)
	if err != nil {
		return nil, err
	}
	out := make([]EscrowTicket, 0, 4)
	for _, t := range list {
		if t.Status == EscrowStatusApproved || (t.Status == EscrowStatusPending && nowMs >= t.ReleaseAtUnixMs) {
			out = append(out, t)
		}
	}
	return out, nil
}

// EscrowTicketStatement rebuilds the clearing statement template with the
// resolution extension metadata (decision + escrow_resolution).
func EscrowTicketStatement(t *EscrowTicket, issuedAtMs, expMs uint64, resolution string) (*ClearingStatement, *Error) {
	if t == nil {
		return nil, errCode(ErrInvalidArgument, "escrow ticket required")
	}
	parse32 := func(s string) ([32]byte, *Error) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return [32]byte{}, errCode(ErrMalformed, "escrow ticket digest")
		}
		var out [32]byte
		copy(out[:], b)
		return out, nil
	}
	parse16 := func(s string) ([16]byte, *Error) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 16 {
			return [16]byte{}, errCode(ErrMalformed, "escrow ticket identifier")
		}
		var out [16]byte
		copy(out[:], b)
		return out, nil
	}
	hd, err := parse32(t.HeadersDigest)
	if err != nil {
		return nil, err
	}
	cd, err := parse32(t.ContentDigest)
	if err != nil {
		return nil, err
	}
	ad, err := parse32(t.ActionDigest)
	if err != nil {
		return nil, err
	}
	ph, err := parse32(t.PolicyHash)
	if err != nil {
		return nil, err
	}
	am, err := parse32(t.AttestationMeasurement)
	if err != nil {
		return nil, err
	}
	ard, err := parse32(t.AttestationResultDigest)
	if err != nil {
		return nil, err
	}
	rd, err := parse32(t.RequestDigest)
	if err != nil {
		return nil, err
	}
	rb, err := parse32(t.RequestBindingDigest)
	if err != nil {
		return nil, err
	}
	wl, err := parse16(t.WorkloadID)
	if err != nil {
		return nil, err
	}
	idem, err := parse16(t.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	decision := "ALLOW"
	if resolution == "VETOED" {
		decision = "DENY"
	}
	return &ClearingStatement{
		Version: ClearingStatementVersion, ResourceID: t.ResourceID, Method: t.Method, Scheme: 1,
		Host: t.Host, Port: t.Port, Path: t.Path, HeadersDigest: hd, ContentDigest: cd,
		BodyLen: t.BodyLen, ActionDigest: ad, PolicyHash: ph, WorkloadID: wl,
		IdempotencyKey: idem, FencingToken: t.FencingToken, PolicyEpoch: t.PolicyEpoch,
		AuthorityEpoch: t.AuthorityEpoch, AttestationLevel: t.AttestationLevel,
		AttestationMeasurement: am, AttestationResultDigest: ard,
		CredentialHeader: t.CredentialHeader, RequestDigest: rd, RequestBindingDigest: rb,
		IssuedAtMs: issuedAtMs, ExpMs: expMs,
		ExtDecision: decision, ExtEscrowResolution: resolution,
	}, nil
}
