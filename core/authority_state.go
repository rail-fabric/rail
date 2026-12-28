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
)

// Durable MutationAuthority state for rail serve. The file is a small
// checksummed JSON envelope written atomically before egress; any truncation,
// corruption, unknown field, or invalid field fails closed on load.
const (
	authorityStateMagic   = "RAILAST1"
	authorityStateVersion = 1
	authorityStateHeader  = 16
	authorityStateTrailer = 32
	authorityStateMaxSize = 64 << 20
)

type authorityState struct {
	Version        int                       `json:"version"`
	PolicyHash     string                    `json:"policy_hash"`
	PolicyEpoch    uint64                    `json:"policy_epoch"`
	AuthorityEpoch uint64                    `json:"authority_epoch"`
	HighestToken   map[string]uint64         `json:"highest_token"`
	Rules2Usage    map[string]authorityUsage `json:"rules2_usage,omitempty"`
	RulesUsage     []authorityRuleUsage      `json:"rules_usage,omitempty"`
	Workloads      []authorityWorkloadState  `json:"workloads,omitempty"`
	Idem           []authorityIdemState      `json:"idempotency,omitempty"`
	Escrows        []authorityEscrowState    `json:"escrows,omitempty"`
	Circuits       []CircuitStatusEntry      `json:"circuits,omitempty"`
}

type authorityUsage struct {
	SpentMinor int64  `json:"spent_minor"`
	RateUsed   uint64 `json:"rate_used"`
}

type authorityRuleUsage struct {
	ResourceID uint64 `json:"resource_id"`
	SpentMinor int64  `json:"spent_minor"`
	RateUsed   uint64 `json:"rate_used"`
}

type authorityWorkloadState struct {
	WorkloadID   string `json:"workload_id"`
	LastSequence uint64 `json:"last_sequence"`
}

type authorityIdemState struct {
	Key             string `json:"key"`
	RequestDigest   string `json:"request_digest"`
	ActionDigest    string `json:"action_digest"`
	State           uint8  `json:"state"`
	FencingToken    uint64 `json:"fencing_token"`
	Response        string `json:"response"`
	ReceiptSeq      uint64 `json:"receipt_seq"`
	CreatedTick     uint64 `json:"created_tick"`
	AmountMinor     int64  `json:"amount_minor"`
	ResourceID      uint64 `json:"resource_id"`
	WorkloadID      string `json:"workload_id"`
	RequestSequence uint64 `json:"request_sequence"`
	PolicyEpoch     uint64 `json:"policy_epoch"`
	AuthorityEpoch  uint64 `json:"authority_epoch"`
	Applied         bool   `json:"applied"`
	Envelope        string `json:"envelope,omitempty"`
}

type authorityEscrowState struct {
	RequestDigest   string `json:"request_digest"`
	IdempotencyKey  string `json:"idempotency_key"`
	FencingToken    uint64 `json:"fencing_token"`
	PolicyEpoch     uint64 `json:"policy_epoch"`
	AuthorityEpoch  uint64 `json:"authority_epoch"`
	ExpiresTick     uint64 `json:"expires_tick"`
	AmountMinor     int64  `json:"amount_minor"`
	ResourceID      uint64 `json:"resource_id"`
	WorkloadID      string `json:"workload_id"`
	RequestSequence uint64 `json:"request_sequence"`
	ActionDigest    string `json:"action_digest"`
	State           uint8  `json:"state"`
	ApprovalDigest  string `json:"approval_digest"`
	HasApproval     bool   `json:"has_approval"`
	Response        string `json:"response"`
}

func stateHex(b []byte) string { return hex.EncodeToString(b) }

func stateFixedHex(s string, n int) ([]byte, bool) {
	if len(s) != n*2 {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, false
	}
	return b, true
}

func (a *MutationAuthority) buildStateLocked() (*authorityState, *Error) {
	if a.policy == nil {
		return nil, errCode(ErrPolicyUnavailable, "authority state without policy")
	}
	snap := a.snap.Load()
	if snap == nil {
		return nil, errCode(ErrPolicyUnavailable, "authority state without snapshot")
	}
	st := &authorityState{
		Version:        authorityStateVersion,
		PolicyHash:     stateHex(a.policy.Hash[:]),
		PolicyEpoch:    a.policy.PolicyEpoch,
		AuthorityEpoch: a.policy.AuthorityEpoch,
		HighestToken:   map[string]uint64{},
	}
	for k, v := range a.highestToken {
		st.HighestToken[stateHexU64(k)] = v
	}
	if snap.Rules2 != nil {
		st.Rules2Usage = map[string]authorityUsage{}
		for k, v := range snap.Rules2.Usage {
			st.Rules2Usage[stateHexU64(k)] = authorityUsage{SpentMinor: v.SpentMinor, RateUsed: v.RateUsed}
		}
	} else {
		for i := 0; i < snap.RuleCount; i++ {
			r := snap.Rules[i]
			if r.SpentMinor != 0 || r.RateUsed != 0 {
				st.RulesUsage = append(st.RulesUsage, authorityRuleUsage{ResourceID: r.ResourceID, SpentMinor: r.SpentMinor, RateUsed: r.RateUsed})
			}
		}
	}
	for i := 0; i < snap.WorkloadCount; i++ {
		w := snap.Workloads[i]
		st.Workloads = append(st.Workloads, authorityWorkloadState{WorkloadID: stateHex(w.WorkloadID[:]), LastSequence: w.LastSequence})
	}
	for _, rec := range a.idem {
		st.Idem = append(st.Idem, authorityIdemState{
			Key: stateHex(rec.Key[:]), RequestDigest: stateHex(rec.RequestDigest[:]),
			ActionDigest: stateHex(rec.ActionDigest[:]), State: uint8(rec.State),
			FencingToken: rec.FencingToken, Response: stateHex(rec.Response[:]),
			ReceiptSeq: rec.ReceiptSeq, CreatedTick: rec.CreatedTick, AmountMinor: rec.AmountMinor,
			ResourceID: rec.ResourceID, WorkloadID: stateHex(rec.WorkloadID[:]),
			RequestSequence: rec.RequestSequence, PolicyEpoch: rec.PolicyEpoch,
			AuthorityEpoch: rec.AuthorityEpoch, Applied: rec.Applied, Envelope: stateHex(rec.Envelope),
		})
	}
	for _, esc := range a.escrows {
		st.Escrows = append(st.Escrows, authorityEscrowState{
			RequestDigest: stateHex(esc.RequestDigest[:]), IdempotencyKey: stateHex(esc.IdempotencyKey[:]),
			FencingToken: esc.FencingToken, PolicyEpoch: esc.PolicyEpoch, AuthorityEpoch: esc.AuthorityEpoch,
			ExpiresTick: esc.ExpiresTick, AmountMinor: esc.AmountMinor, ResourceID: esc.ResourceID,
			WorkloadID: stateHex(esc.WorkloadID[:]), RequestSequence: esc.RequestSequence,
			ActionDigest: stateHex(esc.ActionDigest[:]), State: uint8(esc.State),
			ApprovalDigest: stateHex(esc.ApprovalDigest[:]), HasApproval: esc.HasApproval,
			Response: stateHex(esc.Response[:]),
		})
	}
	if a.circuit != nil {
		st.Circuits = a.circuit.Status()
	}
	return st, nil
}

func stateHexU64(v uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return hex.EncodeToString(b[:])
}

func parseStateU64(s string) (uint64, bool) {
	b, ok := stateFixedHex(s, 8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

func encodeAuthorityState(st *authorityState) ([]byte, *Error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "authority state encode")
	}
	if len(payload) > authorityStateMaxSize {
		return nil, errCode(ErrResourceExhausted, "authority state too large")
	}
	out := make([]byte, authorityStateHeader+len(payload)+authorityStateTrailer)
	copy(out[:8], authorityStateMagic)
	binary.LittleEndian.PutUint64(out[8:16], uint64(len(payload)))
	copy(out[16:16+len(payload)], payload)
	sum := sha256.Sum256(out[:16+len(payload)])
	copy(out[16+len(payload):], sum[:])
	return out, nil
}

func decodeAuthorityState(raw []byte) (*authorityState, *Error) {
	if len(raw) < authorityStateHeader+authorityStateTrailer || len(raw) > authorityStateMaxSize+authorityStateHeader+authorityStateTrailer {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state length")
	}
	if string(raw[:8]) != authorityStateMagic {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state magic")
	}
	n := binary.LittleEndian.Uint64(raw[8:16])
	if n == 0 || n > authorityStateMaxSize || int(n)+authorityStateHeader+authorityStateTrailer != len(raw) {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state payload length")
	}
	payload := raw[16 : 16+int(n)]
	sum := sha256.Sum256(raw[:16+int(n)])
	if !bytes.Equal(sum[:], raw[16+int(n):]) {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state checksum")
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var st authorityState
	if err := dec.Decode(&st); err != nil {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state trailing data")
	}
	if st.Version != authorityStateVersion {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state version")
	}
	if _, ok := stateFixedHex(st.PolicyHash, 32); !ok || st.PolicyEpoch == 0 || st.AuthorityEpoch == 0 {
		return nil, errCode(ErrAuthorityStateCorrupt, "authority state policy binding")
	}
	for k, v := range st.HighestToken {
		if _, ok := parseStateU64(k); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state fencing key")
		}
		_ = v
	}
	for k, u := range st.Rules2Usage {
		if _, ok := parseStateU64(k); !ok || u.SpentMinor < 0 {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state usage")
		}
	}
	for _, w := range st.Workloads {
		if _, ok := stateFixedHex(w.WorkloadID, 16); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state workload")
		}
	}
	for _, rec := range st.Idem {
		if _, ok := stateFixedHex(rec.Key, 16); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency key")
		}
		if _, ok := stateFixedHex(rec.RequestDigest, 32); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency digest")
		}
		if _, ok := stateFixedHex(rec.ActionDigest, 32); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency action")
		}
		if _, ok := stateFixedHex(rec.Response, DecisionResponseSize); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency response")
		}
		if _, ok := stateFixedHex(rec.WorkloadID, 16); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency workload")
		}
		if rec.State < uint8(IdemPendingCommit) || rec.State > uint8(IdemAborted) || rec.AmountMinor < 0 {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency fields")
		}
		if rec.Envelope != "" {
			if b, derr := hex.DecodeString(rec.Envelope); derr != nil || len(b) > MaxEnvelopeSize {
				return nil, errCode(ErrAuthorityStateCorrupt, "authority state idempotency envelope")
			}
		}
	}
	for _, c := range st.Circuits {
		if c.Status != "TRIPPED" && c.Status != "OK" {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state circuit status")
		}
		if c.Scope != "" {
			if _, ok := stateFixedHex(c.Scope, 16); !ok {
				return nil, errCode(ErrAuthorityStateCorrupt, "authority state circuit scope")
			}
		} else if c.ResourceID == 0 {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state circuit target")
		}
	}
	for _, esc := range st.Escrows {
		if _, ok := stateFixedHex(esc.RequestDigest, 32); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow digest")
		}
		if _, ok := stateFixedHex(esc.IdempotencyKey, 16); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow key")
		}
		if _, ok := stateFixedHex(esc.ActionDigest, 32); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow action")
		}
		if _, ok := stateFixedHex(esc.ApprovalDigest, 32); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow approval")
		}
		if _, ok := stateFixedHex(esc.WorkloadID, 16); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow workload")
		}
		if _, ok := stateFixedHex(esc.Response, DecisionResponseSize); !ok {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow response")
		}
		if esc.State < uint8(EscrowPending) || esc.State > uint8(EscrowAborted) || esc.AmountMinor < 0 {
			return nil, errCode(ErrAuthorityStateCorrupt, "authority state escrow fields")
		}
	}
	return &st, nil
}

func loadAuthorityState(path string) (*authorityState, *Error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "cannot read authority state")
	}
	return decodeAuthorityState(raw)
}

func writeAuthorityState(path string, st *authorityState) *Error {
	raw, encErr := encodeAuthorityState(st)
	if encErr != nil {
		return encErr
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errCode(ErrAuthorityStateIO, "cannot create authority state directory")
	}
	tmp, err := os.CreateTemp(dir, ".authority-state-*")
	if err != nil {
		return errCode(ErrAuthorityStateIO, "cannot create authority state temp")
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return errCode(ErrAuthorityStateIO, "cannot write authority state")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errCode(ErrAuthorityStateIO, "cannot sync authority state")
	}
	if err := tmp.Close(); err != nil {
		return errCode(ErrAuthorityStateIO, "cannot close authority state")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errCode(ErrAuthorityStateIO, "cannot replace authority state")
	}
	cleanup = false
	return nil
}

func (a *MutationAuthority) restoreStateLocked(st *authorityState, snap *Snapshot) *Error {
	if st == nil {
		return nil
	}
	ph, _ := stateFixedHex(st.PolicyHash, 32)
	if !bytes.Equal(ph, a.policy.Hash[:]) || st.PolicyEpoch != a.policy.PolicyEpoch || st.AuthorityEpoch != a.policy.AuthorityEpoch {
		return errCode(ErrAuthorityStateCorrupt, "authority state policy mismatch")
	}
	a.highestToken = map[uint64]uint64{}
	for k, v := range st.HighestToken {
		id, ok := parseStateU64(k)
		if !ok {
			return errCode(ErrAuthorityStateCorrupt, "authority state fencing key")
		}
		a.highestToken[id] = v
	}
	if snap.Rules2 != nil {
		usage := make(map[uint64]Policy2Usage, len(st.Rules2Usage))
		for k, u := range st.Rules2Usage {
			id, ok := parseStateU64(k)
			if !ok {
				return errCode(ErrAuthorityStateCorrupt, "authority state usage key")
			}
			usage[id] = Policy2Usage{SpentMinor: u.SpentMinor, RateUsed: u.RateUsed}
		}
		snap.Rules2 = &Policy2Table{Rules: snap.Rules2.Rules, Usage: usage, Hash: snap.Rules2.Hash}
	} else {
		for _, u := range st.RulesUsage {
			for i := 0; i < snap.RuleCount; i++ {
				if snap.Rules[i].ResourceID == u.ResourceID {
					snap.Rules[i].SpentMinor = u.SpentMinor
					snap.Rules[i].RateUsed = u.RateUsed
				}
			}
		}
	}
	for _, w := range st.Workloads {
		b, _ := stateFixedHex(w.WorkloadID, 16)
		var id [16]byte
		copy(id[:], b)
		wi := snap.findWorkload(id)
		if wi >= 0 {
			snap.Workloads[wi].LastSequence = w.LastSequence
		} else if snap.WorkloadCount < MaxWorkloads {
			snap.Workloads[snap.WorkloadCount] = WorkloadState{WorkloadID: id, LastSequence: w.LastSequence}
			snap.WorkloadCount++
		} else {
			return errCode(ErrAuthorityStateCorrupt, "authority state workload overflow")
		}
	}
	a.idem = map[[16]byte]*idemRecord{}
	for _, rec := range st.Idem {
		kb, _ := stateFixedHex(rec.Key, 16)
		rd, _ := stateFixedHex(rec.RequestDigest, 32)
		ad, _ := stateFixedHex(rec.ActionDigest, 32)
		resp, _ := stateFixedHex(rec.Response, DecisionResponseSize)
		wb, _ := stateFixedHex(rec.WorkloadID, 16)
		var key, wl [16]byte
		var rdig, adig [32]byte
		var response DecisionResponse
		copy(key[:], kb)
		copy(wl[:], wb)
		copy(rdig[:], rd)
		copy(adig[:], ad)
		copy(response[:], resp)
		var env []byte
		if rec.Envelope != "" {
			env, _ = hex.DecodeString(rec.Envelope)
		}
		a.idem[key] = &idemRecord{
			Key: key, RequestDigest: rdig, ActionDigest: adig, State: IdemState(rec.State),
			FencingToken: rec.FencingToken, Response: response, ReceiptSeq: rec.ReceiptSeq,
			CreatedTick: rec.CreatedTick, AmountMinor: rec.AmountMinor, ResourceID: rec.ResourceID,
			WorkloadID: wl, RequestSequence: rec.RequestSequence, PolicyEpoch: rec.PolicyEpoch,
			AuthorityEpoch: rec.AuthorityEpoch, Applied: rec.Applied, Envelope: env,
		}
	}
	a.escrows = map[[16]byte]*escrowRecord{}
	for _, esc := range st.Escrows {
		rd, _ := stateFixedHex(esc.RequestDigest, 32)
		kb, _ := stateFixedHex(esc.IdempotencyKey, 16)
		ad, _ := stateFixedHex(esc.ActionDigest, 32)
		ap, _ := stateFixedHex(esc.ApprovalDigest, 32)
		wb, _ := stateFixedHex(esc.WorkloadID, 16)
		resp, _ := stateFixedHex(esc.Response, DecisionResponseSize)
		var key, wl [16]byte
		var rdig, adig, apdig [32]byte
		var response DecisionResponse
		copy(key[:], kb)
		copy(wl[:], wb)
		copy(rdig[:], rd)
		copy(adig[:], ad)
		copy(apdig[:], ap)
		copy(response[:], resp)
		a.escrows[key] = &escrowRecord{
			RequestDigest: rdig, IdempotencyKey: key, FencingToken: esc.FencingToken,
			PolicyEpoch: esc.PolicyEpoch, AuthorityEpoch: esc.AuthorityEpoch, ExpiresTick: esc.ExpiresTick,
			AmountMinor: esc.AmountMinor, ResourceID: esc.ResourceID, WorkloadID: wl,
			RequestSequence: esc.RequestSequence, ActionDigest: adig, State: EscrowState(esc.State),
			ApprovalDigest: apdig, HasApproval: esc.HasApproval, Response: response,
		}
	}
	if a.circuit != nil {
		a.circuit.RestoreStatus(st.Circuits)
	}
	return nil
}

func (a *MutationAuthority) persistLocked() *Error {
	if a.cfg.StatePath == "" || a.persistErr != nil {
		return a.persistErr
	}
	st, err := a.buildStateLocked()
	if err != nil {
		a.persistErr = err
		return err
	}
	if err := writeAuthorityState(a.cfg.StatePath, st); err != nil {
		a.persistErr = err
		return err
	}
	return nil
}

// ReadAuthorityCircuitStatus reads the persisted velocity circuit entries from
// an authority state file. A missing file returns an empty list.
func ReadAuthorityCircuitStatus(path string) ([]CircuitStatusEntry, *Error) {
	st, err := loadAuthorityState(path)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return []CircuitStatusEntry{}, nil
	}
	return append([]CircuitStatusEntry(nil), st.Circuits...), nil
}

// ResetAuthorityStateCircuit removes circuit trip entries for a lease scope
// (or all entries) from a persisted authority state file. It is used by the
// offline `rail circuit reset` path when no serve worker is running.
func ResetAuthorityStateCircuit(path, scope string) (bool, *Error) {
	st, err := loadAuthorityState(path)
	if err != nil {
		return false, err
	}
	if st == nil || len(st.Circuits) == 0 {
		return false, nil
	}
	kept := make([]CircuitStatusEntry, 0, len(st.Circuits))
	changed := false
	for _, c := range st.Circuits {
		// Remove entries attributed to the requested scope plus unscoped
		// legacy resource-slot entries (the in-memory ResetScope clears every
		// slot bucket for the reset as well).
		if scope == "" || scope == "all" || c.Scope == scope || (c.Scope == "" && c.ResourceID != 0) {
			changed = true
			continue
		}
		kept = append(kept, c)
	}
	if !changed {
		return false, nil
	}
	st.Circuits = kept
	if werr := writeAuthorityState(path, st); werr != nil {
		return false, werr
	}
	return true, nil
}

// ValidateAuthorityStateFile performs a read-only validation of a persisted
// authority state file. It returns (false, nil) when the file does not exist.
func ValidateAuthorityStateFile(path string) (bool, *Error) {
	st, err := loadAuthorityState(path)
	if err != nil {
		return false, err
	}
	return st != nil, nil
}
