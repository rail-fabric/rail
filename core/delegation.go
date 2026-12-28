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
	"strconv"
	"strings"
	"sync"
	"time"
)

// SPEC-026 autonomous sub-agent budget delegation.
const (
	MaxDelegationDepth      = 4
	DelegationStatusActive  = "ACTIVE"
	DelegationStatusRevoked = "REVOKED"
	DelegationStatusExpired = "EXPIRED"
	delegationMagic         = "RAILDEL1"
	delegationHeader        = 16
	delegationTrailer       = 32
	delegationMaxSize       = 16 << 20
	delegationMaxLeases     = 4096
)

// DelegationLease is one cryptographically attenuated child budget lease.
type DelegationLease struct {
	LeaseID               string   `json:"lease_id"`
	ParentLeaseID         string   `json:"parent_lease_id,omitempty"`
	SpendLimitMicros      uint64   `json:"spend_limit_micros"`
	ReservedMicros        uint64   `json:"reserved_micros"`
	SpentMicros           uint64   `json:"spent_micros"`
	RemainingBudgetMicros uint64   `json:"remaining_budget_micros"`
	ExpiresAtUnixMs       uint64   `json:"expires_at_unix_ms"`
	Scopes                []string `json:"scopes"`
	Methods               []string `json:"methods"`
	DelegationDepth       uint32   `json:"delegation_depth"`
	Status                string   `json:"status"`
	CreatedAtUnixMs       uint64   `json:"created_at_unix_ms"`
	RevokedAtUnixMs       uint64   `json:"revoked_at_unix_ms,omitempty"`
	RevokeReason          string   `json:"revoke_reason,omitempty"`
}

type delegationState struct {
	Version int               `json:"version"`
	Counter uint64            `json:"counter"`
	Leases  []DelegationLease `json:"leases"`
}

func encodeDelegationState(st *delegationState) ([]byte, *Error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "delegation state encode")
	}
	if len(payload) > delegationMaxSize {
		return nil, errCode(ErrResourceExhausted, "delegation state too large")
	}
	out := make([]byte, delegationHeader+len(payload)+delegationTrailer)
	copy(out[:8], delegationMagic)
	binary.LittleEndian.PutUint64(out[8:16], uint64(len(payload)))
	copy(out[16:16+len(payload)], payload)
	sum := sha256.Sum256(out[:16+len(payload)])
	copy(out[16+len(payload):], sum[:])
	return out, nil
}

func decodeDelegationState(raw []byte) (*delegationState, *Error) {
	if len(raw) < delegationHeader+delegationTrailer || len(raw) > delegationMaxSize+delegationHeader+delegationTrailer {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state length")
	}
	if string(raw[:8]) != delegationMagic {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state magic")
	}
	n := binary.LittleEndian.Uint64(raw[8:16])
	if n == 0 || n > delegationMaxSize || int(n)+delegationHeader+delegationTrailer != len(raw) {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state payload length")
	}
	sum := sha256.Sum256(raw[:16+int(n)])
	if !bytes.Equal(sum[:], raw[16+int(n):]) {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state checksum")
	}
	dec := json.NewDecoder(bytes.NewReader(raw[16 : 16+int(n)]))
	dec.DisallowUnknownFields()
	var st delegationState
	if err := dec.Decode(&st); err != nil {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state trailing data")
	}
	if st.Version != 1 || len(st.Leases) > delegationMaxLeases {
		return nil, errCode(ErrAuthorityStateCorrupt, "delegation state version")
	}
	for _, l := range st.Leases {
		if len(l.LeaseID) != 32 {
			return nil, errCode(ErrAuthorityStateCorrupt, "delegation lease id")
		}
		switch l.Status {
		case DelegationStatusActive, DelegationStatusRevoked, DelegationStatusExpired:
		default:
			return nil, errCode(ErrAuthorityStateCorrupt, "delegation lease status")
		}
	}
	return &st, nil
}

var delegationStoreMu sync.Mutex

func lockDelegationStore(path string) (func(), *Error) {
	lockPath := path + ".lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errCode(ErrAuthorityStateIO, "delegation lock directory")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if time.Now().After(deadline) {
			return nil, errCode(ErrAuthorityStateIO, "delegation lock timeout")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func loadDelegationLocked(path string) (*delegationState, *Error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &delegationState{Version: 1}, nil
	}
	if err != nil {
		return nil, errCode(ErrAuthorityStateIO, "cannot read delegation state")
	}
	return decodeDelegationState(raw)
}

func saveDelegationLocked(path string, st *delegationState) *Error {
	raw, err := encodeDelegationState(st)
	if err != nil {
		return err
	}
	tmp, terr := os.CreateTemp(filepath.Dir(path), ".delegations-*")
	if terr != nil {
		return errCode(ErrAuthorityStateIO, "cannot create delegation temp")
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
		return errCode(ErrAuthorityStateIO, "cannot write delegation state")
	}
	if serr := tmp.Sync(); serr != nil {
		_ = tmp.Close()
		return errCode(ErrAuthorityStateIO, "cannot sync delegation state")
	}
	if cerr := tmp.Close(); cerr != nil {
		return errCode(ErrAuthorityStateIO, "cannot close delegation state")
	}
	if rerr := os.Rename(tmpName, path); rerr != nil {
		return errCode(ErrAuthorityStateIO, "cannot replace delegation state")
	}
	cleanup = false
	return nil
}

func withDelegationStore(path string, fn func(st *delegationState) *Error) *Error {
	if strings.TrimSpace(path) == "" {
		return errCode(ErrInvalidArgument, "delegation store path required")
	}
	delegationStoreMu.Lock()
	defer delegationStoreMu.Unlock()
	unlock, lerr := lockDelegationStore(path)
	if lerr != nil {
		return lerr
	}
	defer unlock()
	st, err := loadDelegationLocked(path)
	if err != nil {
		return err
	}
	if fnErr := fn(st); fnErr != nil {
		return fnErr
	}
	return saveDelegationLocked(path, st)
}

func validDelegationScope(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validDelegationMethod(m string) (string, bool) {
	u := strings.ToUpper(strings.TrimSpace(m))
	switch u {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return u, true
	}
	return "", false
}

func scopeCovered(parent, child string) bool {
	if parent == child {
		return true
	}
	if strings.HasSuffix(parent, "*") {
		prefix := strings.TrimSuffix(parent, "*")
		return strings.HasPrefix(child, prefix)
	}
	return false
}

// DelegateLease creates an attenuated child lease. When parentLeaseID is
// "root" or empty, a root lease is issued with the requested limit/ttl.
// All attenuation checks and parent budget reservation are atomic.
func DelegateLease(path, parentLeaseID string, spendLimitMicros, ttlMs uint64, scopes, methods []string, nowMs uint64, maxDepth uint32) (*DelegationLease, *Error) {
	if spendLimitMicros == 0 || ttlMs == 0 || nowMs == 0 {
		return nil, errCode(ErrDelegationInvalid, "delegation limit, ttl, or time")
	}
	if maxDepth == 0 {
		maxDepth = MaxDelegationDepth
	}
	if maxDepth > MaxDelegationDepth {
		maxDepth = MaxDelegationDepth
	}
	if len(scopes) > 32 || len(methods) > 5 {
		return nil, errCode(ErrDelegationInvalid, "delegation scope or method count")
	}
	for _, s := range scopes {
		if !validDelegationScope(s) {
			return nil, errCode(ErrDelegationInvalid, "delegation scope")
		}
	}
	normMethods := make([]string, 0, len(methods))
	for _, m := range methods {
		nm, ok := validDelegationMethod(m)
		if !ok {
			return nil, errCode(ErrDelegationInvalid, "delegation method")
		}
		normMethods = append(normMethods, nm)
	}
	sort.Strings(normMethods)
	parentID := strings.ToLower(strings.TrimSpace(parentLeaseID))
	var out DelegationLease
	err := withDelegationStore(path, func(st *delegationState) *Error {
		if len(st.Leases) >= delegationMaxLeases {
			return errCode(ErrResourceExhausted, "delegation table full")
		}
		childScopes := append([]string(nil), scopes...)
		childMethods := append([]string(nil), normMethods...)
		var parent *DelegationLease
		depth := uint32(0)
		expiresAt := nowMs + ttlMs
		if parentID != "" && parentID != "root" {
			if len(parentID) != 32 {
				return errCode(ErrDelegationInvalid, "parent lease id")
			}
			for i := range st.Leases {
				if st.Leases[i].LeaseID == parentID {
					parent = &st.Leases[i]
					break
				}
			}
			if parent == nil {
				return errCode(ErrDelegationInvalid, "parent lease not found")
			}
			if parent.Status != DelegationStatusActive {
				return errCode(ErrDelegationInvalid, "parent lease not active")
			}
			if nowMs >= parent.ExpiresAtUnixMs {
				parent.Status = DelegationStatusExpired
				return errCode(ErrDelegationInvalid, "parent lease expired")
			}
			if spendLimitMicros > parent.RemainingBudgetMicros {
				return errCode(ErrDelegationInvalid, "child spend limit exceeds parent remaining budget")
			}
			if expiresAt > parent.ExpiresAtUnixMs {
				return errCode(ErrDelegationInvalid, "child expiry exceeds parent expiry")
			}
			depth = parent.DelegationDepth + 1
			if depth > maxDepth {
				return errCode(ErrDelegationInvalid, "delegation depth exceeded")
			}
			// Scope attenuation: child scopes must be covered by parent scopes.
			if len(childScopes) == 0 {
				childScopes = append([]string(nil), parent.Scopes...)
			} else if len(parent.Scopes) > 0 {
				for _, cs := range childScopes {
					covered := false
					for _, ps := range parent.Scopes {
						if scopeCovered(ps, cs) {
							covered = true
							break
						}
					}
					if !covered {
						return errCode(ErrDelegationInvalid, "child scope exceeds parent scope")
					}
				}
			}
			// Method attenuation: child methods must be subset of parent methods.
			if len(childMethods) == 0 {
				childMethods = append([]string(nil), parent.Methods...)
			} else if len(parent.Methods) > 0 {
				allowed := map[string]bool{}
				for _, pm := range parent.Methods {
					allowed[pm] = true
				}
				for _, cm := range childMethods {
					if !allowed[cm] {
						return errCode(ErrDelegationInvalid, "child method exceeds parent method")
					}
				}
			}
			// Atomically reserve parent budget.
			parent.RemainingBudgetMicros -= spendLimitMicros
			parent.ReservedMicros += spendLimitMicros
		} else {
			depth = 0
		}
		st.Counter++
		h := sha256.New()
		h.Write([]byte("RAIL-LEASE-ID-V1"))
		h.Write([]byte(parentID))
		var buf [24]byte
		binary.BigEndian.PutUint64(buf[0:8], spendLimitMicros)
		binary.BigEndian.PutUint64(buf[8:16], expiresAt)
		binary.BigEndian.PutUint64(buf[16:24], st.Counter)
		h.Write(buf[:])
		var sum [32]byte
		h.Sum(sum[:0])
		leaseID := hex.EncodeToString(sum[:16])
		out = DelegationLease{
			LeaseID: leaseID, ParentLeaseID: parentID, SpendLimitMicros: spendLimitMicros,
			RemainingBudgetMicros: spendLimitMicros, ExpiresAtUnixMs: expiresAt,
			Scopes: childScopes, Methods: childMethods, DelegationDepth: depth,
			Status: DelegationStatusActive, CreatedAtUnixMs: nowMs,
		}
		st.Leases = append(st.Leases, out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetDelegationLease returns one lease by id.
func GetDelegationLease(path, id string) (*DelegationLease, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	leases, err := ListDelegationLeases(path)
	if err != nil {
		return nil, err
	}
	for i := range leases {
		if leases[i].LeaseID == id {
			cp := leases[i]
			return &cp, nil
		}
	}
	return nil, errCode(ErrDelegationInvalid, "lease not found")
}

// ListDelegationLeases returns all leases in deterministic order.
func ListDelegationLeases(path string) ([]DelegationLease, *Error) {
	if strings.TrimSpace(path) == "" {
		return nil, errCode(ErrInvalidArgument, "delegation store path required")
	}
	delegationStoreMu.Lock()
	defer delegationStoreMu.Unlock()
	unlock, lerr := lockDelegationStore(path)
	if lerr != nil {
		return nil, lerr
	}
	defer unlock()
	st, err := loadDelegationLocked(path)
	if err != nil {
		return nil, err
	}
	out := append([]DelegationLease(nil), st.Leases...)
	sort.Slice(out, func(i, j int) bool { return out[i].LeaseID < out[j].LeaseID })
	return out, nil
}

// RevokeDelegationLease revokes a lease and cascades to all descendants.
func RevokeDelegationLease(path, id, reason string, nowMs uint64) (int, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 32 {
		return 0, errCode(ErrInvalidArgument, "lease id must be 32 hex chars")
	}
	if len(reason) > 256 {
		return 0, errCode(ErrInvalidArgument, "revoke reason too long")
	}
	count := 0
	err := withDelegationStore(path, func(st *delegationState) *Error {
		revoked := map[string]bool{id: true}
		found := false
		for i := range st.Leases {
			if st.Leases[i].LeaseID == id {
				found = true
				break
			}
		}
		if !found {
			return errCode(ErrDelegationInvalid, "lease not found")
		}
		// Cascade to descendants (fixed point).
		for changed := true; changed; {
			changed = false
			for i := range st.Leases {
				l := &st.Leases[i]
				if !revoked[l.LeaseID] && revoked[l.ParentLeaseID] {
					revoked[l.LeaseID] = true
					changed = true
				}
			}
		}
		for i := range st.Leases {
			l := &st.Leases[i]
			if revoked[l.LeaseID] && l.Status == DelegationStatusActive {
				l.Status = DelegationStatusRevoked
				l.RevokedAtUnixMs = nowMs
				l.RevokeReason = reason
				count++
			}
		}
		return nil
	})
	return count, err
}

// ConsumeDelegationBudget checks lease activity, scope, method, expiry, and
// atomically debits remaining budget for a child request.
func ConsumeDelegationBudget(path, id, scope, method string, amountMicros, nowMs uint64) (*DelegationLease, *Error) {
	id = strings.ToLower(strings.TrimSpace(id))
	m, ok := validDelegationMethod(method)
	if !ok {
		return nil, errCode(ErrDelegationInvalid, "delegation method")
	}
	var out DelegationLease
	err := withDelegationStore(path, func(st *delegationState) *Error {
		for i := range st.Leases {
			l := &st.Leases[i]
			if l.LeaseID != id {
				continue
			}
			if l.Status != DelegationStatusActive {
				return errCode(ErrDelegationInvalid, "lease not active")
			}
			if nowMs >= l.ExpiresAtUnixMs {
				l.Status = DelegationStatusExpired
				return errCode(ErrDelegationInvalid, "lease expired")
			}
			if len(l.Methods) > 0 {
				found := false
				for _, pm := range l.Methods {
					if pm == m {
						found = true
						break
					}
				}
				if !found {
					return errCode(ErrDelegationInvalid, "method outside lease")
				}
			}
			if len(l.Scopes) > 0 {
				found := false
				for _, ps := range l.Scopes {
					if scopeCovered(ps, scope) {
						found = true
						break
					}
				}
				if !found {
					return errCode(ErrDelegationInvalid, "scope outside lease")
				}
			}
			if amountMicros > l.RemainingBudgetMicros {
				return errCode(ErrDelegationInvalid, "lease budget exhausted")
			}
			l.RemainingBudgetMicros -= amountMicros
			l.SpentMicros += amountMicros
			out = *l
			return nil
		}
		return errCode(ErrDelegationInvalid, "lease not found")
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DelegationChain returns the ancestor lease ids from the lease to its root.
func DelegationChain(path, id string) ([]string, *Error) {
	leases, err := ListDelegationLeases(path)
	if err != nil {
		return nil, err
	}
	byID := map[string]DelegationLease{}
	for _, l := range leases {
		byID[l.LeaseID] = l
	}
	chain := []string{}
	cur := strings.ToLower(strings.TrimSpace(id))
	seen := map[string]bool{}
	for cur != "" && cur != "root" {
		if seen[cur] {
			return nil, errCode(ErrDelegationInvalid, "delegation cycle")
		}
		seen[cur] = true
		l, ok := byID[cur]
		if !ok {
			return nil, errCode(ErrDelegationInvalid, "lease not found")
		}
		chain = append(chain, cur)
		cur = l.ParentLeaseID
	}
	return chain, nil
}

// FormatDelegationDepth returns the decimal string for receipt metadata.
func FormatDelegationDepth(d uint32) string { return strconv.FormatUint(uint64(d), 10) }
