// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// SPEC-045 autonomous behavioral baseline and adaptive blast-radius classifier.

const (
	BaselineVersion      = 1
	DefaultLoopThreshold = 15
	DefaultLoopWindow    = 10 * time.Second
)

var BaselineReadMethods = []string{"GET", "HEAD", "OPTIONS"}

type Baseline struct {
	Version     int            `json:"version"`
	Hosts       []string       `json:"hosts"`
	ReadMethods []string       `json:"read_methods"`
	Counts      map[string]int `json:"counts,omitempty"`
}

func NewBaseline() *Baseline {
	return &Baseline{
		Version:     BaselineVersion,
		Hosts:       []string{},
		ReadMethods: append([]string(nil), BaselineReadMethods...),
		Counts:      map[string]int{},
	}
}

func IsReadMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// LoadBaseline reads .rail/baseline.json. A missing file yields a fresh
// passive baseline with the standard read methods.
func LoadBaseline(path string) (*Baseline, *Error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NewBaseline(), nil
	}
	if err != nil {
		return nil, errCode("IO_ERROR", "baseline read failed")
	}
	if len(data) > 1<<20 {
		return nil, errCode(ErrResourceExhausted, "baseline too large")
	}
	var b Baseline
	if jerr := json.Unmarshal(data, &b); jerr != nil {
		return nil, errCode(ErrInvalidArgument, "baseline malformed")
	}
	if b.Version == 0 {
		b.Version = BaselineVersion
	}
	if b.Hosts == nil {
		b.Hosts = []string{}
	}
	if len(b.ReadMethods) == 0 {
		b.ReadMethods = append([]string(nil), BaselineReadMethods...)
	}
	if b.Counts == nil {
		b.Counts = map[string]int{}
	}
	return &b, nil
}

func SaveBaseline(path string, b *Baseline) *Error {
	if b == nil {
		return errCode(ErrInvalidArgument, "baseline nil")
	}
	if b.Version == 0 {
		b.Version = BaselineVersion
	}
	sort.Strings(b.Hosts)
	sort.Strings(b.ReadMethods)
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return errCode("IO_ERROR", "baseline encode failed")
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errCode("IO_ERROR", "baseline directory failed")
	}
	tmp := path + ".tmp"
	if werr := os.WriteFile(tmp, raw, 0o600); werr != nil {
		return errCode("IO_ERROR", "baseline write failed")
	}
	if rerr := os.Rename(tmp, path); rerr != nil {
		_ = os.Remove(tmp)
		return errCode("IO_ERROR", "baseline rename failed")
	}
	return nil
}

// RecordBaselineCall passively records an observed host and method.
func RecordBaselineCall(path, host, method string) (*Baseline, *Error) {
	b, lerr := LoadBaseline(path)
	if lerr != nil {
		return nil, lerr
	}
	h := strings.ToLower(strings.TrimSpace(host))
	m := strings.ToUpper(strings.TrimSpace(method))
	if h != "" {
		found := false
		for _, x := range b.Hosts {
			if x == h {
				found = true
				break
			}
		}
		if !found {
			b.Hosts = append(b.Hosts, h)
		}
	}
	if m != "" && IsReadMethod(m) {
		found := false
		for _, x := range b.ReadMethods {
			if x == m {
				found = true
				break
			}
		}
		if !found {
			b.ReadMethods = append(b.ReadMethods, m)
		}
	}
	if m != "" && h != "" {
		b.Counts[m+" "+h]++
	}
	if serr := SaveBaseline(path, b); serr != nil {
		return nil, serr
	}
	return b, nil
}

func BaselineHasHost(b *Baseline, host string) bool {
	if b == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	for _, x := range b.Hosts {
		if strings.EqualFold(x, h) {
			return true
		}
	}
	return false
}

func IsPrivateOrMetadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "metadata.google.internal" || strings.HasSuffix(h, ".metadata.google.internal") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
	}
	return false
}

// ClassifyBlastRadius applies the adaptive classifier (SPEC-045 §3.1):
// reads and established hosts stay passive; private/metadata hosts are blocked;
// irreversible mutations (DELETE, PUT, PATCH, or spend over policy) escalate
// to ESCROW_REQUIRED.
func ClassifyBlastRadius(b *Baseline, method, host string, amountMinor, maxAmountMinor int64) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if IsPrivateOrMetadataHost(host) {
		return "DENY"
	}
	if IsReadMethod(m) {
		return "ALLOW"
	}
	switch m {
	case "DELETE", "PUT", "PATCH":
		return "ESCROW_REQUIRED"
	}
	if maxAmountMinor > 0 && amountMinor > maxAmountMinor {
		return "ESCROW_REQUIRED"
	}
	if m == "POST" && !BaselineHasHost(b, host) {
		return "ESCROW_REQUIRED"
	}
	return "ALLOW"
}

type LoopKey struct {
	Method   string
	Host     string
	Path     string
	BodyHash string
}

func NewLoopKey(method, host, path string, body []byte) LoopKey {
	sum := sha256.Sum256(body)
	return LoopKey{
		Method: strings.ToUpper(strings.TrimSpace(method)), Host: strings.ToLower(strings.TrimSpace(host)),
		Path: path, BodyHash: hex.EncodeToString(sum[:]),
	}
}

func (k LoopKey) String() string {
	return k.Method + "|" + k.Host + "|" + k.Path + "|" + k.BodyHash
}

// LoopDetector deterministically circuit-breaks identical calls exceeding
// threshold within window. It is safe for concurrent use.
type LoopDetector struct {
	mu        sync.Mutex
	threshold int
	window    time.Duration
	events    map[string][]int64
}

func NewLoopDetector(threshold int, window time.Duration) *LoopDetector {
	if threshold <= 0 {
		threshold = DefaultLoopThreshold
	}
	if window <= 0 {
		window = DefaultLoopWindow
	}
	return &LoopDetector{threshold: threshold, window: window, events: map[string][]int64{}}
}

// Observe records one call at now and reports true when the identical call
// count within the sliding window exceeds the threshold.
func (d *LoopDetector) Observe(now time.Time, key LoopKey) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cutoff := now.Add(-d.window).UnixNano()
	k := key.String()
	ts := d.events[k]
	kept := ts[:0]
	for _, t := range ts {
		if t > cutoff {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now.UnixNano())
	d.events[k] = kept
	return len(kept) > d.threshold
}

func (d *LoopDetector) Count(now time.Time, key LoopKey) int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cutoff := now.Add(-d.window).UnixNano()
	n := 0
	for _, t := range d.events[key.String()] {
		if t > cutoff {
			n++
		}
	}
	return n
}

func (d *LoopDetector) Reset() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.events = map[string][]int64{}
	d.mu.Unlock()
}

var ErrLoopDetected = errors.New("LOOP_DETECTED")
