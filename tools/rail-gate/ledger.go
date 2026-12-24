// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const ledgerHeader = "# Rail Gate Ledger\n\nLedger-Version: 1\nHash-Algorithm: SHA-256\nChain-Rule: Each entry's Hash is SHA-256 of the exact UTF-8 LF bytes from its `##` heading through its `- Prev:` line inclusive. Append only. Genesis Prev is 64 zero hex digits.\n\n"

var (
	headingRe = regexp.MustCompile(`^## (GATE|RESULT)-([0-9]{4}) \| ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) \| ([A-Z0-9][A-Z0-9-]{2,63})$`)
	fieldRe   = regexp.MustCompile(`^- ([A-Za-z0-9 -]+): (.+)$`)
	dynKeyRe  = regexp.MustCompile(`^(Spec-[0-9]{3,4}-SHA256|GATE-[0-9]{4}-SHA256)$`)
	hashRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type LedgerEntry struct {
	Kind      string
	Number    int
	Timestamp string
	ChangeID  string
	Heading   string
	Fields    map[string]string
	Hash      string
	Body      []byte
}

type Ledger struct {
	Raw     []byte
	Entries []LedgerEntry
}

type LedgerPair struct {
	Gate   LedgerEntry
	Result LedgerEntry
}

func (l *Ledger) Pairs() []LedgerPair {
	pairs := make([]LedgerPair, 0, len(l.Entries)/2)
	for i := 0; i+1 < len(l.Entries); i += 2 {
		pairs = append(pairs, LedgerPair{Gate: l.Entries[i], Result: l.Entries[i+1]})
	}
	return pairs
}

func (l *Ledger) LastGateID() string {
	if len(l.Entries) < 2 {
		return ""
	}
	return l.Entries[len(l.Entries)-2].Kind + "-" + pad4(l.Entries[len(l.Entries)-2].Number)
}

func (l *Ledger) HasGateID(id string) bool {
	for _, p := range l.Pairs() {
		if "GATE-"+pad4(p.Gate.Number) == id {
			return true
		}
	}
	return false
}

func (l *Ledger) FindPair(id string) (*LedgerPair, error) {
	if !regexp.MustCompile(`^GATE-[0-9]{4}$`).MatchString(id) {
		return nil, gateErr("GATE_MISSING", "gate id is not GATE-NNNN")
	}
	n, err := strconv.Atoi(strings.TrimPrefix(id, "GATE-"))
	if err != nil {
		return nil, gateErr("GATE_MISSING", "gate id is not numeric")
	}
	for i := range l.Pairs() {
		p := l.Pairs()[i]
		if p.Gate.Number == n {
			return &p, nil
		}
	}
	return nil, gateErr("GATE_MISSING", "gate id not found in ledger")
}

func pad4(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}

func allowedGateField(k string) bool {
	switch k {
	case "Files", "Invariants", "G1 research", "G2 attacks", "G2 failures", "G3 spec", "G4 plan", "Verdict", "Change-Manifest-SHA256", "Prev":
		return true
	}
	return false
}

func allowedResultField(k string) bool {
	switch k {
	case "Commands", "Exit-Codes", "Key-Numbers", "Artifacts", "Residual-Risks", "Evidence", "Change-Manifest-SHA256", "Prev":
		return true
	}
	return dynKeyRe.MatchString(k)
}

func ParseLedger(raw []byte) (*Ledger, error) {
	if len(raw) > maxLedgerBytes {
		return nil, gateErr("LEDGER_TOO_LARGE", "ledger exceeds 16 MiB")
	}
	if len(raw) == 0 {
		return nil, gateErr("LEDGER_MALFORMED", "ledger is empty")
	}
	if bytes.Contains(raw, []byte("\r")) {
		return nil, gateErr("LEDGER_MALFORMED", "ledger contains CR bytes")
	}
	if !utf8.Valid(raw) {
		return nil, gateErr("LEDGER_MALFORMED", "ledger is not valid UTF-8")
	}
	if raw[len(raw)-1] != '\n' {
		return nil, gateErr("LEDGER_MALFORMED", "ledger does not end with LF")
	}
	if !bytes.HasPrefix(raw, []byte(ledgerHeader)) {
		return nil, gateErr("LEDGER_MALFORMED", "ledger header mismatch")
	}
	body := raw[len(ledgerHeader):]
	if len(body) == 0 {
		return nil, gateErr("LEDGER_MALFORMED", "ledger has no entries")
	}
	if bytes.Count(body, []byte("\n## "))+1 > maxEntries {
		return nil, gateErr("LEDGER_TOO_LARGE", "ledger has more than 10000 entries")
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for _, ln := range lines {
		if strings.TrimRight(ln, " \t") != ln {
			return nil, gateErr("LEDGER_MALFORMED", "ledger line has trailing whitespace")
		}
	}
	entries := make([]LedgerEntry, 0, 16)
	i := 0
	prevHash := strings.Repeat("0", 64)
	for i < len(lines) {
		if lines[i] == "" {
			return nil, gateErr("LEDGER_MALFORMED", "blank line between ledger entries")
		}
		if !strings.HasPrefix(lines[i], "## ") {
			return nil, gateErr("LEDGER_MALFORMED", "expected entry heading")
		}
		m := headingRe.FindStringSubmatch(lines[i])
		if m == nil {
			return nil, gateErr("LEDGER_MALFORMED", "malformed entry heading")
		}
		if _, err := time.Parse("2006-01-02T15:04:05Z", m[3]); err != nil {
			return nil, gateErr("LEDGER_MALFORMED", "invalid entry timestamp")
		}
		start := i
		i++
		fieldLines := make([]string, 0, 12)
		for i < len(lines) && !strings.HasPrefix(lines[i], "- Hash: ") {
			if lines[i] == "" {
				return nil, gateErr("LEDGER_MALFORMED", "blank line inside entry")
			}
			if !strings.HasPrefix(lines[i], "- ") {
				return nil, gateErr("LEDGER_MALFORMED", "entry line is not a field")
			}
			fieldLines = append(fieldLines, lines[i])
			i++
		}
		if i >= len(lines) {
			return nil, gateErr("LEDGER_MALFORMED", "entry has no Hash line")
		}
		if len(fieldLines) == 0 || !strings.HasPrefix(fieldLines[len(fieldLines)-1], "- Prev: ") {
			return nil, gateErr("LEDGER_MALFORMED", "entry does not end with Prev field")
		}
		hashLine := lines[i]
		if !strings.HasPrefix(hashLine, "- Hash: ") {
			return nil, gateErr("LEDGER_MALFORMED", "entry has no Hash line")
		}
		bodyLines := lines[start:i]
		bodyText := strings.Join(bodyLines, "\n") + "\n"
		sum := sha256.Sum256([]byte(bodyText))
		computed := hex.EncodeToString(sum[:])
		if hashLine != "- Hash: sha256:"+computed {
			return nil, gateErr("LEDGER_HASH_MISMATCH", "entry hash mismatch at "+m[1]+"-"+m[2])
		}
		fields := make(map[string]string, len(fieldLines))
		for _, fl := range fieldLines {
			fm := fieldRe.FindStringSubmatch(fl)
			if fm == nil {
				return nil, gateErr("LEDGER_MALFORMED", "malformed field line")
			}
			k, v := fm[1], fm[2]
			if len(v) > maxFieldBytes {
				return nil, gateErr("LEDGER_TOO_LARGE", "field value exceeds 1 MiB")
			}
			if _, dup := fields[k]; dup {
				return nil, gateErr("LEDGER_DUPLICATE_FIELD", "duplicate field "+k)
			}
			fields[k] = v
		}
		kind := m[1]
		num, _ := strconv.Atoi(m[2])
		if kind == "GATE" {
			for k := range fields {
				if !allowedGateField(k) {
					return nil, gateErr("LEDGER_UNKNOWN_FIELD", "unknown GATE field "+k)
				}
			}
			for _, k := range []string{"Files", "Invariants", "G1 research", "G2 attacks", "G2 failures", "G3 spec", "G4 plan", "Verdict", "Prev"} {
				if _, ok := fields[k]; !ok {
					return nil, gateErr("LEDGER_MALFORMED", "missing GATE field "+k)
				}
			}
		} else {
			for k := range fields {
				if !allowedResultField(k) {
					return nil, gateErr("LEDGER_UNKNOWN_FIELD", "unknown RESULT field "+k)
				}
			}
			for _, k := range []string{"Commands", "Exit-Codes", "Key-Numbers", "Artifacts", "Prev"} {
				if _, ok := fields[k]; !ok {
					return nil, gateErr("LEDGER_MALFORMED", "missing RESULT field "+k)
				}
			}
		}
		prev, ok := fields["Prev"]
		if !ok || !hashRe.MatchString(prev) {
			return nil, gateErr("LEDGER_BROKEN_PREV", "Prev is missing or malformed")
		}
		if prev != "sha256:"+prevHash {
			return nil, gateErr("LEDGER_BROKEN_PREV", "Prev does not match previous hash")
		}
		prevHash = computed
		entries = append(entries, LedgerEntry{
			Kind: kind, Number: num, Timestamp: m[3], ChangeID: m[4],
			Heading: lines[start], Fields: fields, Hash: computed, Body: []byte(bodyText),
		})
		i++
	}
	if len(entries)%2 != 0 {
		return nil, gateErr("LEDGER_ORDER", "ledger has an unpaired entry")
	}
	for idx, e := range entries {
		wantKind := "GATE"
		if idx%2 == 1 {
			wantKind = "RESULT"
		}
		wantNum := idx/2 + 1
		if e.Kind != wantKind || e.Number != wantNum {
			return nil, gateErr("LEDGER_ORDER", "entries are not ordered GATE/RESULT pairs")
		}
		if idx%2 == 1 {
			prev := entries[idx-1]
			if prev.ChangeID != e.ChangeID || prev.Number != e.Number {
				return nil, gateErr("LEDGER_ORDER", "RESULT does not match preceding GATE")
			}
		}
	}
	if entries[0].Kind != "GATE" || entries[0].Number != 1 {
		return nil, gateErr("LEDGER_ORDER", "first entry is not GATE-0001")
	}
	return &Ledger{Raw: append([]byte(nil), raw...), Entries: entries}, nil
}

func validateManifestHash(s string) error {
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) {
		return gateErr("MANIFEST_MISSING", "manifest hash is not 64 lowercase hex")
	}
	return nil
}

func ledgerDelta(head *Ledger, base *Ledger) ([]LedgerEntry, error) {
	if base == nil {
		return append([]LedgerEntry(nil), head.Entries...), nil
	}
	if len(base.Entries) > len(head.Entries) {
		return nil, gateErr("LEDGER_NOT_APPEND_ONLY", "base ledger has more entries than head")
	}
	for i := range base.Entries {
		if base.Entries[i].Hash != head.Entries[i].Hash || base.Entries[i].Heading != head.Entries[i].Heading {
			return nil, gateErr("LEDGER_NOT_APPEND_ONLY", "base ledger entries are not a prefix of head")
		}
	}
	return append([]LedgerEntry(nil), head.Entries[len(base.Entries):]...), nil
}
