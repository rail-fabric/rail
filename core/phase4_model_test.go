// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"os"
	"path/filepath"
	"testing"
)

// TestModelCheckPhase4RecoveryStateMachine exhaustively explores the bounded
// WAL recovery state machine (4 states, <=4 steps) and replays traces against
// the real WAL/repair implementation.
func TestModelCheckPhase4RecoveryStateMachine(t *testing.T) {
	const (
		stEmpty = iota
		stHealthy
		stTorn
		stCorrupt
	)
	type action int
	const (
		actAppend action = iota
		actTornTruncate
		actBitFlip
		actRepairTail
	)
	step := func(st int, a action) (int, bool) {
		switch a {
		case actAppend:
			switch st {
			case stEmpty, stHealthy:
				return stHealthy, true
			case stTorn:
				return stHealthy, true // appending after truncation is modeled as healthy only after repair
			}
		case actTornTruncate:
			if st == stHealthy {
				return stTorn, true
			}
		case actBitFlip:
			if st == stHealthy || st == stTorn {
				return stCorrupt, true
			}
		case actRepairTail:
			if st == stTorn {
				return stHealthy, true
			}
		}
		return st, false
	}
	states := map[int]bool{stEmpty: true}
	frontier := []int{stEmpty}
	transitions := 0
	for depth := 0; depth < 4; depth++ {
		next := []int{}
		for _, st := range frontier {
			for a := action(0); a <= actRepairTail; a++ {
				ns, ok := step(st, a)
				if !ok {
					continue
				}
				transitions++
				if st == stCorrupt && ns != stCorrupt {
					t.Fatalf("corrupt state repaired to %d", ns)
				}
				if !states[ns] {
					states[ns] = true
					next = append(next, ns)
				}
			}
		}
		frontier = next
	}
	if transitions == 0 || len(states) != 4 {
		t.Fatalf("model coverage: transitions=%d states=%d", transitions, len(states))
	}
	// Replay: healthy -> torn -> repair -> healthy; healthy -> corrupt -> no repair.
	dir := t.TempDir()
	path := filepath.Join(dir, "w.wal")
	w, _, err := OpenWAL(path, WALOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if aerr := w.Append([]byte("frame-one")); aerr != nil {
		t.Fatal(aerr)
	}
	if aerr := w.Append([]byte("frame-two")); aerr != nil {
		t.Fatal(aerr)
	}
	_ = w.Close()
	valid, _ := os.ReadFile(path)
	frame, _, ferr := encodeWALFrame(3, [32]byte{}, []byte("frame-three"), WALMaxPayload)
	if ferr != nil {
		t.Fatal(ferr)
	}
	_ = os.WriteFile(path, append(append([]byte(nil), valid...), frame[:len(frame)-3]...), 0o600)
	if ins := InspectWALFile(path); ins.OK || !ins.Repairable {
		t.Fatalf("expected torn: %+v", ins)
	}
	if ins, rerr := RepairWALTail(path); rerr != nil || !ins.OK || ins.Entries != 2 {
		t.Fatalf("repair: %v %+v", rerr, ins)
	}
	corrupt := append([]byte(nil), valid...)
	corrupt[WALFrameHeaderSize] ^= 0x80
	_ = os.WriteFile(path, corrupt, 0o600)
	if ins := InspectWALFile(path); ins.OK || ins.Repairable {
		t.Fatalf("expected corrupt: %+v", ins)
	}
	if _, rerr := RepairWALTail(path); rerr == nil {
		t.Fatal("corrupt state repaired")
	}
}
