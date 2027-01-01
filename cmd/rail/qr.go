// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"strings"
)

// Pure-Go stdlib QR Code encoder (SPEC-044): Byte mode, ECC L/M, versions 1-10.
type qrECC int

const (
	qrECCLevelM qrECC = 0 // format indicator 00
	qrECCLevelL qrECC = 1 // format indicator 01
)

type QRCode struct {
	Version int
	Size    int
	ECC     qrECC
	Modules [][]bool
}

var qrTotalCodewords = [11]int{0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346}
var qrECPerBlockL = [11]int{0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18}
var qrECPerBlockM = [11]int{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26}
var qrBlocksL = [11]int{0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4}
var qrBlocksM = [11]int{0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5}
var qrAlignCenters = [11][]int{
	nil, nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34},
	{6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
}

func qrTables(ecc qrECC, version int) (ecPerBlock, numBlocks, total int) {
	total = qrTotalCodewords[version]
	if ecc == qrECCLevelL {
		return qrECPerBlockL[version], qrBlocksL[version], total
	}
	return qrECPerBlockM[version], qrBlocksM[version], total
}

func qrDataCodewords(ecc qrECC, version int) int {
	ec, blocks, total := qrTables(ecc, version)
	return total - ec*blocks
}

func qrByteCapacity(ecc qrECC, version int) int {
	countBits := 8
	if version >= 10 {
		countBits = 16
	}
	return (qrDataCodewords(ecc, version)*8 - 4 - countBits) / 8
}

var (
	qrGFExp [512]byte
	qrGFLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		qrGFExp[i] = byte(x)
		qrGFLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		qrGFExp[i] = qrGFExp[i-255]
	}
}

func qrGFMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return qrGFExp[int(qrGFLog[a])+int(qrGFLog[b])]
}

func qrRSGenerator(degree int) []byte {
	gen := []byte{1}
	for i := 0; i < degree; i++ {
		root := qrGFExp[i]
		next := make([]byte, len(gen)+1)
		for j, c := range gen {
			next[j] ^= c
			next[j+1] ^= qrGFMul(c, root)
		}
		gen = next
	}
	return gen
}

func qrRSEncode(data []byte, ecLen int) []byte {
	gen := qrRSGenerator(ecLen)
	msg := make([]byte, len(data)+ecLen)
	copy(msg, data)
	for i := 0; i < len(data); i++ {
		coef := msg[i]
		if coef == 0 {
			continue
		}
		for j, g := range gen {
			msg[i+j] ^= qrGFMul(g, coef)
		}
	}
	return msg[len(data):]
}

// EncodeQR encodes data as a QR Code (Byte mode, ECC L/M, versions 1-10).
func EncodeQR(data []byte, ecc qrECC) (*QRCode, error) {
	if len(data) == 0 {
		return nil, errors.New("qr payload empty")
	}
	version := 0
	for v := 1; v <= 10; v++ {
		if len(data) <= qrByteCapacity(ecc, v) {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, fmt.Errorf("qr payload too large: %d bytes exceeds version 10 capacity", len(data))
	}
	bits := make([]bool, 0, qrDataCodewords(ecc, version)*8)
	appendBits := func(val uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (val>>uint(i))&1 != 0)
		}
	}
	appendBits(0x4, 4) // Byte mode
	if version >= 10 {
		appendBits(uint32(len(data)), 16)
	} else {
		appendBits(uint32(len(data)), 8)
	}
	for _, b := range data {
		appendBits(uint32(b), 8)
	}
	dataCap := qrDataCodewords(ecc, version)
	totalBits := dataCap * 8
	for len(bits) < totalBits && len(bits) < dataCap*8 {
		if totalBits-len(bits) >= 4 {
			appendBits(0, 4)
		} else {
			appendBits(0, totalBits-len(bits))
		}
		break
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	dataBytes := make([]byte, len(bits)/8)
	for i, b := range bits {
		if b {
			dataBytes[i/8] |= 1 << uint(7-i%8)
		}
	}
	pad := [2]byte{0xEC, 0x11}
	for i := 0; len(dataBytes) < dataCap; i++ {
		dataBytes = append(dataBytes, pad[i%2])
	}
	ecLen, numBlocks, _ := qrTables(ecc, version)
	shortLen := dataCap / numBlocks
	numLong := dataCap % numBlocks
	numShort := numBlocks - numLong
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	pos := 0
	for b := 0; b < numBlocks; b++ {
		l := shortLen
		if b >= numShort {
			l++
		}
		dataBlocks[b] = append([]byte(nil), dataBytes[pos:pos+l]...)
		pos += l
		ecBlocks[b] = qrRSEncode(dataBlocks[b], ecLen)
	}
	final := make([]bool, 0, qrTotalCodewords[version]*8+7)
	appendByte := func(v byte) {
		for i := 7; i >= 0; i-- {
			final = append(final, (v>>uint(i))&1 != 0)
		}
	}
	for i := 0; i < shortLen+1; i++ {
		for b := 0; b < numBlocks; b++ {
			if i < len(dataBlocks[b]) {
				appendByte(dataBlocks[b][i])
			}
		}
	}
	for i := 0; i < ecLen; i++ {
		for b := 0; b < numBlocks; b++ {
			appendByte(ecBlocks[b][i])
		}
	}
	if version >= 2 && version <= 6 {
		for i := 0; i < 7; i++ {
			final = append(final, false)
		}
	}
	qr := buildQRMatrix(version, ecc, final)
	return qr, nil
}

func buildQRMatrix(version int, ecc qrECC, dataBits []bool) *QRCode {
	size := version*4 + 17
	modules := make([][]bool, size)
	reserved := make([][]bool, size)
	for i := 0; i < size; i++ {
		modules[i] = make([]bool, size)
		reserved[i] = make([]bool, size)
	}
	setFunc := func(x, y int, val bool) {
		if x < 0 || y < 0 || x >= size || y >= size {
			return
		}
		modules[y][x] = val
		reserved[y][x] = true
	}
	// Finder patterns + separators.
	for _, origin := range [][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}} {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := origin[0]+dx, origin[1]+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dark := dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 &&
					(dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4))
				setFunc(x, y, dark)
			}
		}
	}
	// Timing patterns.
	for i := 8; i < size-8; i++ {
		if !reserved[6][i] {
			setFunc(i, 6, i%2 == 0)
		}
		if !reserved[i][6] {
			setFunc(6, i, i%2 == 0)
		}
	}
	// Alignment patterns.
	centers := qrAlignCenters[version]
	for _, cy := range centers {
		for _, cx := range centers {
			if (cx == 6 && cy == 6) || (cx == 6 && cy == size-7) || (cx == size-7 && cy == 6) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dark := absInt(dx) == 2 || absInt(dy) == 2 || (dx == 0 && dy == 0)
					setFunc(cx+dx, cy+dy, dark)
				}
			}
		}
	}
	// Dark module.
	setFunc(8, size-8, true)
	// Reserve format info areas.
	for i := 0; i <= 8; i++ {
		if i != 6 {
			if !reserved[8][i] {
				setFunc(i, 8, false)
			}
			if !reserved[i][8] {
				setFunc(8, i, false)
			}
		}
	}
	for i := 0; i < 8; i++ {
		if !reserved[8][size-1-i] {
			setFunc(size-1-i, 8, false)
		}
	}
	for i := 0; i < 7; i++ {
		if !reserved[size-1-i][8] {
			setFunc(8, size-1-i, false)
		}
	}
	// Version info for versions >= 7.
	if version >= 7 {
		rem := version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := version<<12 | rem
		for i := 0; i < 18; i++ {
			bit := (bits>>uint(i))&1 != 0
			a := size - 11 + i%3
			b := i / 3
			setFunc(a, b, bit)
			setFunc(b, a, bit)
		}
	}
	// Place data bits in zigzag.
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := ((right + 1) & 2) == 0
				y := vert
				if upward {
					y = size - 1 - vert
				}
				if reserved[y][x] {
					continue
				}
				bit := false
				if i < len(dataBits) {
					bit = dataBits[i]
					i++
				}
				modules[y][x] = bit
			}
		}
	}
	// Choose best mask.
	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestModules [][]bool
	for mask := 0; mask < 8; mask++ {
		cand := make([][]bool, size)
		for y := 0; y < size; y++ {
			cand[y] = append([]bool(nil), modules[y]...)
		}
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				if !reserved[y][x] && qrMask(mask, x, y) {
					cand[y][x] = !cand[y][x]
				}
			}
		}
		drawQRFormat(cand, size, ecc, mask)
		p := qrPenalty(cand, size)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestModules = cand
		}
	}
	_ = bestMask
	return &QRCode{Version: version, Size: size, ECC: ecc, Modules: bestModules}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func qrMask(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
	return false
}

func drawQRFormat(m [][]bool, size int, ecc qrECC, mask int) {
	data := int(ecc)<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	set := func(x, y int, val bool) { m[y][x] = val }
	for i := 0; i <= 5; i++ {
		set(8, i, (bits>>uint(i))&1 != 0)
	}
	set(8, 7, (bits>>6)&1 != 0)
	set(8, 8, (bits>>7)&1 != 0)
	set(7, 8, (bits>>8)&1 != 0)
	for i := 9; i < 15; i++ {
		set(14-i, 8, (bits>>uint(i))&1 != 0)
	}
	for i := 0; i < 8; i++ {
		set(size-1-i, 8, (bits>>uint(i))&1 != 0)
	}
	for i := 8; i < 15; i++ {
		set(8, size-15+i, (bits>>uint(i))&1 != 0)
	}
	set(8, size-8, true)
}

func qrPenalty(m [][]bool, size int) int {
	penalty := 0
	// Rule 1: runs of >=5 same-color modules.
	for y := 0; y < size; y++ {
		run := 1
		for x := 1; x < size; x++ {
			if m[y][x] == m[y][x-1] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + run - 5
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + run - 5
		}
	}
	for x := 0; x < size; x++ {
		run := 1
		for y := 1; y < size; y++ {
			if m[y][x] == m[y-1][x] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + run - 5
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + run - 5
		}
	}
	// Rule 2: 2x2 blocks.
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := m[y][x]
			if m[y][x+1] == c && m[y+1][x] == c && m[y+1][x+1] == c {
				penalty += 3
			}
		}
	}
	// Rule 3: finder-like patterns.
	pat1 := []bool{true, false, true, true, true, false, true, false, false, false, false}
	pat2 := []bool{false, false, false, false, true, false, true, true, true, false, true}
	for y := 0; y < size; y++ {
		for x := 0; x+11 <= size; x++ {
			ok1, ok2 := true, true
			for k := 0; k < 11; k++ {
				if m[y][x+k] != pat1[k] {
					ok1 = false
				}
				if m[y][x+k] != pat2[k] {
					ok2 = false
				}
			}
			if ok1 || ok2 {
				penalty += 40
			}
		}
	}
	for x := 0; x < size; x++ {
		for y := 0; y+11 <= size; y++ {
			ok1, ok2 := true, true
			for k := 0; k < 11; k++ {
				if m[y+k][x] != pat1[k] {
					ok1 = false
				}
				if m[y+k][x] != pat2[k] {
					ok2 = false
				}
			}
			if ok1 || ok2 {
				penalty += 40
			}
		}
	}
	// Rule 4: dark module proportion.
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if m[y][x] {
				dark++
			}
		}
	}
	total := size * size
	dev := dark*100/total - 50
	if dev < 0 {
		dev = -dev
	}
	penalty += (dev / 5) * 10
	return penalty
}

func (q *QRCode) moduleAt(x, y, quiet int) bool {
	xx, yy := x-quiet, y-quiet
	if xx < 0 || yy < 0 || xx >= q.Size || yy >= q.Size {
		return false
	}
	return q.Modules[yy][xx]
}

// RenderTerminal renders the QR code with a 4-module quiet zone using Unicode
// half-blocks (▀, ▄, █, space).
func (q *QRCode) RenderTerminal() string {
	const quiet = 4
	n := q.Size + 2*quiet
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			top := q.moduleAt(x, y, quiet)
			bottom := false
			if y+1 < n {
				bottom = q.moduleAt(x, y+1, quiet)
			}
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// RenderSVG renders a crisp inline SVG QR code with a 4-module quiet zone.
func (q *QRCode) RenderSVG() string {
	const quiet = 4
	n := q.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`, n, n, n*8, n*8)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, n, n)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// EncodeQRString encodes a UTF-8 string payload with ECC Level M by default.
func EncodeQRString(s string, ecc qrECC) (*QRCode, error) {
	return EncodeQR([]byte(s), ecc)
}
