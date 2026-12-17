// Package qr is a minimal pure-Go QR Code encoder (ISO/IEC 18004) shared by the block explorer and the desktop
// wallet: byte mode, error-correction level M, versions 1..10 (up to 213 bytes — plenty for addresses and payment
// URIs). Output: SVG.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

type qrVersion struct {
	ecPerBlock int
	groups     [][2]int // {blocks, dataCodewordsPerBlock}
	align      []int
}

var qrVersionsM = []qrVersion{
	{}, // 0 unused
	{10, [][2]int{{1, 16}}, nil},
	{16, [][2]int{{1, 28}}, []int{6, 18}},
	{26, [][2]int{{1, 44}}, []int{6, 22}},
	{18, [][2]int{{2, 32}}, []int{6, 26}},
	{24, [][2]int{{2, 43}}, []int{6, 30}},
	{16, [][2]int{{4, 27}}, []int{6, 34}},
	{18, [][2]int{{4, 31}}, []int{6, 22, 38}},
	{22, [][2]int{{2, 38}, {2, 39}}, []int{6, 24, 42}},
	{22, [][2]int{{3, 36}, {2, 37}}, []int{6, 26, 46}},
	{26, [][2]int{{4, 43}, {1, 44}}, []int{6, 28, 50}},
}

func (v qrVersion) dataCodewords() int {
	n := 0
	for _, g := range v.groups {
		n += g[0] * g[1]
	}
	return n
}

// QR is an encoded symbol: Modules[row][col] true = dark.
type QR struct {
	Version int
	Size    int
	Modules [][]bool
	fn      [][]bool
}

// ErrTooLong is returned when the data does not fit version 10-M.
var ErrTooLong = errors.New("qr: data too long")

// Encode encodes data (byte mode, EC level M) choosing the smallest version.
func Encode(data []byte) (*QR, error) {
	ver := 0
	for v := 1; v <= 10; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		if 4+ccBits+8*len(data) <= qrVersionsM[v].dataCodewords()*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, ErrTooLong
	}
	vi := qrVersionsM[ver]
	// bit stream
	var bits []bool
	put := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (val>>i)&1 == 1)
		}
	}
	put(0b0100, 4)
	if ver >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	capBits := vi.dataCodewords() * 8
	put(0, min(4, capBits-len(bits)))
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	for pad := 0xEC; len(bits) < capBits; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	dataCW := make([]byte, capBits/8)
	for i, b := range bits {
		if b {
			dataCW[i>>3] |= 1 << (7 - uint(i&7))
		}
	}
	// blocks + RS
	var blocks, ecs [][]byte
	div := rsDivisor(vi.ecPerBlock)
	off := 0
	for _, g := range vi.groups {
		for i := 0; i < g[0]; i++ {
			blk := dataCW[off : off+g[1]]
			off += g[1]
			blocks = append(blocks, blk)
			ecs = append(ecs, rsRemainder(blk, div))
		}
	}
	var final []byte
	maxLen := 0
	for _, b := range blocks {
		maxLen = max(maxLen, len(b))
	}
	for i := 0; i < maxLen; i++ {
		for _, b := range blocks {
			if i < len(b) {
				final = append(final, b[i])
			}
		}
	}
	for i := 0; i < vi.ecPerBlock; i++ {
		for _, e := range ecs {
			final = append(final, e[i])
		}
	}

	q := &QR{Version: ver, Size: ver*4 + 17}
	q.Modules = make([][]bool, q.Size)
	q.fn = make([][]bool, q.Size)
	for i := range q.Modules {
		q.Modules[i] = make([]bool, q.Size)
		q.fn[i] = make([]bool, q.Size)
	}
	q.drawFunctionPatterns()
	q.drawCodewords(final)
	best, bestPen := 0, -1
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormatBits(m)
		if p := q.penalty(); bestPen < 0 || p < bestPen {
			best, bestPen = m, p
		}
		q.applyMask(m) // undo (XOR)
	}
	q.applyMask(best)
	q.drawFormatBits(best)
	q.fn = nil
	return q, nil
}

// set uses (x=col, y=row).
func (q *QR) setFn(x, y int, dark bool) {
	q.Modules[y][x] = dark
	q.fn[y][x] = true
}

func (q *QR) drawFunctionPatterns() {
	for i := 0; i < q.Size; i++ {
		q.setFn(6, i, i%2 == 0)
		q.setFn(i, 6, i%2 == 0)
	}
	q.drawFinder(3, 3)
	q.drawFinder(q.Size-4, 3)
	q.drawFinder(3, q.Size-4)
	pos := qrVersionsM[q.Version].align
	n := len(pos)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.setFn(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	q.drawFormatBits(0) // reserve
	if q.Version >= 7 {
		rem := q.Version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := q.Version<<12 | rem
		for i := 0; i < 18; i++ {
			bit := (bits>>i)&1 == 1
			a, b := q.Size-11+i%3, i/3
			q.setFn(a, b, bit)
			q.setFn(b, a, bit)
		}
	}
}

func (q *QR) drawFinder(x, y int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			xx, yy := x+dx, y+dy
			if xx >= 0 && xx < q.Size && yy >= 0 && yy < q.Size {
				d := max(abs(dx), abs(dy))
				q.setFn(xx, yy, d != 2 && d != 4)
			}
		}
	}
}

// qrFormatBits returns the 15-bit format word for EC level M (00) and mask.
func qrFormatBits(ecl, mask int) int {
	data := ecl<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return (data<<10 | rem) ^ 0x5412
}

func (q *QR) drawFormatBits(mask int) {
	bits := qrFormatBits(0, mask) // M = 00
	get := func(i int) bool { return (bits>>i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		q.setFn(8, i, get(i))
	}
	q.setFn(8, 7, get(6))
	q.setFn(8, 8, get(7))
	q.setFn(7, 8, get(8))
	for i := 9; i < 15; i++ {
		q.setFn(14-i, 8, get(i))
	}
	for i := 0; i < 8; i++ {
		q.setFn(q.Size-1-i, 8, get(i))
	}
	for i := 8; i < 15; i++ {
		q.setFn(8, q.Size-15+i, get(i))
	}
	q.setFn(8, q.Size-8, true) // dark module
}

func (q *QR) drawCodewords(data []byte) {
	i := 0
	for right := q.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < q.Size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := ((right + 1) & 2) == 0
				y := vert
				if upward {
					y = q.Size - 1 - vert
				}
				if !q.fn[y][x] && i < len(data)*8 {
					q.Modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 == 1
					i++
				}
			}
		}
	}
}

func (q *QR) applyMask(m int) {
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.fn[y][x] {
				continue
			}
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv {
				q.Modules[y][x] = !q.Modules[y][x]
			}
		}
	}
}

func (q *QR) penalty() int {
	n := q.Size
	p := 0
	at := func(r, c int, row bool) bool {
		if row {
			return q.Modules[r][c]
		}
		return q.Modules[c][r]
	}
	for _, row := range []bool{true, false} {
		for r := 0; r < n; r++ {
			run := 1
			for c := 1; c <= n; c++ {
				if c < n && at(r, c, row) == at(r, c-1, row) {
					run++
					continue
				}
				if run >= 5 {
					p += 3 + run - 5
				}
				run = 1
			}
			for c := 0; c+11 <= n; c++ {
				var s [11]bool
				for k := 0; k < 11; k++ {
					s[k] = at(r, c+k, row)
				}
				a := s == [11]bool{true, false, true, true, true, false, true, false, false, false, false}
				b := s == [11]bool{false, false, false, false, true, false, true, true, true, false, true}
				if a || b {
					p += 40
				}
			}
		}
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if q.Modules[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n {
				c := q.Modules[y][x]
				if c == q.Modules[y][x+1] && c == q.Modules[y+1][x] && c == q.Modules[y+1][x+1] {
					p += 3
				}
			}
		}
	}
	pct := dark * 100 / (n * n)
	p += abs(pct-50) / 5 * 10
	return p
}

// SVG renders the symbol with a 4-module quiet zone (dark modules as one path).
func (q *QR) SVG() string { return q.SVGColors("#0a1128", "#ffffff") }

// SVGColors is SVG with explicit colors (CSS color strings: keep a strong contrast, dark on light, so that
// every scanner reads it).
func (q *QR) SVGColors(dark, light string) string {
	var b strings.Builder
	s := q.Size + 8
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, s, s)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="%s"/><path fill="%s" d="`, s, s, light, dark)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// ---- Reed-Solomon over GF(256), polynomial 0x11D

func gfMul(x, y int) int {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= ((y >> i) & 1) * x
	}
	return z & 0xff
}

func rsDivisor(degree int) []int {
	res := make([]int, degree)
	res[degree-1] = 1
	root := 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			res[j] = gfMul(res[j], root)
			if j+1 < degree {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data []byte, div []int) []byte {
	res := make([]int, len(div))
	for _, b := range data {
		factor := int(b) ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], factor)
		}
	}
	out := make([]byte, len(res))
	for i, v := range res {
		out[i] = byte(v)
	}
	return out
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
