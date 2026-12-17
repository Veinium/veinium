// Command walletlogo turns the official Veinium logo (a large JPEG or PNG on a black background) into the small
// transparent PNGs and the multi-size .ico embedded by the desktop wallet, with the standard library only:
//
//	go run ./tools/walletlogo -in <brand>/O.jpg -out walletui/web/static
//
// The black background connected to the image border is removed (flood fill, soft edge), the result is cropped
// to the logo, made square and downscaled by area averaging (premultiplied alpha). Re-run it with the HD/vector
// export when the brand delivers one: the wallet only references the generated file names.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"log"
	"os"
	"path/filepath"
)

func main() {
	in := flag.String("in", "", "source logo (JPEG or PNG, logo on a black background)")
	out := flag.String("out", "walletui/web/static", "output directory")
	thr := flag.Int("threshold", 34, "background: max channel value (0-255) of pixels removed by the flood fill")
	ico := flag.String("ico", "", "also write a multi-size .ico here")
	syso := flag.String("syso", "", "also write a windows/amd64 COFF resource (.syso) with the application icon here")
	flag.Parse()
	if *in == "" {
		log.Fatal("-in is required")
	}
	f, err := os.Open(*in)
	if err != nil {
		log.Fatal(err)
	}
	src, _, err := image.Decode(f)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	cut := removeBackground(src, uint8(*thr))
	sq := squareCrop(cut, 0.02)
	sizes := map[string]int{"logo-256.png": 256, "logo-96.png": 96, "favicon-32.png": 32}
	for name, s := range sizes {
		writePNG(filepath.Join(*out, name), downscale(sq, s))
	}
	var icons [][]byte
	for _, s := range []int{16, 24, 32, 48, 64, 128, 256} {
		var b bytes.Buffer
		if err := png.Encode(&b, downscale(sq, s)); err != nil {
			log.Fatal(err)
		}
		icons = append(icons, b.Bytes())
	}
	sz := []int{16, 24, 32, 48, 64, 128, 256}
	if *ico != "" {
		if err := os.WriteFile(*ico, buildICO(icons, sz), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if *syso != "" {
		if err := os.WriteFile(*syso, buildSyso(icons, sz), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Println("written to", *out, *ico, *syso)
}

// removeBackground returns an NRGBA copy where dark pixels connected to the border become transparent; pixels
// just above the threshold get a partial alpha so the edge stays smooth.
func removeBackground(src image.Image, thr uint8) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	lum := make([]uint8, w*h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.NRGBAModel.Convert(src.At(b.Min.X+x, b.Min.Y+y)).(color.NRGBA)
			img.SetNRGBA(x, y, c)
			lum[y*w+x] = max(c.R, c.G, c.B)
		}
	}
	bg := make([]bool, w*h)
	var stack []int
	push := func(x, y int) {
		if x < 0 || y < 0 || x >= w || y >= h {
			return
		}
		i := y*w + x
		if !bg[i] && lum[i] <= thr {
			bg[i] = true
			stack = append(stack, i)
		}
	}
	for x := 0; x < w; x++ {
		push(x, 0)
		push(x, h-1)
	}
	for y := 0; y < h; y++ {
		push(0, y)
		push(w-1, y)
	}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		x, y := i%w, i/w
		push(x+1, y)
		push(x-1, y)
		push(x, y+1)
		push(x, y-1)
	}
	soft := int(thr) * 2
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := y*w + x
			if bg[i] {
				img.Pix[i*4+3] = 0
				continue
			}
			// foreground next to the background: alpha ramps with brightness (anti-aliased rim, soft glow)
			nearBg := false
			for _, d := range [][2]int{{1, 0}, {-1, 0}, {0, 1}, {0, -1}} {
				xx, yy := x+d[0], y+d[1]
				if xx >= 0 && yy >= 0 && xx < w && yy < h && bg[yy*w+xx] {
					nearBg = true
					break
				}
			}
			if nearBg && int(lum[i]) < soft {
				img.Pix[i*4+3] = uint8(255 * (int(lum[i]) - int(thr)) / max(soft-int(thr), 1))
			}
		}
	}
	return img
}

// squareCrop crops to the opaque bounding box plus a margin (fraction of the side) and pads to a square.
func squareCrop(img *image.NRGBA, margin float64) *image.NRGBA {
	b := img.Bounds()
	minX, minY, maxX, maxY := b.Max.X, b.Max.Y, -1, -1
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if img.NRGBAAt(x, y).A > 16 {
				minX, minY = min(minX, x), min(minY, y)
				maxX, maxY = max(maxX, x), max(maxY, y)
			}
		}
	}
	if maxX < 0 {
		return img
	}
	side := max(maxX-minX+1, maxY-minY+1)
	side += int(float64(side) * margin * 2)
	cx, cy := (minX+maxX+1)/2, (minY+maxY+1)/2
	out := image.NewNRGBA(image.Rect(0, 0, side, side))
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			sx, sy := cx-side/2+x, cy-side/2+y
			if image.Pt(sx, sy).In(b) {
				out.SetNRGBA(x, y, img.NRGBAAt(sx, sy))
			}
		}
	}
	return out
}

// downscale resizes a square image to s x s by area averaging with premultiplied alpha.
func downscale(img *image.NRGBA, s int) *image.NRGBA {
	n := img.Bounds().Dx()
	out := image.NewNRGBA(image.Rect(0, 0, s, s))
	scale := float64(n) / float64(s)
	for oy := 0; oy < s; oy++ {
		y0, y1 := float64(oy)*scale, float64(oy+1)*scale
		for ox := 0; ox < s; ox++ {
			x0, x1 := float64(ox)*scale, float64(ox+1)*scale
			var r, g, bl, a, wsum float64
			for y := int(y0); y < int(y1+0.999999) && y < n; y++ {
				wy := min(y1, float64(y+1)) - max(y0, float64(y))
				for x := int(x0); x < int(x1+0.999999) && x < n; x++ {
					wx := min(x1, float64(x+1)) - max(x0, float64(x))
					wgt := wx * wy
					if wgt <= 0 {
						continue
					}
					c := img.NRGBAAt(x, y)
					al := float64(c.A) / 255
					r += float64(c.R) * al * wgt
					g += float64(c.G) * al * wgt
					bl += float64(c.B) * al * wgt
					a += al * wgt
					wsum += wgt
				}
			}
			if a <= 0 || wsum <= 0 {
				continue
			}
			out.SetNRGBA(ox, oy, color.NRGBA{R: clamp(r / a), G: clamp(g / a), B: clamp(bl / a), A: clamp(a / wsum * 255)})
		}
	}
	return out
}

func clamp(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(v + 0.5)
}

func writePNG(path string, img image.Image) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(f, img); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}

// buildICO packs PNG images into a .ico file (PNG entries are supported since Windows Vista).
func buildICO(pngs [][]byte, sizes []int) []byte {
	var b bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&b, le, [3]uint16{0, 1, uint16(len(pngs))})
	off := 6 + 16*len(pngs)
	for i, p := range pngs {
		dim := uint8(sizes[i])
		if sizes[i] >= 256 {
			dim = 0
		}
		b.Write([]byte{dim, dim, 0, 0})
		binary.Write(&b, le, uint16(1))  // planes
		binary.Write(&b, le, uint16(32)) // bpp
		binary.Write(&b, le, uint32(len(p)))
		binary.Write(&b, le, uint32(off))
		off += len(p)
	}
	for _, p := range pngs {
		b.Write(p)
	}
	return b.Bytes()
}

// buildSyso writes a COFF object (x86-64) holding one .rsrc section with an RT_GROUP_ICON (id 1) and its RT_ICON
// images (PNG-compressed, ids 1..n). The Go linker merges it into the executable, so Explorer shows the icon.
// Data entries hold section-relative offsets fixed up by IMAGE_REL_AMD64_ADDR32NB relocations against the
// section symbol, as resource compilers do.
func buildSyso(pngs [][]byte, sizes []int) []byte {
	const (
		rtIcon      = 3
		rtGroupIcon = 14
		lang        = 0x0409
		dirSize     = 16
		entSize     = 8
		dataEntSize = 16
	)
	n := len(pngs)
	le := binary.LittleEndian
	// group icon directory
	var grp bytes.Buffer
	binary.Write(&grp, le, [3]uint16{0, 1, uint16(n)})
	for i, p := range pngs {
		dim := uint8(sizes[i])
		if sizes[i] >= 256 {
			dim = 0
		}
		grp.Write([]byte{dim, dim, 0, 0})
		binary.Write(&grp, le, uint16(1))
		binary.Write(&grp, le, uint16(32))
		binary.Write(&grp, le, uint32(len(p)))
		binary.Write(&grp, le, uint16(i+1))
	}
	blobs := append(append([][]byte{}, pngs...), grp.Bytes()) // data entries: icons 0..n-1, group n

	// layout: root dir | type RT_ICON dir | type RT_GROUP_ICON dir | n+1 language dirs | data entries | data
	root := 0
	iconDir := root + dirSize + 2*entSize
	groupDir := iconDir + dirSize + n*entSize
	langDirs := groupDir + dirSize + entSize
	dataEnts := langDirs + (n+1)*(dirSize+entSize)
	dataStart := dataEnts + (n+1)*dataEntSize
	align := func(v int) int { return (v + 7) &^ 7 }
	offs := make([]int, n+1)
	cur := align(dataStart)
	for i, b := range blobs {
		offs[i] = cur
		cur = align(cur + len(b))
	}
	sec := make([]byte, cur)
	dir := func(at, ids int) {
		le.PutUint16(sec[at+14:], uint16(ids))
	}
	ent := func(at int, id, off uint32) {
		le.PutUint32(sec[at:], id)
		le.PutUint32(sec[at+4:], off)
	}
	const sub = 0x80000000
	dir(root, 2)
	ent(root+dirSize, rtIcon, sub|uint32(iconDir))
	ent(root+dirSize+entSize, rtGroupIcon, sub|uint32(groupDir))
	dir(iconDir, n)
	for i := 0; i < n; i++ {
		ent(iconDir+dirSize+i*entSize, uint32(i+1), sub|uint32(langDirs+i*(dirSize+entSize)))
	}
	dir(groupDir, 1)
	ent(groupDir+dirSize, 1, sub|uint32(langDirs+n*(dirSize+entSize)))
	var relocs []int
	for i := 0; i <= n; i++ {
		ld := langDirs + i*(dirSize+entSize)
		dir(ld, 1)
		de := dataEnts + i*dataEntSize
		ent(ld+dirSize, lang, uint32(de))
		le.PutUint32(sec[de:], uint32(offs[i])) // RVA addend, relocated
		le.PutUint32(sec[de+4:], uint32(len(blobs[i])))
		relocs = append(relocs, de)
		copy(sec[offs[i]:], blobs[i])
	}

	var o bytes.Buffer
	const hdr, shdr = 20, 40
	rawPtr := hdr + shdr
	relPtr := rawPtr + len(sec)
	symPtr := relPtr + 10*len(relocs)
	binary.Write(&o, le, uint16(0x8664)) // machine amd64
	binary.Write(&o, le, uint16(1))      // sections
	binary.Write(&o, le, uint32(0))      // timestamp
	binary.Write(&o, le, uint32(symPtr))
	binary.Write(&o, le, uint32(1)) // symbols
	binary.Write(&o, le, uint16(0)) // optional header size
	binary.Write(&o, le, uint16(0)) // characteristics
	o.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&o, le, [2]uint32{0, 0}) // virtual size, address
	binary.Write(&o, le, uint32(len(sec)))
	binary.Write(&o, le, uint32(rawPtr))
	binary.Write(&o, le, uint32(relPtr))
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, uint16(len(relocs)))
	binary.Write(&o, le, uint16(0))
	binary.Write(&o, le, uint32(0x40000040)) // initialized data | read
	o.Write(sec)
	for _, r := range relocs {
		binary.Write(&o, le, uint32(r))
		binary.Write(&o, le, uint32(0)) // symbol 0 (.rsrc)
		binary.Write(&o, le, uint16(3)) // IMAGE_REL_AMD64_ADDR32NB
	}
	o.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&o, le, uint32(0)) // value
	binary.Write(&o, le, int16(1))  // section number
	binary.Write(&o, le, uint16(0)) // type
	o.WriteByte(3)                  // storage class static
	o.WriteByte(0)                  // aux symbols
	binary.Write(&o, le, uint32(4)) // empty string table
	return o.Bytes()
}
