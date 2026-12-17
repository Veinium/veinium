// Command winres writes Windows resource objects (.syso) that the Go linker merges into an executable: the
// application icon, a VERSIONINFO block (publisher, product, description, version, copyright) and an application
// manifest (asInvoker, Windows 10/11, per-monitor DPI aware, UTF-8 code page).
//
// Windows Explorer, SmartScreen and antivirus engines read these fields: an executable without them looks like an
// anonymous binary. The output is deterministic (no timestamp), so reproducible release builds stay reproducible.
//
//	go run ./tools/winres -dir cmd/veiniumd -name veiniumd -desc "Veinium full node" -version 1.0.0 [-icon logo.ico]
//
// It writes <dir>/rsrc_windows_amd64.syso and <dir>/rsrc_windows_arm64.syso.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
	langEnUS    = 0x0409
)

type resource struct {
	typ, id uint32
	data    []byte
}

func main() {
	dir := flag.String("dir", "", "package directory of the command (the .syso files are written there)")
	name := flag.String("name", "", "executable name without .exe (OriginalFilename / InternalName)")
	desc := flag.String("desc", "", "FileDescription, shown by Explorer and in UAC/SmartScreen dialogs")
	version := flag.String("version", "0.0.0", "semantic version, e.g. 1.0.0 or 1.0.0-testnet6")
	icon := flag.String("icon", "", "optional .ico file to embed as the application icon")
	gui := flag.Bool("gui", false, "GUI application (adds common-controls v6 to the manifest)")
	flag.Parse()
	if *dir == "" || *name == "" || *desc == "" {
		log.Fatal("-dir, -name and -desc are required")
	}
	var res []resource
	if *icon != "" {
		ico, err := os.ReadFile(*icon)
		if err != nil {
			log.Fatal(err)
		}
		r, err := iconResources(ico)
		if err != nil {
			log.Fatal(err)
		}
		res = append(res, r...)
	}
	vi, err := versionInfo(*name, *desc, *version)
	if err != nil {
		log.Fatal(err)
	}
	res = append(res, resource{rtVersion, 1, vi}, resource{rtManifest, 1, []byte(manifest(*name, *version, *gui))})
	for _, m := range []struct {
		arch    string
		machine uint16
		reloc   uint16
	}{{"amd64", 0x8664, 3 /* IMAGE_REL_AMD64_ADDR32NB */}, {"arm64", 0xAA64, 2 /* IMAGE_REL_ARM64_ADDR32NB */}} {
		out := filepath.Join(*dir, "rsrc_windows_"+m.arch+".syso")
		if err := os.WriteFile(out, coff(res, m.machine, m.reloc), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", out)
	}
}

// versionNumbers maps "1.2.3-testnet6" to 1.2.3.6 (the fourth number is the first number in the suffix).
func versionNumbers(v string) ([4]uint16, error) {
	m := regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z.]*?(\d+)?[0-9A-Za-z.]*)?$`).FindStringSubmatch(v)
	if m == nil {
		return [4]uint16{}, fmt.Errorf("version %q is not a semantic version", v)
	}
	var n [4]uint16
	for i := 0; i < 4; i++ {
		if m[i+1] == "" {
			continue
		}
		x, err := strconv.ParseUint(m[i+1], 10, 16)
		if err != nil {
			return n, err
		}
		n[i] = uint16(x)
	}
	return n, nil
}

func utf16z(s string) []byte {
	var b bytes.Buffer
	for _, c := range utf16.Encode([]rune(s)) {
		binary.Write(&b, binary.LittleEndian, c)
	}
	b.Write([]byte{0, 0})
	return b.Bytes()
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

// node writes one VS_VERSIONINFO-style block: wLength, wValueLength, wType, szKey, padding, value, padding, children.
func node(key string, value []byte, valueLen uint16, text bool, children ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0}) // length, patched below
	binary.Write(&b, binary.LittleEndian, valueLen)
	t := uint16(0)
	if text {
		t = 1
	}
	binary.Write(&b, binary.LittleEndian, t)
	b.Write(utf16z(key))
	pad4(&b)
	b.Write(value)
	for _, c := range children {
		pad4(&b)
		b.Write(c)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

func versionInfo(name, desc, version string) ([]byte, error) {
	n, err := versionNumbers(version)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var ffi bytes.Buffer // VS_FIXEDFILEINFO
	ms := uint32(n[0])<<16 | uint32(n[1])
	ls := uint32(n[2])<<16 | uint32(n[3])
	for _, v := range []uint32{0xFEEF04BD, 0x00010000, ms, ls, ms, ls, 0x3F, 0, 0x00040004 /* VOS_NT_WINDOWS32 */, 1 /* VFT_APP */, 0, 0, 0} {
		binary.Write(&ffi, le, v)
	}
	strs := [][2]string{
		{"CompanyName", "The Veinium developers"},
		{"FileDescription", desc},
		{"FileVersion", version},
		{"InternalName", name},
		{"LegalCopyright", "Copyright (c) 2026 The Veinium developers. MIT License."},
		{"OriginalFilename", name + ".exe"},
		{"ProductName", "Veinium"},
		{"ProductVersion", version},
		{"Comments", "https://veinium.org - source: https://github.com/Veinium/veinium"},
	}
	var kids [][]byte
	for _, s := range strs {
		v := utf16z(s[1])
		kids = append(kids, node(s[0], v, uint16(len(v)/2), true))
	}
	table := node("040904B0", nil, 0, true, kids...) // en-US, Unicode
	sfi := node("StringFileInfo", nil, 0, true, table)
	var tr bytes.Buffer
	binary.Write(&tr, le, uint16(langEnUS))
	binary.Write(&tr, le, uint16(1200))
	vfi := node("VarFileInfo", nil, 0, true, node("Translation", tr.Bytes(), 4, false))
	return node("VS_VERSION_INFO", ffi.Bytes(), uint16(ffi.Len()), false, sfi, vfi), nil
}

func manifest(name, version string, gui bool) string {
	n, _ := versionNumbers(version)
	deps := ""
	if gui {
		deps = `<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>`
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<assemblyIdentity type="win32" name="org.veinium.%s" version="%d.%d.%d.%d"/>
<description>Veinium</description>
%s
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>
<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/></application></compatibility>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
<dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
</windowsSettings></application>
</assembly>
`, name, n[0], n[1], n[2], n[3], deps)
}

// iconResources splits a .ico file into RT_ICON images (ids 1..n) and the RT_GROUP_ICON directory (id 1).
func iconResources(ico []byte) ([]resource, error) {
	le := binary.LittleEndian
	if len(ico) < 6 || le.Uint16(ico[2:]) != 1 {
		return nil, errors.New("not an .ico file")
	}
	n := int(le.Uint16(ico[4:]))
	var grp bytes.Buffer
	binary.Write(&grp, le, [3]uint16{0, 1, uint16(n)})
	var res []resource
	for i := 0; i < n; i++ {
		e := ico[6+16*i : 6+16*i+16]
		size, off := le.Uint32(e[8:]), le.Uint32(e[12:])
		if int(off+size) > len(ico) {
			return nil, errors.New("truncated .ico")
		}
		res = append(res, resource{rtIcon, uint32(i + 1), ico[off : off+size]})
		grp.Write(e[:8])
		binary.Write(&grp, le, size)
		binary.Write(&grp, le, uint16(i+1))
	}
	return append(res, resource{rtGroupIcon, 1, grp.Bytes()}), nil
}

// coff writes a COFF object with one .rsrc section holding a three-level resource tree (type / id / language).
// Data entries hold section-relative offsets fixed up by ADDR32NB relocations against the section symbol.
func coff(res []resource, machine, relocType uint16) []byte {
	const dirSize, entSize, dataEntSize = 16, 8, 16
	le := binary.LittleEndian
	var types []uint32
	byType := map[uint32][]int{}
	for i, r := range res {
		if _, ok := byType[r.typ]; !ok {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], i)
	}
	// sort types ascending (resource directories must be sorted by id)
	for i := range types {
		for j := i + 1; j < len(types); j++ {
			if types[j] < types[i] {
				types[i], types[j] = types[j], types[i]
			}
		}
	}
	root := 0
	cur := dirSize + len(types)*entSize
	typeDir := map[uint32]int{}
	for _, t := range types {
		typeDir[t] = cur
		cur += dirSize + len(byType[t])*entSize
	}
	langDir := make([]int, len(res))
	for _, t := range types {
		for _, i := range byType[t] {
			langDir[i] = cur
			cur += dirSize + entSize
		}
	}
	dataEnt := make([]int, len(res))
	for i := range res {
		dataEnt[i] = cur
		cur += dataEntSize
	}
	align := func(v int) int { return (v + 7) &^ 7 }
	dataOff := make([]int, len(res))
	cur = align(cur)
	for i, r := range res {
		dataOff[i] = cur
		cur = align(cur + len(r.data))
	}
	sec := make([]byte, cur)
	const sub = 0x80000000
	setDir := func(at, ids int) { le.PutUint16(sec[at+14:], uint16(ids)) }
	setEnt := func(at int, id, off uint32) { le.PutUint32(sec[at:], id); le.PutUint32(sec[at+4:], off) }
	setDir(root, len(types))
	for k, t := range types {
		setEnt(root+dirSize+k*entSize, t, sub|uint32(typeDir[t]))
		setDir(typeDir[t], len(byType[t]))
		for j, i := range byType[t] {
			setEnt(typeDir[t]+dirSize+j*entSize, res[i].id, sub|uint32(langDir[i]))
		}
	}
	var relocs []int
	for i, r := range res {
		setDir(langDir[i], 1)
		setEnt(langDir[i]+dirSize, langEnUS, uint32(dataEnt[i]))
		le.PutUint32(sec[dataEnt[i]:], uint32(dataOff[i]))
		le.PutUint32(sec[dataEnt[i]+4:], uint32(len(r.data)))
		relocs = append(relocs, dataEnt[i])
		copy(sec[dataOff[i]:], r.data)
	}
	var o bytes.Buffer
	const hdr, shdr = 20, 40
	rawPtr := hdr + shdr
	relPtr := rawPtr + len(sec)
	symPtr := relPtr + 10*len(relocs)
	binary.Write(&o, le, machine)
	binary.Write(&o, le, uint16(1))
	binary.Write(&o, le, uint32(0)) // timestamp 0: deterministic
	binary.Write(&o, le, uint32(symPtr))
	binary.Write(&o, le, uint32(1))
	binary.Write(&o, le, uint16(0))
	binary.Write(&o, le, uint16(0))
	o.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&o, le, [2]uint32{0, 0})
	binary.Write(&o, le, uint32(len(sec)))
	binary.Write(&o, le, uint32(rawPtr))
	binary.Write(&o, le, uint32(relPtr))
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, uint16(len(relocs)))
	binary.Write(&o, le, uint16(0))
	binary.Write(&o, le, uint32(0x40000040))
	o.Write(sec)
	for _, r := range relocs {
		binary.Write(&o, le, uint32(r))
		binary.Write(&o, le, uint32(0))
		binary.Write(&o, le, relocType)
	}
	o.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&o, le, uint32(0))
	binary.Write(&o, le, int16(1))
	binary.Write(&o, le, uint16(0))
	o.WriteByte(3)
	o.WriteByte(0)
	binary.Write(&o, le, uint32(4))
	return o.Bytes()
}
