package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// build writes the same two files in a fresh directory (with a different file mtime each time) and archives them.
func build(t *testing.T, zipFormat bool) []byte {
	dir := t.TempDir()
	p1, p2 := filepath.Join(dir, "veiniumd"), filepath.Join(dir, "README.md")
	os.WriteFile(p1, []byte("binary"), 0o600)
	os.WriteFile(p2, []byte("# readme\n"), 0o600)
	now := time.Now()
	os.Chtimes(p1, now, now)
	var buf bytes.Buffer
	es := []entry{{name: "README.md", path: p2}, {name: "veiniumd", path: p1, exec: true}}
	var err error
	if zipFormat {
		err = writeZip(&buf, "veinium-x", es, time.Unix(1797379200, 0).UTC())
	} else {
		err = writeTarGz(&buf, "veinium-x", es, time.Unix(1797379200, 0).UTC())
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	return buf.Bytes()
}

func TestArchivesAreReproducible(t *testing.T) {
	for _, z := range []bool{false, true} {
		a, b := build(t, z), build(t, z)
		if !bytes.Equal(a, b) {
			t.Fatalf("zip=%v: archives differ", z)
		}
	}
}

func TestTarContent(t *testing.T) {
	gz, err := gzip.NewReader(bytes.NewReader(build(t, false)))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
		if h.Name == "veinium-x/veiniumd" && h.Mode != 0o755 || h.Name == "veinium-x/README.md" && h.Mode != 0o644 {
			t.Fatalf("%s mode %o", h.Name, h.Mode)
		}
		if h.ModTime.Unix() != 1797379200 || h.Uid != 0 || h.Uname != "" {
			t.Fatalf("%s: %v %d %q", h.Name, h.ModTime, h.Uid, h.Uname)
		}
	}
	if len(names) != 3 || names[1] != "veinium-x/README.md" {
		t.Fatalf("entries %v", names)
	}
}

func TestZipContent(t *testing.T) {
	raw := build(t, true)
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 3 || zr.File[2].Name != "veinium-x/veiniumd" || zr.File[2].Mode().Perm() != 0o755 {
		t.Fatalf("zip entries")
	}
}

func TestIsProgram(t *testing.T) {
	for n, want := range map[string]bool{"veiniumd": true, "veinium-cli.exe": true, "README.md": false, "LICENSE": false,
		"veinium.conf.example": false} {
		if isProgram(n) != want {
			t.Errorf("isProgram(%s)", n)
		}
	}
}
