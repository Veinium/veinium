// Command release is the deterministic packaging helper of scripts/release.ps1 and scripts/release.sh.
//
//	release archive -o veinium-1.0.0-linux-amd64.tar.gz -prefix veinium-1.0.0-linux-amd64 -mtime 1797444867 \
//	        veiniumd veinium-cli README.md=path/to/README.md ...
//	release sums -dir dist/release/1.0.0 [-o SHA256SUMS]
//	release compare SHA256SUMS other/SHA256SUMS
//
// Archives are byte-for-byte reproducible for a given Go version: entries are sorted by name, every entry gets the
// same modification time (SOURCE_DATE_EPOCH), owner 0/0 without names, mode 0755 for programs and 0644 for the
// rest, and the gzip header carries no name and no time. The format follows the output name: .zip or .tar.gz.
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "archive":
		err = cmdArchive(os.Args[2:])
	case "sums":
		err = cmdSums(os.Args[2:])
	case "compare":
		err = cmdCompare(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: release archive|sums|compare ... (see the package comment)")
	os.Exit(2)
}

type entry struct {
	name, path string
	exec       bool
}

func cmdArchive(args []string) error {
	fs := flag.NewFlagSet("archive", flag.ContinueOnError)
	out := fs.String("o", "", "output archive (.zip or .tar.gz)")
	prefix := fs.String("prefix", "", "top-level directory inside the archive")
	mtime := fs.Int64("mtime", -1, "modification time of every entry (Unix seconds, SOURCE_DATE_EPOCH)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *prefix == "" || *mtime < 0 || fs.NArg() == 0 {
		return errors.New("archive needs -o, -prefix, -mtime and at least one file")
	}
	var es []entry
	seen := map[string]bool{}
	for _, a := range fs.Args() {
		name, path, ok := strings.Cut(a, "=")
		if !ok {
			name, path = filepath.Base(a), a
		}
		if seen[name] {
			return fmt.Errorf("duplicate entry %s", name)
		}
		seen[name] = true
		es = append(es, entry{name: name, path: path, exec: isProgram(name)})
	}
	sort.Slice(es, func(i, j int) bool { return es[i].name < es[j].name })
	t := time.Unix(*mtime, 0).UTC()
	var buf bytes.Buffer
	var err error
	switch {
	case strings.HasSuffix(*out, ".zip"):
		err = writeZip(&buf, *prefix, es, t)
	case strings.HasSuffix(*out, ".tar.gz"):
		err = writeTarGz(&buf, *prefix, es, t)
	default:
		err = fmt.Errorf("unknown archive format: %s", *out)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(*out, buf.Bytes(), 0o644)
}

// isProgram reports whether an archive entry is one of the release binaries (mode 0755).
func isProgram(name string) bool {
	return strings.HasPrefix(name, "veinium") && (filepath.Ext(name) == "" || filepath.Ext(name) == ".exe")
}

func mode(e entry) int64 {
	if e.exec {
		return 0o755
	}
	return 0o644
}

func writeTarGz(w io.Writer, prefix string, es []entry, t time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.Header = gzip.Header{OS: 255} // no name, no time
	tw := tar.NewWriter(gz)
	hdr := func(name string, typ byte, mode, size int64) *tar.Header {
		return &tar.Header{Typeflag: typ, Name: name, Mode: mode, Size: size, ModTime: t, Format: tar.FormatUSTAR}
	}
	if err := tw.WriteHeader(hdr(prefix+"/", tar.TypeDir, 0o755, 0)); err != nil {
		return err
	}
	for _, e := range es {
		data, err := os.ReadFile(e.path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(hdr(prefix+"/"+e.name, tar.TypeReg, mode(e), int64(len(data)))); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeZip(w io.Writer, prefix string, es []entry, t time.Time) error {
	zw := zip.NewWriter(w)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})
	dir := &zip.FileHeader{Name: prefix + "/", Method: zip.Store, Modified: t}
	dir.SetMode(os.ModeDir | 0o755)
	if _, err := zw.CreateHeader(dir); err != nil {
		return err
	}
	for _, e := range es {
		data, err := os.ReadFile(e.path)
		if err != nil {
			return err
		}
		fh := &zip.FileHeader{Name: prefix + "/" + e.name, Method: zip.Deflate, Modified: t}
		fh.SetMode(os.FileMode(mode(e)))
		f, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
	}
	return zw.Close()
}

func cmdSums(args []string) error {
	fs := flag.NewFlagSet("sums", flag.ContinueOnError)
	dir := fs.String("dir", "", "directory holding the release archives")
	out := fs.String("o", "SHA256SUMS", "output file name (inside -dir)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("sums needs -dir")
	}
	ents, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if e.Type().IsRegular() && (strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".exe")) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("no .zip or .tar.gz in " + *dir)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		sum, err := fileSHA256(filepath.Join(*dir, n))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", sum, n)
	}
	return os.WriteFile(filepath.Join(*dir, *out), []byte(b.String()), 0o644)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// cmdCompare checks that two SHA256SUMS files list the same names with the same hashes.
func cmdCompare(args []string) error {
	if len(args) != 2 {
		return errors.New("compare needs two SHA256SUMS files")
	}
	a, err := readSums(args[0])
	if err != nil {
		return err
	}
	b, err := readSums(args[1])
	if err != nil {
		return err
	}
	bad := 0
	for n, h := range a {
		switch hb, ok := b[n]; {
		case !ok:
			fmt.Printf("only in %s: %s\n", args[0], n)
			bad++
		case hb != h:
			fmt.Printf("DIFFERENT %s\n  %s\n  %s\n", n, h, hb)
			bad++
		}
	}
	for n := range b {
		if _, ok := a[n]; !ok {
			fmt.Printf("only in %s: %s\n", args[1], n)
			bad++
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d difference(s): the build is NOT reproducible", bad)
	}
	fmt.Printf("identical: %d files, same SHA-256\n", len(a))
	return nil
}

func readSums(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		h, n, ok := strings.Cut(line, "  ")
		if !ok || len(h) != 64 {
			return nil, fmt.Errorf("%s:%s: bad line", path, strconv.Itoa(ln))
		}
		m[strings.TrimPrefix(n, "*")] = h
	}
	return m, sc.Err()
}
