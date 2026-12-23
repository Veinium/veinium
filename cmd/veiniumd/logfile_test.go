package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// debug.log never grows past its cap: a flood of log lines (e.g. from a peer) rotates it into debug.log.1, so
// the two files together stay under twice the cap.
func TestDebugLogCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "debug.log")
	c, err := openCapFile(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	line := append(bytes.Repeat([]byte("x"), 99), '\n')
	for range 1000 {
		if _, err := c.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	var total int64
	for _, f := range []string{p, p + ".1"} {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > 1000 {
			t.Fatalf("%s is %d bytes, cap 1000", f, st.Size())
		}
		total += st.Size()
	}
	if total < 1000 {
		t.Fatalf("only %d bytes kept", total)
	}
	// Reopening an existing file continues from its size.
	c, err = openCapFile(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if st, _ := os.Stat(p); c.size != st.Size() {
		t.Fatalf("size %d, file %d", c.size, st.Size())
	}
}
