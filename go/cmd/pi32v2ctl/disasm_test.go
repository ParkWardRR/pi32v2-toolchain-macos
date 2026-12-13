// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"flag"
	"strings"
	"testing"
)

// TestParseAddr pins the one rule that matters here: an address is never
// guessed at. Reading `0200d9d8` as decimal would carve a window 200 MB away
// from the one asked for and disassemble it without complaint, which is the
// failure `disasm` exists to prevent rather than to commit.
func TestParseAddr(t *testing.T) {
	ok := []struct {
		in   string
		want uint64
	}{
		{"0x0200d9d8", 0x0200d9d8},
		{"0X200D9D8", 0x200d9d8},
		{"0x0", 0},
		{"256", 256},
		{"0", 0},
		{" 0x20 ", 0x20},
	}
	for _, c := range ok {
		got, err := parseAddr(c.in, "-at")
		if err != nil {
			t.Errorf("parseAddr(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseAddr(%q) = %#x, want %#x", c.in, got, c.want)
		}
	}

	bad := []struct{ in, mentions string }{
		{"0200d9d8", "can only be hex"}, // a pointer pasted without its prefix
		{"d9d8", "can only be hex"},
		{"01000", "octal"}, // ambiguous: octal, or hex missing its prefix
		{"", "not a number"},
		{"0xzz", "not a number"},
		{"12.5", "not a number"},
	}
	for _, c := range bad {
		_, err := parseAddr(c.in, "-at")
		if err == nil {
			t.Errorf("parseAddr(%q) was accepted; it is ambiguous or invalid", c.in)
			continue
		}
		if !strings.Contains(err.Error(), c.mentions) {
			t.Errorf("parseAddr(%q) error %q does not mention %q", c.in, err, c.mentions)
		}
	}
}

// TestParseMixed covers flags written after the filename, which is where a
// reader naturally puts them and where Go's flag package stops looking.
func TestParseMixed(t *testing.T) {
	newFS := func() (*flag.FlagSet, *bool, *string) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(nilWriter{})
		b := fs.Bool("raw", false, "")
		s := fs.String("o", "", "")
		return fs, b, s
	}

	for _, args := range [][]string{
		{"-raw", "-o", "out.bin", "img.bin", "app.bin"},
		{"img.bin", "app.bin", "-raw", "-o", "out.bin"},
		{"img.bin", "-raw", "app.bin", "-o", "out.bin"},
	} {
		fs, raw, out := newFS()
		pos, err := parseMixed(fs, args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if len(pos) != 2 || pos[0] != "img.bin" || pos[1] != "app.bin" {
			t.Errorf("%v: positionals %v, want [img.bin app.bin]", args, pos)
		}
		if !*raw || *out != "out.bin" {
			t.Errorf("%v: raw=%v out=%q, want true and out.bin", args, *raw, *out)
		}
	}

	// An unknown flag still has to be an error, wherever it appears.
	fs, _, _ := newFS()
	if _, err := parseMixed(fs, []string{"img.bin", "-nope"}); err == nil {
		t.Error("an unknown flag after a positional was accepted")
	}
}

type nilWriter struct{}

func (nilWriter) Write(p []byte) (int, error) { return len(p), nil }
