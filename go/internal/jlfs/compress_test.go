// SPDX-License-Identifier: BlueOak-1.0.0

package jlfs

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// blk is one link of a chain: the stored LZ4 bytes and what they must expand
// to.
type blk struct {
	data []byte
	raw  uint32
}

// payload assembles a compressed payload: the 32-byte descriptor, then the
// block chain. `total` is written into the header as-is so a test can state a
// wrong total on purpose.
func payload(name string, loadAddr, total uint32, blocks ...blk) []byte {
	b := make([]byte, BlobHeaderSize)
	binary.LittleEndian.PutUint32(b[0x00:0x04], 0xDEADBEEF)
	binary.LittleEndian.PutUint32(b[0x04:0x08], total)
	binary.LittleEndian.PutUint32(b[0x08:0x0c], loadAddr)
	copy(b[0x10:0x20], name)
	for _, k := range blocks {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(k.data)))
		b = binary.LittleEndian.AppendUint32(b, k.raw)
		b = append(b, k.data...)
	}
	return b
}

// token builds an LZ4 token from a literal count and a match length, for the
// cases where neither needs an extension byte. A match length of 0 means "no
// match follows"; anything else is stored less the minmatch of 4.
func token(lit, match int) byte {
	if match == 0 {
		return byte(lit << 4)
	}
	return byte(lit<<4 | (match - 4))
}

func TestDecompressLiteralsOnly(t *testing.T) {
	block := append([]byte{token(5, 0)}, []byte("HELLO")...)
	out, h, blocks, err := Decompress(payload("x.bin", 0x01c0a800, 5, blk{block, 5}))
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if string(out) != "HELLO" {
		t.Errorf("got %q, want \"HELLO\"", out)
	}
	if h.LoadAddr != 0x01c0a800 || h.Name != "x.bin" {
		t.Errorf("header wrong: %+v", h)
	}
	if len(blocks) != 1 || blocks[0].RawSize != 5 {
		t.Errorf("blocks wrong: %+v", blocks)
	}
}

func TestDecompressMatchWithinBlock(t *testing.T) {
	// "ABC", then copy 6 bytes from 3 back: ABCABCABC.
	block := []byte{token(3, 6), 'A', 'B', 'C', 0x03, 0x00}
	out, _, _, err := Decompress(payload("m", 0, 9, blk{block, 9}))
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if string(out) != "ABCABCABC" {
		t.Errorf("got %q, want ABCABCABC", out)
	}
}

// TestDecompressOverlappingRun covers the case that forbids a slice copy: an
// offset of 1 repeats one byte to fill a run, so the copy has to read bytes
// it is in the middle of writing.
func TestDecompressOverlappingRun(t *testing.T) {
	block := []byte{token(1, 10), 'Z', 0x01, 0x00}
	out, _, _, err := Decompress(payload("r", 0, 11, blk{block, 11}))
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if want := strings.Repeat("Z", 11); string(out) != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestDecompressExtendedLengths(t *testing.T) {
	lits := bytes.Repeat([]byte{'q'}, 20)
	// Literal length 20: nibble 15 plus an extension byte of 5.
	// Match length 23: nibble 15 plus an extension byte of 4, plus minmatch.
	block := []byte{0xFF, 0x05}
	block = append(block, lits...)
	block = append(block, 0x14, 0x00, 0x04) // offset 20, then the extension
	out, _, _, err := Decompress(payload("e", 0, 43, blk{block, 43}))
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if want := strings.Repeat("q", 43); string(out) != want {
		t.Errorf("got %d bytes %q, want 43 of 'q'", len(out), out)
	}
}

// TestDecompressLinkedBlocks is the property that a naive port gets wrong:
// the blocks share one output buffer, so a match in block 1 can reach back
// into block 0's output. Decoding each block into a fresh buffer fails here.
func TestDecompressLinkedBlocks(t *testing.T) {
	first := append([]byte{token(4, 0)}, []byte("ABCD")...)
	// No literals; match 4 bytes from 4 back, which is entirely in block 0.
	second := []byte{token(0, 4), 0x04, 0x00}
	out, _, blocks, err := Decompress(payload("link", 0, 8,
		blk{first, 4}, blk{second, 4}))
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if string(out) != "ABCDABCD" {
		t.Errorf("got %q, want ABCDABCD", out)
	}
	if len(blocks) != 2 {
		t.Errorf("decoded %d blocks, want 2", len(blocks))
	}
}

// TestDecompressRefusesShortResult is the guarantee the rest of the tool
// depends on: a payload that parses structurally but does not come out whole
// must be an error, never a short buffer returned as success. A short buffer
// is exactly how a missed decode becomes a confident wrong finding.
func TestDecompressRefusesShortResult(t *testing.T) {
	block := append([]byte{token(5, 0)}, []byte("HELLO")...)
	// The header claims 64 bytes; the chain delivers 5.
	_, _, _, err := Decompress(payload("short", 0, 64, blk{block, 5}))
	if err == nil {
		t.Fatal("a payload that decoded short reported success")
	}
	if !strings.Contains(err.Error(), "header says 64") {
		t.Errorf("error does not say what was expected: %v", err)
	}
}

func TestDecompressRejectsMalformed(t *testing.T) {
	cases := []struct {
		name  string
		block []byte
		raw   uint32
	}{
		// A zero match offset cannot occur in LZ4 and is the first thing a
		// wrong start offset produces.
		{"zero match offset", []byte{token(1, 4), 'A', 0x00, 0x00}, 5},
		// A match reaching before the start of output.
		{"offset past start", []byte{token(1, 4), 'A', 0x10, 0x00}, 5},
		// A literal run longer than the block.
		{"literal overrun", []byte{token(15, 0), 'A'}, 15},
		// A truncated match offset.
		{"truncated offset", []byte{token(1, 4), 'A', 0x01}, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := Decompress(payload("bad", 0, tc.raw, blk{tc.block, tc.raw})); err == nil {
				t.Fatal("decoded a malformed block without complaint")
			}
		})
	}
}

func TestDecompressRejectsImplausibleHeader(t *testing.T) {
	if _, _, _, err := Decompress(make([]byte, 8)); err == nil {
		t.Error("accepted a payload too short to hold a header")
	}
	// A zero total is not a payload.
	if _, _, _, err := Decompress(payload("z", 0, 0, blk{[]byte{0x00}, 1})); err == nil {
		t.Error("accepted a header claiming zero uncompressed bytes")
	}
}

// TestLooksCompressed pins the detection rule. The size comparison that
// preceded it was wrong on real data: uart_update.bin stores more bytes than
// it decodes to, because its blocks are incompressible.
func TestLooksCompressed(t *testing.T) {
	block := append([]byte{token(5, 0)}, []byte("HELLO")...)
	good := payload("ok", 0x01c0a800, 5, blk{block, 5})
	if !LooksCompressed(good) {
		t.Error("a well-formed chain was not recognised")
	}
	// Padded out to a 32-byte boundary with erased flash, as a container
	// stores a member.
	padded := append(bytes.Clone(good), bytes.Repeat([]byte{0xFF}, 8)...)
	if !LooksCompressed(padded) {
		t.Error("alignment padding defeated the recognition")
	}
	// A chain that stops short of the stated total does not tile the payload.
	if LooksCompressed(payload("short", 0, 64, blk{block, 5})) {
		t.Error("a chain that does not account for the stated size was accepted")
	}
	// Content that merely happens to be the right length.
	if LooksCompressed(bytes.Repeat([]byte{0x41}, 4096)) {
		t.Error("plain text was taken for a compressed payload")
	}
	if LooksCompressed(nil) {
		t.Error("nil was taken for a compressed payload")
	}
	// An expanding payload: stored bigger than decoded, which is the real
	// case the old heuristic got wrong.
	// A literal run of 300: nibble 15, then extension bytes 255 and 30.
	raw := bytes.Repeat([]byte{0x00}, 300)
	lit := append([]byte{0xF0, 0xFF, 300 - 15 - 255}, raw...)
	expanding := payload("expand", 0, 300, blk{lit, 300})
	if len(expanding) <= 300 {
		t.Fatalf("test fixture is not expanding: %d stored for 300", len(expanding))
	}
	if !LooksCompressed(expanding) {
		t.Error("a payload that expanded under compression was not recognised")
	}
}
