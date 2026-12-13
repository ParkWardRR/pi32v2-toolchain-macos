// SPDX-License-Identifier: BlueOak-1.0.0

package jlfs

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// TestCRC16KnownVector pins the CRC to CRC-16/XMODEM. Every structural check
// in this package rests on it, so if it drifts, a walk over a real image
// terminates at the first entry and reports an empty container rather than
// failing.
func TestCRC16KnownVector(t *testing.T) {
	// The standard check value for CRC-16/XMODEM.
	if got := CRC16([]byte("123456789")); got != 0x31C3 {
		t.Fatalf("CRC16(\"123456789\") = %04X, want 31C3", got)
	}
	if got := CRC16(nil); got != 0 {
		t.Errorf("CRC16(nil) = %04X, want 0000", got)
	}
}

// TestEncIsItsOwnInverse is the property the whole descramble path relies on:
// one function both scrambles and unscrambles, so Open can try a read both
// ways without a second implementation to keep in step.
func TestEncIsItsOwnInverse(t *testing.T) {
	in := []byte("uboot.boot\x00\x00\x00\x00\x00\x00 and some more bytes")
	if got := Enc(Enc(in, DefaultKey), DefaultKey); !bytes.Equal(got, in) {
		t.Fatalf("Enc(Enc(x)) = %q, want %q", got, in)
	}
	if bytes.Equal(Enc(in, DefaultKey), in) {
		t.Error("Enc did not change the input at all")
	}
}

// entry builds a well-formed 32-byte entry with a correct header CRC.
func entry(dataCRC uint16, off, size uint32, attr uint8, index uint16, name string) []byte {
	body := make([]byte, EntrySize-2)
	binary.LittleEndian.PutUint16(body[0:2], dataCRC)
	binary.LittleEndian.PutUint32(body[2:6], off)
	binary.LittleEndian.PutUint32(body[6:10], size)
	body[10] = attr
	body[11] = 0xFF
	binary.LittleEndian.PutUint16(body[12:14], index)
	copy(body[14:14+NameLen], name)
	out := make([]byte, 0, EntrySize)
	out = binary.LittleEndian.AppendUint16(out, CRC16(body))
	return append(out, body...)
}

// image lays out a minimal container: no flash header, entries from 0, data
// after them.
func image(entries ...[]byte) []byte {
	var b []byte
	for _, e := range entries {
		b = append(b, e...)
	}
	return b
}

func TestParseEntryRequiresHeaderCRC(t *testing.T) {
	raw := entry(0, 0x100, 16, TypeFile, 0, "app.bin")
	if _, err := ParseEntry(raw, 0, false); err != nil {
		t.Fatalf("a well-formed entry did not parse: %v", err)
	}
	// Flip one byte of the body: the CRC must now reject it. Without this,
	// a walk reinterprets payload bytes as further entries and invents
	// members that are not there.
	bad := bytes.Clone(raw)
	bad[20] ^= 0x01
	if _, err := ParseEntry(bad, 0, false); err == nil {
		t.Fatal("an entry with a corrupt body parsed anyway")
	}
	// And the scrambled form must parse only with descrambling asked for.
	scrambled := Enc(raw, DefaultKey)
	if _, err := ParseEntry(scrambled, 0, false); err == nil {
		t.Fatal("a scrambled entry parsed as plaintext")
	}
	if _, err := ParseEntry(scrambled, 0, true); err != nil {
		t.Fatalf("a scrambled entry did not parse with descramble: %v", err)
	}
}

func TestWalkStopsAtNonZeroIndex(t *testing.T) {
	blob := image(
		entry(0, 0x80, 4, TypeBoot, 0, "uboot.boot"),
		entry(0, 0x84, 4, TypeFile, 0, "isd_config.ini"),
		entry(0, 0x88, 4, TypeFile, 7, "last.bin"),
		entry(0, 0x8c, 4, TypeFile, 0, "never-reached.bin"),
	)
	got := Walk(blob, 0, false)
	if len(got) != 3 {
		t.Fatalf("walked %d entries, want 3 (a nonzero index ends the list)", len(got))
	}
	if got[2].Name != "last.bin" {
		t.Errorf("last entry is %q, want last.bin", got[2].Name)
	}
}

func TestOpenPrefersPlaintextAndFindsBase(t *testing.T) {
	// A list at 0 with no flash header: Open should fall through 0x20 to 0.
	blob := make([]byte, 0x200)
	copy(blob, image(entry(0, 0x100, 4, TypeFile, 1, "only.bin")))
	img, err := Open(blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if img.Base != 0 {
		t.Errorf("base %#x, want 0", img.Base)
	}
	if img.Descrambled {
		t.Error("reported descrambled for a plaintext list")
	}
	if img.Header != nil {
		t.Error("invented a flash header where there is none")
	}
}

func TestOpenRejectsNoise(t *testing.T) {
	blob := make([]byte, 1024)
	for i := range blob {
		blob[i] = byte(i * 7)
	}
	if _, err := Open(blob); err == nil {
		t.Fatal("Open accepted arbitrary bytes as a container")
	} else if !strings.Contains(err.Error(), "CRC") {
		t.Errorf("error does not say why: %v", err)
	}
}

func TestEntryDataBoundsAndUndefinedSize(t *testing.T) {
	blob := make([]byte, 64)
	e := Entry{Name: "x", Offset: 32, Size: 64}
	if _, err := e.Data(blob); err == nil {
		t.Error("a member running past EOF read anyway")
	}
	// 0xFFFFFFFF means "variable", not "four gigabytes".
	v := Entry{Name: "app_dir_head", Offset: 0, Size: 0xFFFFFFFF}
	if v.SizeDefined() {
		t.Error("0xFFFFFFFF reported as a defined size")
	}
	if _, err := v.Data(blob); err == nil {
		t.Error("a member with an undefined size produced a byte range")
	}
}

func TestCompressedFlagAndKind(t *testing.T) {
	e := Entry{Attr: TypeBoot | AttrCompressed}
	if !e.Compressed() {
		t.Error("attr bit 6 did not read as compressed")
	}
	if k := e.Kind(); !strings.Contains(k, "compressed") || !strings.Contains(k, "boot") {
		t.Errorf("Kind() = %q, want it to name both boot and compressed", k)
	}
	if (Entry{Attr: TypeFile}).Compressed() {
		t.Error("a plain file read as compressed")
	}
}

func TestFlashHeaderRoundTrip(t *testing.T) {
	// Built in JieLi's own order, which is what makes the half-ciphertext,
	// still-CRC-correct header on a real image possible:
	//
	//   fill with 0xFF -> write VID and PID -> scramble the whole buffer ->
	//   write the remaining fields and the CRC into it -> unscramble back.
	//
	// VID and PID survive as plaintext in the stored bytes because they were
	// written before the first scramble and Enc is an involution; everything
	// written after it lands as plaintext in the *descrambled* view instead.
	buf := bytes.Repeat([]byte{0xFF}, HeaderSize)
	copy(buf[4:8], "0.01")
	copy(buf[16:32], append([]byte("AC791N_STORY"), bytes.Repeat([]byte{0xFF}, 4)...))
	buf = Enc(buf, DefaultKey)
	binary.LittleEndian.PutUint16(buf[2:4], 544)
	binary.LittleEndian.PutUint32(buf[8:12], 0xFFF000)
	buf[12] = 2
	buf[13] = 16
	buf[15] = 0
	binary.LittleEndian.PutUint16(buf[0:2], CRC16(buf[2:]))
	blob := Enc(buf, DefaultKey)

	h, ok := ParseFlashHeader(blob, 0)
	if !ok {
		t.Fatal("a header built to spec did not parse")
	}
	if h.FlashSize != 0xFFF000 || h.FSVersion != 2 || h.BlockAlign != 16 || h.BurnerSize != 544 {
		t.Errorf("fields wrong: %+v", h)
	}
	// The padding is erased flash, not NULs, so it has to be trimmed as such.
	if h.VID != "0.01" || h.PID != "AC791N_STORY" {
		t.Errorf("VID %q PID %q, want \"0.01\" and \"AC791N_STORY\"", h.VID, h.PID)
	}
	if _, ok := ParseFlashHeader(bytes.Repeat([]byte{0}, HeaderSize), 0); ok {
		t.Error("all-zero bytes parsed as a flash header")
	}
}

func TestFindSearchesNestedAndNamesWhatIsThere(t *testing.T) {
	// A top-level list whose dirhead points at a nested list further in.
	const nestedAt = 0x40
	top := image(
		entry(0, 0x200, 4, TypeFile, 0, "isd_config.ini"),
		entry(0, nestedAt, 0xFFFFFFFF, TypeDirHead|AttrAppDir, 1, "app_dir_head"),
	)
	blob := make([]byte, 0x400)
	copy(blob, top)
	copy(blob[nestedAt:], image(entry(0, 0x300, 4, TypeFile, 1, "app.bin")))

	img, err := Open(blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := len(img.Flatten()); got != 3 {
		t.Fatalf("Flatten found %d members, want 3 (2 top + 1 nested)", got)
	}
	if _, err := img.Find("app.bin"); err != nil {
		t.Errorf("Find did not reach the nested member: %v", err)
	}
	// Case-insensitive, because member names come off a screen.
	if _, err := img.Find("APP.BIN"); err != nil {
		t.Errorf("Find is case-sensitive: %v", err)
	}
	err = func() error { _, e := img.Find("nope.bin"); return e }()
	if err == nil {
		t.Fatal("Find invented a member")
	}
	// The error has to list what is actually there, or the next step is
	// guessing at names.
	if !strings.Contains(err.Error(), "app.bin") {
		t.Errorf("error does not list the real members: %v", err)
	}
}

// TestNestedRefusesRAMAddress covers the trap that made automatic descent
// unsafe: in a stock image `app_area_head` stores a RAM address, not a file
// offset, so descending on the type nibble alone invents members.
func TestNestedRefusesRAMAddress(t *testing.T) {
	blob := make([]byte, 0x200)
	copy(blob, image(entry(0, 0x02000120, 0x100, TypeDir|AttrAppDir, 1, "app_area_head")))
	img, err := Open(blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if sub := img.Nested(img.Entries[0]); sub != nil {
		t.Fatal("descended into an offset that is past the end of the file")
	}
	if got := len(img.Flatten()); got != 1 {
		t.Errorf("Flatten returned %d members, want just the directory itself", got)
	}
}
