// SPDX-License-Identifier: BlueOak-1.0.0

// Package jlfs reads the container a JieLi firmware image actually is.
//
// An image is not one blob: it is a 32-byte flash header followed by a list
// of 32-byte member entries, and some of those members are compressed. That
// matters here for one reason. A string or symbol search over a *compressed*
// member returns nothing, and nothing is indistinguishable from "this
// firmware does not contain that symbol" — so the absence reads as a finding
// when it is really a missed decode step. This package exists so that
// enumerating members, seeing which carry the compression flag, and searching
// the decoded bytes is one command rather than folklore.
//
// Format reference: the `jlfs2_flash_header` and `jlfs2_file_entry` layouts
// published in the jieli datafmt notes, cross-checked against JieLi's own
// `mkjlfs.py` and verified here against a stock e-reader image whose member
// table accounts for the file exactly.
package jlfs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	// HeaderSize is the flash header at the start of an image.
	HeaderSize = 32
	// EntrySize is one member entry in the list that follows it.
	EntrySize = 32
	// NameLen is the fixed, NUL-padded member name field.
	NameLen = 16
)

// Attribute bits in an entry's `attr` byte. Bits 0..3 are a type; the rest
// are independent flags.
const (
	AttrTypeMask = 0x0F
	// AttrSpecial marks an absolute-address or special-area entry.
	AttrSpecial = 0x10
	// AttrCompressed is the bit this package exists for: bit 6, set on a
	// member whose stored bytes are a chain of compressed blocks rather than
	// the content itself.
	AttrCompressed = 0x40
	// AttrAppDir is set within and for `app_dir_head`.
	AttrAppDir = 0x80
)

// Member types, the low nibble of `attr`.
const (
	TypeBoot    = 0 // uboot.boot, the SPL
	TypeDirHead = 1 // app_dir_head
	TypeFile    = 2
	TypeDir     = 3
)

// Entry is one member of the image.
type Entry struct {
	HdrOff  int64  // where this entry's own 32-byte header is
	HdrCRC  uint16 // CRC-16 of the 30 bytes after it
	DataCRC uint16 // CRC-16 of the member's stored bytes; 0xFFFF when variable
	Offset  uint32 // where the member's bytes start
	Size    uint32 // how many there are; 0xFFFFFFFF means undefined
	Attr    uint8
	Resvd   uint8
	Index   uint16 // nonzero marks the last entry in the list
	Name    string
}

// Compressed reports whether the member's stored bytes need decoding before
// anything can be read out of them.
func (e Entry) Compressed() bool { return e.Attr&AttrCompressed != 0 }

// Type is the low nibble of the attribute byte.
func (e Entry) Type() uint8 { return e.Attr & AttrTypeMask }

// IsDir reports whether this entry nests another member list.
func (e Entry) IsDir() bool { return e.Type() == TypeDir }

// SizeDefined reports whether Size is a real byte count. `app_dir_head` and
// other variable members store 0xFFFFFFFF, and treating that as a length
// carves most of the address space.
func (e Entry) SizeDefined() bool { return e.Size != 0xFFFFFFFF }

// Kind names the attribute byte for a human, flags included.
func (e Entry) Kind() string {
	var b []string
	switch e.Type() {
	case TypeBoot:
		b = append(b, "boot")
	case TypeDirHead:
		b = append(b, "dirhead")
	case TypeFile:
		b = append(b, "file")
	case TypeDir:
		b = append(b, "dir")
	default:
		b = append(b, fmt.Sprintf("type%d", e.Type()))
	}
	if e.Attr&AttrSpecial != 0 {
		b = append(b, "special")
	}
	if e.Compressed() {
		b = append(b, "compressed")
	}
	if e.Attr&AttrAppDir != 0 {
		b = append(b, "appdir")
	}
	return strings.Join(b, "+")
}

// Data returns the member's stored bytes — still compressed if the
// compression flag is set. It does not decode; see Decompress.
func (e Entry) Data(blob []byte) ([]byte, error) {
	if !e.SizeDefined() {
		return nil, fmt.Errorf("member %q has an undefined size (0xFFFFFFFF); "+
			"there is no byte range to read", e.Name)
	}
	end := uint64(e.Offset) + uint64(e.Size)
	if end > uint64(len(blob)) {
		return nil, fmt.Errorf("member %q spans %#x..%#x but the image is only "+
			"%#x bytes; this is a truncated or wrongly based image, not a short read",
			e.Name, e.Offset, end, len(blob))
	}
	return blob[e.Offset:end], nil
}

// CRCOK reports whether the member's stored bytes match the CRC in its entry.
//
// A false here is informative rather than fatal: the app area is scrambled
// with the per-part chipkey rather than the default key, so its members read
// as corrupt to anything that does not know the key.
func (e Entry) CRCOK(blob []byte) (bool, bool) {
	data, err := e.Data(blob)
	if err != nil || e.DataCRC == 0xFFFF {
		return false, false
	}
	return CRC16(data) == e.DataCRC, true
}

// ParseEntry reads one 32-byte entry and requires its header CRC to check
// out. The CRC is the whole reason a walk can terminate honestly instead of
// reinterpreting payload bytes as more entries.
func ParseEntry(raw []byte, hdrOff int64, descramble bool) (Entry, error) {
	var e Entry
	if len(raw) < EntrySize {
		return e, fmt.Errorf("truncated entry at %#x", hdrOff)
	}
	raw = raw[:EntrySize]
	if descramble {
		// Each entry header is its own keystream, re-seeded — the same rule
		// as the outer UFW entry list, one level down.
		raw = Enc(raw, DefaultKey)
	}
	// An all-zero entry passes the CRC check, because CRC16 of 30 zero bytes
	// is zero. A zeroed or never-written region of flash would therefore walk
	// as an unbroken run of nameless members at offset 0 — fictional members,
	// arrived at with every check satisfied. Reject the degenerate case
	// explicitly; it is the one input the CRC cannot speak for.
	if isZero(raw) {
		return e, fmt.Errorf("entry at %#x is 32 zero bytes, not an entry", hdrOff)
	}
	hdrCRC := binary.LittleEndian.Uint16(raw[0:2])
	body := raw[2:]
	if got := CRC16(body); got != hdrCRC {
		return e, fmt.Errorf("entry at %#x: header CRC %04X, computed %04X",
			hdrOff, hdrCRC, got)
	}
	e = Entry{
		HdrOff:  hdrOff,
		HdrCRC:  hdrCRC,
		DataCRC: binary.LittleEndian.Uint16(body[0:2]),
		Offset:  binary.LittleEndian.Uint32(body[2:6]),
		Size:    binary.LittleEndian.Uint32(body[6:10]),
		Attr:    body[10],
		Resvd:   body[11],
		Index:   binary.LittleEndian.Uint16(body[12:14]),
		Name:    cstr(body[14 : 14+NameLen]),
	}
	return e, nil
}

// cstr reads a fixed-width, NUL-padded name field.
func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// clearField reads a flash-header field that is stored unscrambled inside an
// 0xFF-filled buffer, so its padding is erased flash rather than NULs.
func clearField(b []byte) string {
	return cstr(bytes.TrimRight(b, "\xff"))
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// maxEntries caps a walk. A real image has a handful of members; a cap keeps
// a wrong base from producing thousands of fictional ones.
const maxEntries = 4096

// Walk reads entries from `base` until the list terminates, a header CRC
// fails, or the image ends.
//
// A nonzero Index marks the last entry, which is how JieLi's own iterator
// stops; the CRC check is the fallback for images that do not set it.
func Walk(blob []byte, base int64, descramble bool) []Entry {
	var entries []Entry
	for off := base; off+EntrySize <= int64(len(blob)) && len(entries) < maxEntries; off += EntrySize {
		e, err := ParseEntry(blob[off:], off, descramble)
		if err != nil {
			break
		}
		entries = append(entries, e)
		if e.Index != 0 {
			break
		}
	}
	return entries
}

// FlashHeader is the 32 bytes at the start of a flash image.
type FlashHeader struct {
	Off        int64
	CRC        uint16
	BurnerSize uint16
	VID        string
	FlashSize  uint32
	FSVersion  uint8
	BlockAlign uint8 // in 256-byte units
	SpecialOpt uint8
	PID        string
}

// ParseFlashHeader reads the flash header at `off`, or reports that no header
// with a valid CRC lives there.
//
// The header is stored scrambled, except that VID and PID read as plaintext:
// JieLi fills those in before scrambling and then unscrambles the buffer
// again, leaving a header that is half ciphertext and still CRC-correct.
func ParseFlashHeader(blob []byte, off int64) (FlashHeader, bool) {
	var h FlashHeader
	if off < 0 || off+HeaderSize > int64(len(blob)) {
		return h, false
	}
	raw := blob[off : off+HeaderSize]
	plain := Enc(raw, DefaultKey)
	stored := binary.LittleEndian.Uint16(plain[0:2])
	if stored == 0 || CRC16(plain[2:]) != stored {
		return h, false
	}
	// VID (+4..+8) and PID (+16..+32) are the fields stored in the clear.
	// They are written into an 0xFF-filled buffer, so they are padded with
	// erased-flash bytes rather than with NULs.
	h = FlashHeader{
		Off:        off,
		CRC:        stored,
		BurnerSize: binary.LittleEndian.Uint16(plain[2:4]),
		VID:        clearField(raw[4:8]),
		FlashSize:  binary.LittleEndian.Uint32(plain[8:12]),
		FSVersion:  plain[12],
		BlockAlign: plain[13],
		SpecialOpt: plain[15],
		PID:        clearField(raw[16:32]),
	}
	return h, true
}

// Image is a parsed JieLi firmware image.
type Image struct {
	Blob        []byte
	Base        int64        // where the entry list starts
	Descrambled bool         // whether entry headers needed descrambling
	Header      *FlashHeader // nil when the image has no flash header
	Entries     []Entry
}

// CandidateBases are where an entry list is looked for, in order: straight
// after a 32-byte flash header, then at the very start for an image that has
// had its header stripped.
var CandidateBases = []int64{HeaderSize, 0}

// Open finds the member list in `blob`.
//
// It tries plaintext entry headers before scrambled ones, because a pristine
// flash image is scrambled while the `decrypted.bin` that the vendor unpacker
// produces has already been descrambled in place — and requiring the caller
// to know which artifact they are holding is exactly the kind of thing that
// makes a wrong answer easy to get.
func Open(blob []byte) (*Image, error) {
	// Every candidate is tried and the best one wins, rather than the first
	// that parses. Taking the first is wrong in a way that looks right: for a
	// list that starts at 0, base 0x20 lands on the *second* entry, which
	// parses perfectly and yields a member list silently missing its head.
	// A preceding flash header is what actually attests that the list starts
	// at 0x20, so it dominates the choice; failing that, the base that
	// accounts for more entries is the one that found the start of the list.
	var best *Image
	var bestScore int
	for _, descramble := range []bool{false, true} {
		for _, base := range CandidateBases {
			entries := Walk(blob, base, descramble)
			if len(entries) == 0 {
				continue
			}
			img := &Image{
				Blob:        blob,
				Base:        base,
				Descrambled: descramble,
				Entries:     entries,
			}
			score := len(entries)
			if h, ok := ParseFlashHeader(blob, base-HeaderSize); ok {
				img.Header = &h
				score += 1_000_000
			}
			if score > bestScore {
				best, bestScore = img, score
			}
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, fmt.Errorf("no JLFS member list found at %s, scrambled or not: "+
		"no entry header CRC checks out. If this is a .ufw update container "+
		"rather than a flash image, unpack it first; if it is still encrypted, "+
		"decrypt it first", basesText())
}

// OpenAt parses the member list at an explicit base, for descending into a
// directory member or for an image whose layout Open does not recognise.
func OpenAt(blob []byte, base int64, descramble bool) (*Image, error) {
	entries := Walk(blob, base, descramble)
	if len(entries) == 0 {
		return nil, fmt.Errorf("no valid JLFS entry at base %#x%s: the header "+
			"CRC does not check out", base, scrambleText(descramble))
	}
	img := &Image{Blob: blob, Base: base, Descrambled: descramble, Entries: entries}
	if h, ok := ParseFlashHeader(blob, base-HeaderSize); ok {
		img.Header = &h
	}
	return img, nil
}

// Nested returns the member list held inside a directory member, or nil if
// this entry does not hold one that can be read.
//
// It is deliberately a probe rather than a parse. A nested list's entries are
// only sometimes at file offsets: in a stock e-reader image `app_area_head`
// stores 0x02000120, which is where the app area lives in RAM and is well past
// the end of the file. So the only safe rule is to look, require a CRC-valid
// entry list to actually be there, and report nothing when it is not.
// Descending on the strength of the type nibble alone would invent members.
func (img *Image) Nested(e Entry) *Image {
	if e.Type() != TypeDir && e.Type() != TypeDirHead {
		return nil
	}
	if int64(e.Offset) == img.Base {
		return nil
	}
	sub, err := OpenAt(img.Blob, int64(e.Offset), img.Descrambled)
	if err != nil {
		return nil
	}
	return sub
}

// Located is one entry together with where in the nesting it was found.
type Located struct {
	Entry
	Depth  int    // 0 for a top-level member
	Parent string // the directory member it sits inside; empty at the top
}

// MaxDepth bounds how far Flatten descends. JieLi images nest a directory
// inside a directory head and stop; this leaves room and terminates.
const MaxDepth = 4

// Flatten returns every member of the image, descending into the directory
// members whose nested lists can actually be read.
//
// This is what makes "which of these is compressed" one question instead of
// one question per directory. A member that nests nothing readable
// contributes only itself, and no entry is ever invented to fill a gap.
func (img *Image) Flatten() []Located {
	seen := map[int64]bool{img.Base: true}
	return img.flatten(0, "", seen)
}

func (img *Image) flatten(depth int, parent string, seen map[int64]bool) []Located {
	var out []Located
	for _, e := range img.Entries {
		out = append(out, Located{Entry: e, Depth: depth, Parent: parent})
		if depth+1 >= MaxDepth {
			continue
		}
		sub := img.Nested(e)
		if sub == nil || seen[sub.Base] {
			continue
		}
		seen[sub.Base] = true
		out = append(out, sub.flatten(depth+1, e.Name, seen)...)
	}
	return out
}

// Find returns the member with this name, matched case-insensitively,
// searching nested directories as well as the top level.
func (img *Image) Find(name string) (Entry, error) {
	all := img.Flatten()
	var hits []Located
	for _, l := range all {
		if strings.EqualFold(l.Name, name) {
			hits = append(hits, l)
		}
	}
	switch len(hits) {
	case 0:
		var names []string
		for _, l := range all {
			names = append(names, l.Name)
		}
		return Entry{}, fmt.Errorf("no member named %q; this image has: %s",
			name, strings.Join(names, ", "))
	case 1:
		return hits[0].Entry, nil
	default:
		var where []string
		for _, l := range hits {
			where = append(where, fmt.Sprintf("entry %#x", l.HdrOff))
		}
		return Entry{}, fmt.Errorf("%d members are named %q (%s); `members` shows "+
			"each one's entry offset, and -base addresses the list it is in",
			len(hits), name, strings.Join(where, ", "))
	}
}

func basesText() string {
	var s []string
	for _, b := range CandidateBases {
		s = append(s, fmt.Sprintf("%#x", b))
	}
	return strings.Join(s, " or ")
}

func scrambleText(descramble bool) string {
	if descramble {
		return ", descrambled"
	}
	return ""
}
