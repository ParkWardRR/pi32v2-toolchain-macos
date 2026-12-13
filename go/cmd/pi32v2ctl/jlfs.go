// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/jlfs"
)

// cmdMembers lists what a firmware image actually contains, and — the part
// that matters — which of those members are compressed.
//
// This exists because of a specific, expensive failure: searching a
// compressed member for a string returns nothing, nothing looks exactly like
// "this firmware does not contain that string", and a confident wrong finding
// gets published. Making "which of these is compressed" one command rather
// than folklore is the cheapest possible fix for that.
func cmdMembers(args []string) error {
	fs := flag.NewFlagSet("members", flag.ExitOnError)
	base := fs.Int64("base", -1,
		"where the member list starts (default: try 0x20, then 0)")
	descramble := fs.Bool("descramble", false,
		"force entry headers to be descrambled; only with -base")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "usage: pi32v2ctl members <image> [-base N] [-descramble]\n\n")
		fs.PrintDefaults()
	}
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return fmt.Errorf("members takes exactly one image")
	}

	img, err := openImage(pos[0], *base, *descramble)
	if err != nil {
		return err
	}
	blob := img.Blob

	if h := img.Header; h != nil {
		fmt.Printf("flash header at %#x  (crc %04X ok)\n", h.Off, h.CRC)
		fmt.Printf("  vid %-8q pid %q\n", h.VID, h.PID)
		fmt.Printf("  flash size %#x  fs version %d  block align %d (x256)  special %#02x\n",
			h.FlashSize, h.FSVersion, h.BlockAlign, h.SpecialOpt)
		fmt.Println()
	}
	all := img.Flatten()
	fmt.Printf("member list at %#x, %d entries%s", img.Base, len(img.Entries),
		descrambledNote(img.Descrambled))
	if nested := len(all) - len(img.Entries); nested > 0 {
		fmt.Printf(", plus %d nested", nested)
	}
	fmt.Printf("\n\n")

	fmt.Printf("  %8s %10s %10s %5s  %-22s %-6s %s\n",
		"entry", "offset", "size", "attr", "kind", "crc", "name")

	var compressed []jlfs.Entry
	var unflagged []jlfs.Entry
	for _, l := range all {
		e := l.Entry
		size := fmt.Sprintf("%d", e.Size)
		if !e.SizeDefined() {
			size = "variable"
		}
		crc := "-"
		if ok, known := e.CRCOK(blob); known {
			if ok {
				crc = "ok"
			} else {
				crc = "KEYED"
			}
		}
		fmt.Printf("  %8x %10x %10s    %02x  %-22s %-6s %s%s\n",
			e.HdrOff, e.Offset, size, e.Attr, e.Kind(), crc,
			strings.Repeat("  ", l.Depth), e.Name)

		if e.Compressed() {
			compressed = append(compressed, e)
			continue
		}
		// A member with no flag whose bytes are plainly a compressed payload
		// is worth saying out loud: the flag is what a reader would check.
		if data, derr := e.Data(blob); derr == nil && jlfs.LooksCompressed(data) {
			unflagged = append(unflagged, e)
		}
	}

	fmt.Println()
	fmt.Printf("attr: low nibble is the type (0 boot, 1 dirhead, 2 file, 3 dir);\n")
	fmt.Printf("      bit4 special area, bit6 COMPRESSED, bit7 app dir.\n")
	fmt.Printf("crc:  KEYED means the stored bytes do not match the entry's CRC under\n")
	fmt.Printf("      the default key — the app area is scrambled with the part's\n")
	fmt.Printf("      chipkey, so that is expected there and not corruption.\n")
	fmt.Printf("      An indented name is nested in the directory member above it. A\n")
	fmt.Printf("      directory whose offset is a RAM address rather than a file offset\n")
	fmt.Printf("      is not descended into, because nothing readable is there.\n")

	if len(compressed) == 0 && len(unflagged) == 0 {
		fmt.Printf("\nNo member is compressed: a string search over this image's members\n")
		fmt.Printf("reads their real content.\n")
		return nil
	}

	fmt.Println()
	for _, e := range compressed {
		fmt.Printf("COMPRESSED  %s\n", e.Name)
	}
	for _, e := range unflagged {
		fmt.Printf("COMPRESSED  %s  (no attr bit6, but its bytes are a compressed payload)\n", e.Name)
	}
	fmt.Printf("\nTheir stored bytes are not their content. A string or symbol search\n")
	fmt.Printf("over them returns silence that is indistinguishable from absence, so\n")
	fmt.Printf("search the decoded form instead:\n\n")
	name := unflagged[0].Name
	if len(compressed) > 0 {
		name = compressed[0].Name
	}
	fmt.Printf("    pi32v2ctl cat %s %s | strings | grep ...\n\n", pos[0], name)
	return nil
}

// cmdCat writes a member's bytes, decoded if they are compressed.
//
// Decoding is the default rather than an option. The whole point is to make
// "decode, then search" the path of least resistance; an opt-in flag leaves
// the silent-wrong-answer path as the one you get by typing the obvious
// thing.
func cmdCat(args []string) error {
	fs := flag.NewFlagSet("cat", flag.ExitOnError)
	out := fs.String("o", "", "write here instead of stdout")
	raw := fs.Bool("raw", false,
		"emit the stored bytes without decoding, even if they are compressed")
	force := fs.Bool("decompress", false,
		"decode even when no compression flag is set (for a standalone blob, "+
			"such as an updater carved out of ota.bin)")
	base := fs.Int64("base", -1, "where the member list starts (default: try 0x20, then 0)")
	descramble := fs.Bool("descramble", false, "force entry headers to be descrambled; only with -base")
	verbose := fs.Bool("v", false, "report the block chain on stderr while decoding")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr,
			"usage: pi32v2ctl cat <image> [member] [-decompress] [-raw] [-o out]\n\n"+
				"With no member, the file itself is treated as the payload, which is\n"+
				"what a blob already carved out of a container needs.\n\n")
		fs.PrintDefaults()
	}
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		fs.Usage()
		return fmt.Errorf("cat takes an image and an optional member name")
	}
	if *raw && *force {
		return fmt.Errorf("-raw and -decompress ask for opposite things")
	}

	path := pos[0]
	var data []byte
	var flagged bool

	if len(pos) == 2 {
		img, err := openImage(path, *base, *descramble)
		if err != nil {
			return err
		}
		e, err := img.Find(pos[1])
		if err != nil {
			return err
		}
		if data, err = e.Data(img.Blob); err != nil {
			return err
		}
		flagged = e.Compressed()
	} else if data, err = os.ReadFile(path); err != nil {
		return err
	}

	// Decode when the flag says so, when the caller insists, or when the
	// bytes are unmistakably a compressed payload — the last case covers the
	// updaters inside ota.bin, which are standalone blobs with no entry of
	// their own to carry a flag.
	decode := !*raw && (flagged || *force || jlfs.LooksCompressed(data))
	if decode {
		stored := len(data)
		decoded, h, blocks, err := jlfs.Decompress(data)
		if err != nil {
			if !flagged && !*force {
				// We guessed, and we were wrong. Say so and emit the stored
				// bytes rather than failing on a file nobody claimed was
				// compressed.
				fmt.Fprintf(os.Stderr, "pi32v2ctl: these bytes looked like a "+
					"compressed payload but did not decode (%v); emitting them "+
					"unchanged\n", err)
			} else {
				return fmt.Errorf("decompressing %s: %w", path, err)
			}
		} else {
			if *verbose {
				fmt.Fprintf(os.Stderr, "%s: %q loads at %#08x, %d blocks, "+
					"%d stored -> %d bytes\n", path, h.Name, h.LoadAddr,
					len(blocks), stored, len(decoded))
				for i, b := range blocks {
					fmt.Fprintf(os.Stderr, "  block %2d  @%#06x  %6d -> %5d\n",
						i, b.DescOff, b.CompSize, b.RawSize)
				}
			}
			data = decoded
		}
	} else if !*raw && flagged {
		fmt.Fprintf(os.Stderr, "pi32v2ctl: note: this member is flagged compressed\n")
	}

	if *out == "" {
		_, err := os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %d bytes to %s\n", len(data), *out)
	return nil
}

// openImage reads a firmware image and finds its member list.
func openImage(path string, base int64, descramble bool) (*jlfs.Image, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if base >= 0 {
		return jlfs.OpenAt(blob, base, descramble)
	}
	if descramble {
		return nil, fmt.Errorf("-descramble only means something with -base; " +
			"without it both are tried")
	}
	return jlfs.Open(blob)
}

func descrambledNote(descrambled bool) string {
	if descrambled {
		return " (entry headers descrambled)"
	}
	return ""
}
