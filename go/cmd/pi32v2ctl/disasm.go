// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

// cmdDisasm disassembles a window of a firmware image at the address the
// window really loads at.
//
// `verify -bin` reassembles a blob as `.byte` directives, which is right for a
// boundary comparison and wrong for reading firmware: the blob lands at
// address 0, so every call and goto resolves relative to 0 and none of the
// targets mean anything. You cannot follow a call, and you cannot match a
// disassembled function against a pointer read out of a table in the image.
//
// Placing the bytes with a linker script fixes that. `llvm-objcopy` is not a
// way in — it rejects `-O elf32-pi32v2` outright — so the route is `.incbin`
// plus `ld.lld`.
//
// The other easy way to produce a confident, wrong listing is getting
// `file_offset = vaddr - load_base` wrong by hand, so -load-base makes the
// tool do that subtraction and -where prints it.
func cmdDisasm(args []string) error {
	fs := flag.NewFlagSet("disasm", flag.ExitOnError)
	at := fs.String("at", "", "virtual address to start at (0x for hex, bare for decimal)")
	to := fs.String("to", "", "virtual address to stop at, exclusive")
	length := fs.String("len", "", "window length in bytes (default 256 if -to is absent)")
	loadBase := fs.String("load-base", "0",
		"virtual address the image's first byte loads at; the tool carves at "+
			"vaddr - load-base")
	usePi32d := fs.Bool("pi32d", false,
		"decode with this repository's pi32d instead of llvm-objdump. Needs no "+
			"installed compiler, prints branch targets as absolute addresses "+
			"rather than as <.text+offset>, and prints mnemonic-style rather "+
			"than the vendor's assignment-style syntax")
	keep := fs.Bool("keep", false, "keep the work directory")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr,
			"usage: pi32v2ctl disasm <image> -at 0xADDR [-len N | -to 0xADDR]\n"+
				"                            [-load-base 0xADDR] [-pi32d]\n\n"+
				"Disassemble a window of <image> at its true load address, so branch\n"+
				"targets print as real firmware addresses and -at accepts an address\n"+
				"read straight out of a pointer table.\n\n")
		fs.PrintDefaults()
	}
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return fmt.Errorf("disasm takes exactly one image")
	}
	if *at == "" {
		fs.Usage()
		return fmt.Errorf("disasm needs -at: the address to disassemble from")
	}
	if *to != "" && *length != "" {
		return fmt.Errorf("-to and -len both say where the window ends; give one")
	}

	start, err := parseAddr(*at, "-at")
	if err != nil {
		return err
	}
	base, err := parseAddr(*loadBase, "-load-base")
	if err != nil {
		return err
	}
	path := pos[0]

	// Where the window ends, as a vaddr.
	end := start + 256
	switch {
	case *to != "":
		if end, err = parseAddr(*to, "-to"); err != nil {
			return err
		}
		if end <= start {
			return fmt.Errorf("-to %#x is not after -at %#x", end, start)
		}
	case *length != "":
		n, err := parseAddr(*length, "-len")
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("-len 0 asks for no bytes")
		}
		end = start + n
	}

	image, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	// The subtraction this command exists to stop people doing by hand.
	if start < base {
		return fmt.Errorf("-at %#x is below -load-base %#x, so it is not an "+
			"address inside this image", start, base)
	}
	off := start - base
	if off >= uint64(len(image)) {
		return fmt.Errorf("-at %#x is at file offset %#x (minus load base %#x), "+
			"past the end of a %#x-byte image", start, off, base, len(image))
	}
	stop := end - base
	truncated := false
	if stop > uint64(len(image)) {
		stop = uint64(len(image))
		truncated = true
	}
	window := image[off:stop]

	fmt.Printf("==> %s: %#x bytes\n", filepath.Base(path), len(image))
	fmt.Printf("    load base      %#08x\n", base)
	fmt.Printf("    window         %#08x..%#08x  (file offset %#x..%#x, %d bytes)\n",
		start, start+uint64(len(window)), off, stop, len(window))
	if truncated {
		fmt.Printf("    NOTE: the window was cut short at the end of the image\n")
	}
	// pi32v2 instructions are 2, 4 or 6 bytes, so an odd start cannot be an
	// instruction boundary. Disassembling from one does not produce one wrong
	// line: it resynchronises mid-instruction and yields a listing that is
	// entirely fictional and still looks like plausible code.
	if start%2 != 0 {
		fmt.Printf("    WARNING: %#x is odd. pi32v2 instructions are 2, 4 or 6\n", start)
		fmt.Printf("    bytes wide, so this is not an instruction boundary and the\n")
		fmt.Printf("    listing below is fiction.\n")
	}

	work, err := os.MkdirTemp("", "pi32v2-disasm-")
	if err != nil {
		return err
	}
	if *keep {
		fmt.Printf("    work directory %s\n", work)
	} else {
		defer os.RemoveAll(work)
	}
	winPath := filepath.Join(work, "win.bin")
	if err := os.WriteFile(winPath, window, 0o644); err != nil {
		return err
	}
	fmt.Println()

	if *usePi32d {
		pi32d, err := findPi32d()
		if err != nil {
			return err
		}
		out, err := capture(pi32d, "--base", fmt.Sprintf("%#x", start), winPath)
		if err != nil {
			return fmt.Errorf("pi32d: %w", err)
		}
		os.Stdout.Write(out)
		return nil
	}

	cfg := toolchain.DefaultConfig()
	bin, err := cfg.BinDir()
	if err != nil {
		return fmt.Errorf("%w\n\nthe vendor-faithful listing needs the installed "+
			"compiler; `pi32v2ctl disasm -pi32d` decodes with this repository's "+
			"own disassembler instead and needs nothing installed", err)
	}

	// .incbin rather than .byte directives: the bytes are placed, not
	// re-encoded, so nothing about them can be lost on the way through the
	// assembler.
	asmPath := filepath.Join(work, "win.s")
	asm := fmt.Sprintf("\t.section .text\n\t.incbin \"%s\"\n", winPath)
	if err := os.WriteFile(asmPath, []byte(asm), 0o644); err != nil {
		return err
	}
	ldPath := filepath.Join(work, "win.ld")
	ld := fmt.Sprintf("SECTIONS { . = %#x; .text : { *(.text) } }\n", start)
	if err := os.WriteFile(ldPath, []byte(ld), 0o644); err != nil {
		return err
	}

	objPath := filepath.Join(work, "win.o")
	if err := run(filepath.Join(bin, "clang"),
		"-target", "pi32v2", "-c", asmPath, "-o", objPath); err != nil {
		return fmt.Errorf("assembling the window: %w", err)
	}
	elfPath := filepath.Join(work, "win.elf")
	// ld.lld warns "cannot find entry symbol _start; not setting start
	// address" and exits 0. There is no entry point to set — we are placing
	// bytes, not linking a program — so the warning is correct and harmless,
	// and is swallowed rather than shown as if something went wrong.
	if _, err := capture(filepath.Join(bin, "ld.lld"),
		"-T", ldPath, objPath, "-o", elfPath); err != nil {
		return fmt.Errorf("linking the window at %#x: %w", start, err)
	}

	out, err := capture(filepath.Join(bin, "llvm-objdump"), "-d",
		"--triple=pi32v2",
		fmt.Sprintf("--start-address=%#x", start),
		fmt.Sprintf("--stop-address=%#x", start+uint64(len(window))),
		elfPath)
	if err != nil {
		return fmt.Errorf("llvm-objdump: %w", err)
	}
	os.Stdout.Write(out)
	return nil
}

// parseAddr reads a number written the way Go writes them: `0x` means hex,
// anything else is decimal.
//
// It refuses to guess. A bare `200d9d8` pasted out of a pointer table, or a
// bare leading zero that could be read as octal, is an error telling you to
// write the prefix — because the alternative is reading one of those as
// decimal and disassembling a window hundreds of megabytes away from the one
// you meant, which is precisely the confident wrong answer this command is
// here to stop.
func parseAddr(s, flagName string) (uint64, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, fmt.Errorf("%s: %q is not a number", flagName, s)
	}
	if !strings.HasPrefix(t, "0x") && !strings.HasPrefix(t, "0X") {
		if strings.ContainsAny(t, "abcdefABCDEF") {
			return 0, fmt.Errorf("%s: %q can only be hex — write it as 0x%s", flagName, s, t)
		}
		if len(t) > 1 && t[0] == '0' {
			return 0, fmt.Errorf("%s: %q starts with a zero, which could be read "+
				"as octal or as a hex address with the prefix left off — write "+
				"0x%s for hex or %s for decimal",
				flagName, s, t, strings.TrimLeft(t, "0"))
		}
	}
	v, err := strconv.ParseUint(t, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a number (0x for hex, bare for decimal)",
			flagName, s)
	}
	return v, nil
}
