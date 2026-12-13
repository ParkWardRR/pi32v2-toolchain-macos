// SPDX-License-Identifier: BlueOak-1.0.0

// Command pi32v2ctl drives the pi32v2 toolchain and the cross-check.
//
// It replaces setup.sh, verify.sh and the Python comparison that used to be
// embedded in a bash heredoc. Three languages became one, and the dependency
// list — bash, python3, the GitHub gh CLI — became nothing but the Go
// standard library.
//
//	pi32v2ctl setup     fetch, verify SHA-256, install the compiler
//	pi32v2ctl doctor    what is installed and what is missing
//	pi32v2ctl verify    cross-check pi32d against llvm-objdump
//	pi32v2ctl fuzz      differential fuzz the same two decoders
//	pi32v2ctl sweep     exhaustive encoding-space sweep, GPU vs CPU
//	pi32v2ctl bench     compare pi32d against the Ghidra path, if present
//	pi32v2ctl disasm    read a firmware window at its true load address
//	pi32v2ctl members   what a firmware image contains, and what is compressed
//	pi32v2ctl cat       one member's bytes, decoded if they are compressed
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

const usage = `pi32v2ctl — drive the pi32v2 toolchain and the cross-check

usage:
  pi32v2ctl setup  [-force]              fetch + verify + install the compiler
                   [-ghidra-module]      also install the SLEIGH module at the
                                         pinned commit, for -with-ghidra
  pi32v2ctl doctor                       report what is installed
  pi32v2ctl verify [-src f.c] [-bin b]   cross-check pi32d vs llvm-objdump
                   [-with-ghidra]        add Ghidra as a third opinion
  pi32v2ctl fuzz   [-n N] [-seed S]      differential fuzz, N random programs
  pi32v2ctl sweep  [-lo H] [-hi H]       exhaustively classify the encoding
                   [-cpu] [-gpu]         space on the GPU and the CPU, and
                                         require them to agree
  pi32v2ctl gaps   [-hw0 lo:hi]          probe the opcode space against
                   [-deep 0xNNNN]        llvm-mc and report every encoding the
                   [-json out] [-top N]  two decoders classify differently
                   [-values]             also compare operand values, not just
                                         whether and how long -- a wrong
                                         constant otherwise reads as agreement
                   [-pure=false]         measure pi32d as shipped, including
                                         the derived forms, not the spec alone
  pi32v2ctl derive [-samples N]          reconstruct forms for the opcodes the
                   [-o out] [-n]         specification cannot decode, keeping
                                         only those that reproduce llvm-mc
  pi32v2ctl bench  [-src f.c]            pi32d vs the Ghidra headless path

reading real firmware:
  pi32v2ctl disasm <image> -at 0xA       disassemble a window at its TRUE load
                   [-len N | -to 0xB]    address, so call targets are real
                   [-load-base 0xC]      addresses and -at accepts a pointer
                   [-pi32d]              read out of a table in the image
  pi32v2ctl members <image>              list members, and say which carry the
                                         compression flag
  pi32v2ctl cat    <image> [member]      a member's bytes, DECODED if they are
                   [-raw] [-o out]       compressed -- because a string search
                   [-decompress]         over a compressed member answers with
                                         silence that reads as absence

environment:
  PREFIX         where the compiler lives (default ~/.pi32v2)
  LLVM_REL       pinned upstream release (default ` + toolchain.DefaultRelease + `)
  GHIDRA_PREFIX  only needed for -with-ghidra
  PI32D          path to the pi32d binary (default: found near this tool)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "setup":
		err = cmdSetup(args)
	case "doctor":
		err = cmdDoctor(args)
	case "verify":
		err = cmdVerify(args)
	case "fuzz":
		err = cmdFuzz(args)
	case "sweep":
		err = cmdSweep(args)
	case "derive":
		err = cmdDerive(args)
	case "gaps":
		err = cmdGaps(args)
	case "bench":
		err = cmdBench(args)
	case "disasm":
		err = cmdDisasm(args)
	case "members":
		err = cmdMembers(args)
	case "cat":
		err = cmdCat(args)
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "pi32v2ctl: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pi32v2ctl: %v\n", err)
		os.Exit(1)
	}
}

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	force := fs.Bool("force", false, "reinstall even if already present")
	ghidraModule := fs.Bool("ghidra-module", false,
		"install the ghidra-jieli SLEIGH module at the pinned commit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Installing only the module is a reasonable thing to ask for, and it
	// writes inside a Ghidra installation, so it is never implied.
	if *ghidraModule {
		return installGhidraModule(*force)
	}
	cfg := toolchain.DefaultConfig()
	platform, err := toolchain.Platform()
	if err != nil {
		return err
	}
	fmt.Printf("==> host: %s\n", platform)
	if err := cfg.Setup(os.Stdout, *force); err != nil {
		return err
	}
	fmt.Printf("\n==> ready\n\n")
	fmt.Printf("    compiler       %s/bin/clang\n", cfg.Dir(platform))
	fmt.Printf("    disassembler   pi32d (built from this repository)\n\n")
	fmt.Printf("    Now prove they agree:   pi32v2ctl verify\n\n")
	fmt.Printf("    Ghidra is not needed. For the optional third opinion that\n")
	fmt.Printf("    distinguishes a bug here from a bug in the specification:\n")
	fmt.Printf("        pi32v2ctl setup -ghidra-module\n\n")
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := toolchain.DefaultConfig()
	st := cfg.Check()

	fmt.Printf("host              %s\n", orNone(st.Platform))
	fmt.Printf("prefix            %s\n", cfg.Prefix)
	fmt.Printf("pinned release    %s\n", cfg.Release)
	fmt.Println()
	if st.Installed {
		fmt.Printf("compiler          %s\n", st.ClangVersion)
		fmt.Printf("                  %s\n", st.BinDir)
		fmt.Printf("pi32v2 target     %s\n", yesNo(st.HasPi32v2))
	} else {
		fmt.Printf("compiler          NOT installed — run `pi32v2ctl setup`\n")
	}
	fmt.Println()

	p, perr := findPi32d()
	if perr != nil {
		fmt.Printf("pi32d             NOT found — run `cargo build --release`\n")
	} else {
		fmt.Printf("pi32d             %s\n", p)
		out, err := runCapture(p, "--spec")
		if err == nil {
			for _, line := range splitLines(out) {
				fmt.Printf("                  %s\n", line)
			}
		}
	}
	fmt.Println()
	fmt.Printf("spec pinned at    %s\n", toolchain.SpecCommit)
	fmt.Printf("                  %s\n", toolchain.SpecRepo)
	fmt.Println()
	gh := findGhidra()
	if gh == "" {
		fmt.Printf("ghidra            not present (optional; only for -with-ghidra)\n")
	} else {
		fmt.Printf("ghidra            %s\n", gh)
		// Whether Ghidra would read the same specification pi32d was built
		// from. Without this, every three-way comparison rests on an
		// assumption nobody checked.
		if pi32d, err := findPi32d(); err == nil {
			reportModuleCheck(checkGhidraModule(gh, pi32d))
		}
	}

	if !st.Installed || perr != nil {
		return fmt.Errorf("something required is missing; see above")
	}
	return nil
}

// parseMixed parses `args` allowing flags on either side of the positional
// arguments, and returns the positionals.
//
// Go's flag package stops at the first non-flag argument, so `disasm img.bin
// -at 0x100` would otherwise treat `-at` as a second positional and fail with
// a usage error that does not explain itself. A command that takes a filename
// should take it where a reader would naturally put it, so re-parsing what is
// left after each positional is cheaper than teaching everyone an argument
// order.
//
// A `--` terminator is not honoured after a positional; no filename in this
// domain begins with a dash.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

func orNone(s string) string {
	if s == "" {
		return "(unsupported)"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "present"
	}
	return "MISSING"
}
