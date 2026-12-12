// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/xcheck"
)

// cmdVerify compiles for pi32v2, strips .text to raw bytes, and hands the
// same bytes to two independent decoders.
func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	src := fs.String("src", "", "C source to compile (default: samples/instruction-variety.c)")
	raw := fs.String("bin", "", "a raw .text blob; skips the compile step")
	withGhidra := fs.Bool("with-ghidra", false, "also decode with Ghidra as a third opinion")
	rows := fs.Int("rows", 14, "sample rows to print (0 for all)")
	keep := fs.Bool("keep", false, "keep the work directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	work, err := os.MkdirTemp("", "pi32v2-verify-")
	if err != nil {
		return err
	}
	if !*keep {
		defer os.RemoveAll(work)
	} else {
		fmt.Printf("==> work directory %s\n", work)
	}

	pi32d, err := findPi32d()
	if err != nil {
		return err
	}

	var textBin, objPath string
	if *raw != "" {
		data, err := os.ReadFile(*raw)
		if err != nil {
			return err
		}
		textBin = filepath.Join(work, "text.bin")
		if err := os.WriteFile(textBin, data, 0o644); err != nil {
			return err
		}
		fmt.Printf("==> using raw blob %s (%d bytes)\n", *raw, len(data))
	} else {
		cfg := toolchain.DefaultConfig()
		bin, err := cfg.BinDir()
		if err != nil {
			return err
		}
		source := *src
		if source == "" {
			source, err = findSample()
			if err != nil {
				return err
			}
		}
		fmt.Printf("==> compiling %s for pi32v2\n", filepath.Base(source))
		objPath = filepath.Join(work, "sample.o")
		textBin = filepath.Join(work, "text.bin")
		if err := run(filepath.Join(bin, "clang"),
			"-target", "pi32v2", "-Os", "-ffreestanding",
			"-c", source, "-o", objPath); err != nil {
			return fmt.Errorf("compiling: %w", err)
		}
		// Hand both decoders exactly the bytes objdump will decode: no
		// headers, no relocations, one section.
		if err := run(filepath.Join(bin, "llvm-objcopy"),
			"-O", "binary", "--only-section=.text", objPath, textBin); err != nil {
			return fmt.Errorf("extracting .text: %w", err)
		}
		fi, _ := os.Stat(textBin)
		fmt.Printf("==> compiled: %d bytes of .text\n", fi.Size())
	}

	// Reference decode: the vendor's own toolchain.
	cfg := toolchain.DefaultConfig()
	bin, err := cfg.BinDir()
	if err != nil {
		return err
	}
	if objPath == "" {
		// A raw blob still has to become an object file. llvm-objdump has
		// no `-b binary` (that is GNU objdump), and `llvm-mc --disassemble`
		// prints no addresses or byte columns, so neither can feed the
		// shared parser. Reassembling the bytes as `.byte` directives puts
		// the blob through the identical objdump path as a compile, which
		// is what keeps the two modes comparable.
		objPath = filepath.Join(work, "blob.o")
		asmPath := filepath.Join(work, "blob.s")
		if err := writeByteAsm(asmPath, textBin); err != nil {
			return err
		}
		if err := run(filepath.Join(bin, "clang"),
			"-target", "pi32v2", "-c", asmPath, "-o", objPath); err != nil {
			return fmt.Errorf("assembling blob: %w", err)
		}
	}
	objdumpOut, err := capture(filepath.Join(bin, "llvm-objdump"), "-d", "--section=.text", objPath)
	if err != nil {
		return fmt.Errorf("llvm-objdump: %w", err)
	}
	refList, err := xcheck.ParseObjdump(bytes.NewReader(objdumpOut))
	if err != nil {
		return err
	}

	// Second decode: our native decoder.
	fmt.Printf("==> disassembling with pi32d (generated from SLEIGH %s)\n", shortSHA(toolchain.SpecCommit))
	t0 := time.Now()
	pi32dOut, err := capture(pi32d, "--xcheck", textBin)
	if err != nil {
		return fmt.Errorf("pi32d: %w", err)
	}
	pi32dTime := time.Since(t0)
	mineList, err := xcheck.ParsePiped(bytes.NewReader(pi32dOut), "pi32d")
	if err != nil {
		return err
	}

	result := xcheck.Compare(refList, mineList)
	result.Report(os.Stdout, *rows)
	fmt.Printf("\n  pi32d wall time        %s\n", pi32dTime.Round(time.Microsecond))

	// A specification coverage gap is reported but is not a decoder failure;
	// see xcheck.Gap.
	failed := !result.Sound()

	// Optional third opinion: the Ghidra SLEIGH engine itself.
	if *withGhidra {
		fmt.Printf("\n==> third opinion: Ghidra headless\n")
		// The whole value of this comparison is that Ghidra is a separate
		// implementation of *the same* specification. If the installed
		// module is some other revision, the comparison still produces a
		// confident-looking table, and it means nothing. Worse, that table
		// is the evidence the spec-defect registry cites. So check first,
		// and say so either way rather than leaving it implied.
		if gh := findGhidra(); gh != "" {
			if c, cerr := checkGhidraModule(gh, pi32d); cerr != nil || !c.OK() {
				fmt.Printf("\n  REFUSING: the installed SLEIGH module is not the\n")
				fmt.Printf("  specification pi32d was generated from, so comparing\n")
				fmt.Printf("  against it would prove nothing.\n")
				reportModuleCheck(c, cerr)
				return fmt.Errorf("Ghidra module does not match pi32d's specification")
			}
			fmt.Printf("    module verified: all specification sources hash-match\n")
			fmt.Printf("    the commit pi32d's tables came from\n")
		}
		t0 := time.Now()
		ghList, err := ghidraDecode(work, textBin)
		ghTime := time.Since(t0)
		if err != nil {
			fmt.Printf("  ghidra unavailable: %v\n", err)
		} else {
			r2 := xcheck.Compare(mineList, ghList)
			r2.Report(os.Stdout, *rows)
			fmt.Printf("\n  ghidra wall time       %s (pi32d was %s)\n",
				ghTime.Round(time.Millisecond), pi32dTime.Round(time.Microsecond))
			if !r2.Sound() {
				failed = true
			}
		}
	}

	if failed {
		return fmt.Errorf("decoders disagree")
	}
	return nil
}

// ghidraDecode runs the legacy Ghidra headless path, kept as an optional
// cross-check of the SLEIGH *engine* rather than of the ISA data.
//
// The two Ghidra path constraints that cost an afternoon are still encoded
// here, because they still bite:
//
//  1. Ghidra resolves script bundles through a real path, so a work
//     directory under /tmp on macOS (a symlink to /private/tmp) fails to
//     find the script, and the error reads as a Java compile failure.
//  2. Ghidra rejects any path element beginning with a dot:
//     "Path element starting with '.' is not permitted".
func ghidraDecode(work, textBin string) (xcheck.Listing, error) {
	var empty xcheck.Listing
	prefix := findGhidra()
	if prefix == "" {
		return empty, fmt.Errorf("no Ghidra found; set GHIDRA_PREFIX")
	}
	headless := filepath.Join(prefix, "support", "analyzeHeadless")
	if _, err := os.Stat(headless); err != nil {
		return empty, fmt.Errorf("no analyzeHeadless at %s", headless)
	}
	sla := filepath.Join(prefix, "Ghidra", "Processors", "JieLi", "data", "languages", "pi32v2.sla")
	if _, err := os.Stat(sla); err != nil {
		return empty, fmt.Errorf("ghidra-jieli not installed under %s", prefix)
	}
	script := findDumpAsm()
	if script == "" {
		return empty, fmt.Errorf("ghidra/DumpAsm.java not found")
	}

	// Resolve symlinks (gotcha 1) and keep every element dot-free (gotcha 2).
	realWork, err := filepath.EvalSymlinks(work)
	if err != nil {
		realWork = work
	}
	for _, el := range strings.Split(realWork, string(os.PathSeparator)) {
		if strings.HasPrefix(el, ".") && el != "." && el != ".." {
			return empty, fmt.Errorf("work path %q has a dot-prefixed element; Ghidra rejects it", realWork)
		}
	}
	proj := filepath.Join(realWork, "proj")
	scripts := filepath.Join(realWork, "scripts")
	for _, d := range []string{proj, scripts} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return empty, err
		}
	}
	data, err := os.ReadFile(script)
	if err != nil {
		return empty, err
	}
	if err := os.WriteFile(filepath.Join(scripts, "DumpAsm.java"), data, 0o644); err != nil {
		return empty, err
	}

	out, err := capture(headless, proj, "xcheck",
		"-import", textBin,
		"-processor", "pi32v2:LE:32:default",
		"-scriptPath", scripts,
		"-postScript", "DumpAsm.java",
		"-deleteProject")
	if err != nil {
		return empty, fmt.Errorf("ghidra failed: %w", err)
	}

	// DumpAsm prints `GHIDRA|addr|bytes|text` through Ghidra's logger, which
	// wraps each line. Pull them back out.
	var lines bytes.Buffer
	for _, line := range splitLines(string(out)) {
		i := strings.Index(line, "GHIDRA|")
		if i < 0 {
			continue
		}
		s := line[i:]
		s = strings.TrimSuffix(strings.TrimSpace(s), "(GhidraScript)")
		lines.WriteString(strings.TrimSpace(s))
		lines.WriteByte('\n')
	}
	if lines.Len() == 0 {
		return empty, fmt.Errorf("ghidra decoded nothing")
	}
	return xcheck.ParsePiped(bytes.NewReader(lines.Bytes()), "ghidra")
}

// cmdBench times pi32d against the Ghidra headless path on the same bytes.
func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	src := fs.String("src", "", "C source to compile")
	if err := fs.Parse(args); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "pi32v2-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	cfg := toolchain.DefaultConfig()
	bin, err := cfg.BinDir()
	if err != nil {
		return err
	}
	source := *src
	if source == "" {
		if source, err = findSample(); err != nil {
			return err
		}
	}
	obj := filepath.Join(work, "s.o")
	textBin := filepath.Join(work, "text.bin")
	if err := run(filepath.Join(bin, "clang"), "-target", "pi32v2", "-Os",
		"-ffreestanding", "-c", source, "-o", obj); err != nil {
		return err
	}
	if err := run(filepath.Join(bin, "llvm-objcopy"), "-O", "binary",
		"--only-section=.text", obj, textBin); err != nil {
		return err
	}
	fi, _ := os.Stat(textBin)

	pi32d, err := findPi32d()
	if err != nil {
		return err
	}

	fmt.Printf("input                  %d bytes of .text\n\n", fi.Size())

	t0 := time.Now()
	if _, err := capture(pi32d, "--xcheck", textBin); err != nil {
		return err
	}
	native := time.Since(t0)
	fmt.Printf("pi32d (native)         %s\n", native.Round(time.Microsecond))

	if findGhidra() != "" {
		t0 = time.Now()
		_, gerr := ghidraDecode(work, textBin)
		gh := time.Since(t0)
		if gerr != nil {
			fmt.Printf("ghidra headless        unavailable: %v\n", gerr)
		} else {
			fmt.Printf("ghidra headless        %s\n", gh.Round(time.Millisecond))
			fmt.Printf("\nspeedup                %.0fx\n",
				float64(gh)/float64(native))
		}
	} else {
		fmt.Printf("ghidra headless        not installed; nothing to compare against\n")
	}

	fmt.Printf("\nin-process throughput (pi32d --bench):\n")
	out, err := capture(pi32d, "--bench", textBin)
	if err == nil {
		for _, l := range splitLines(string(out)) {
			fmt.Printf("  %s\n", l)
		}
	}
	return nil
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func capture(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		// Ghidra writes its useful output to stdout even on a non-zero exit
		// in some versions, so hand both back.
		if out.Len() > 0 {
			return out.Bytes(), nil
		}
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(name), err,
			strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func runCapture(name string, args ...string) (string, error) {
	b, err := capture(name, args...)
	return string(b), err
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimRight(l, "\r"); strings.TrimSpace(t) != "" {
			out = append(out, t)
		}
	}
	return out
}

// writeByteAsm emits `src`'s bytes as a .text section of .byte directives.
// Used so a raw blob can be handed to llvm-objdump, which only disassembles
// object files.
func writeByteAsm(dst, src string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("reading blob: %w", err)
	}
	var b strings.Builder
	b.WriteString("\t.text\n")
	for i, by := range raw {
		if i%16 == 0 {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString("\t.byte ")
		} else {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "0x%02x", by)
	}
	b.WriteString("\n")
	return os.WriteFile(dst, []byte(b.String()), 0o644)
}
