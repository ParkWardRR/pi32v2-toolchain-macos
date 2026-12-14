// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"bytes"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/xcheck"
)

// cmdFuzz differential-fuzzes pi32d against llvm-objdump.
//
// This is the test the old design could not afford. Decoding 72 bytes through
// Ghidra headless took 4.5 seconds, so the cross-check ran on one hand-written
// C file and 36 instructions. pi32d decodes in microseconds, so the same
// comparison can run over thousands of generated programs — tens of thousands
// of instructions, reaching encodings no hand-written sample would produce.
//
// The generator emits C rather than random bytes on purpose. Random bytes
// mostly are not instructions, and llvm-objdump has no obligation to agree
// with anybody about what an invalid encoding means. Compiling C guarantees
// every byte compared is an encoding the vendor's own toolchain chose to
// emit, which makes a disagreement a real finding rather than an argument
// about undefined space.
func cmdFuzz(args []string) error {
	fs := flag.NewFlagSet("fuzz", flag.ExitOnError)
	n := fs.Int("n", 200, "number of generated programs")
	seed := fs.Int64("seed", 0, "random seed (0 = time-based)")
	keepFailures := fs.String("keep-failures", "", "directory to write disagreeing cases to")
	verbose := fs.Bool("v", false, "report every program")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seed == 0 {
		*seed = time.Now().UnixNano()
	}
	rng := rand.New(rand.NewSource(*seed))

	cfg := toolchain.DefaultConfig()
	bin, err := cfg.BinDir()
	if err != nil {
		return err
	}
	pi32d, err := findPi32d()
	if err != nil {
		return err
	}

	work, err := os.MkdirTemp("", "pi32v2-fuzz-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	fmt.Printf("==> differential fuzz: pi32d vs llvm-objdump\n")
	fmt.Printf("    programs   %d\n", *n)
	fmt.Printf("    seed       %d\n", *seed)
	fmt.Printf("    spec       %s\n\n", shortSHA(toolchain.SpecCommit))

	var (
		totalInsns int
		totalBytes int
		compared   int
		failures   int
		skipped    int
		gapCount   int
		gapProgs   int
		overCount  int
		overProgs  int
		overSeen   = map[string]int{}
		mnemonics  = map[string]int{}
		byLen      = map[int]int{}
		uncovered  = map[string]int{}
		gapExample = map[string]string{}
	)
	start := time.Now()

	for i := 0; i < *n; i++ {
		src := filepath.Join(work, "f.c")
		obj := filepath.Join(work, "f.o")
		textBin := filepath.Join(work, "f.bin")
		program := generateProgram(rng)
		if err := os.WriteFile(src, []byte(program), 0o644); err != nil {
			return err
		}

		// A generated program that does not compile is not interesting; the
		// generator is not trying to fuzz the compiler.
		if err := run(filepath.Join(bin, "clang"), "-target", "pi32v2",
			optLevel(rng), "-ffreestanding", "-c", src, "-o", obj); err != nil {
			skipped++
			continue
		}
		if err := run(filepath.Join(bin, "llvm-objcopy"), "-O", "binary",
			"--only-section=.text", obj, textBin); err != nil {
			skipped++
			continue
		}
		fi, err := os.Stat(textBin)
		if err != nil || fi.Size() < 2 {
			skipped++
			continue
		}

		objOut, err := capture(filepath.Join(bin, "llvm-objdump"), "-d", "--section=.text", obj)
		if err != nil {
			skipped++
			continue
		}
		refList, err := xcheck.ParseObjdump(bytes.NewReader(objOut))
		if err != nil || len(refList.Insns) == 0 {
			skipped++
			continue
		}
		mineOut, err := capture(pi32d, "--xcheck", textBin)
		if err != nil {
			return fmt.Errorf("pi32d failed on program %d: %w", i, err)
		}
		mineList, err := xcheck.ParsePiped(bytes.NewReader(mineOut), "pi32d")
		if err != nil {
			return err
		}

		res := xcheck.Compare(refList, mineList)
		compared++
		totalInsns += len(res.Common)
		totalBytes += int(fi.Size())
		for _, a := range res.Common {
			in := mineList.Insns[a]
			byLen[len(strings.Fields(in.Bytes))]++
			if f := strings.Fields(in.Text); len(f) > 0 {
				mnemonics[f[0]]++
			}
		}

		if len(res.Gaps) > 0 {
			gapProgs++
			gapCount += len(res.Gaps)
			for op, n := range res.UncoveredOpcodes() {
				uncovered[op] += n
			}
			for _, g := range res.Gaps {
				if _, seen := gapExample[firstHalfword(g.Bytes)]; !seen {
					gapExample[firstHalfword(g.Bytes)] = g.Text
				}
			}
		}

		if len(res.Overmatches) > 0 {
			overProgs++
			for _, o := range res.Overmatches {
				overCount++
				overSeen[o.Defect.Key()]++
			}
		}

		if !res.Sound() {
			failures++
			fmt.Printf("  DECODER DISAGREEMENT on program %d (seed %d)\n", i, *seed)
			res.Report(os.Stdout, 0)
			if *keepFailures != "" {
				if err := os.MkdirAll(*keepFailures, 0o755); err == nil {
					base := filepath.Join(*keepFailures, fmt.Sprintf("fuzz-%d-%d", *seed, i))
					_ = os.WriteFile(base+".c", []byte(program), 0o644)
					data, _ := os.ReadFile(textBin)
					_ = os.WriteFile(base+".bin", data, 0o644)
					fmt.Printf("  wrote %s.c and %s.bin\n", base, base)
				}
			}
		} else if *verbose {
			fmt.Printf("  program %4d: %3d instructions agree, %d gaps\n",
				i, len(res.Common), len(res.Gaps))
		}
	}
	elapsed := time.Since(start)

	fmt.Printf("\n  programs compiled+compared  %d\n", compared)
	fmt.Printf("  programs skipped            %d (did not compile or emitted no .text)\n", skipped)
	fmt.Printf("  bytes of .text compared     %d\n", totalBytes)
	fmt.Printf("  instructions compared       %d\n", totalInsns)
	fmt.Printf("  distinct mnemonics seen     %d\n", len(mnemonics))
	fmt.Printf("  instruction widths          ")
	for _, l := range []int{2, 4, 6} {
		fmt.Printf("%d-byte:%d  ", l, byLen[l])
	}
	fmt.Printf("\n  elapsed                     %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("  decoder disagreements       %d\n", failures)
	fmt.Printf("  spec coverage gaps          %d encodings in %d programs, %d distinct opcodes\n",
		gapCount, gapProgs, len(uncovered))
	fmt.Printf("  spec over-matches           %d encodings in %d programs, %d distinct (known)\n",
		overCount, overProgs, len(overSeen))

	top := topN(mnemonics, 16)
	fmt.Printf("\n  most frequent mnemonics\n")
	for _, kv := range top {
		fmt.Printf("    %-12s %d\n", kv.k, kv.v)
	}

	if len(uncovered) > 0 {
		fmt.Printf("\n  ENCODINGS THE SLEIGH SPEC DOES NOT COVER\n")
		fmt.Printf("  These are emitted by the vendor's own compiler but have no form in\n")
		fmt.Printf("  ghidra-jieli, so neither pi32d nor Ghidra decodes them. A finding for\n")
		fmt.Printf("  upstream rather than for this repository.\n\n")
		fmt.Printf("    %-10s %-8s %s\n", "halfword", "count", "llvm-objdump calls it")
		for _, kv := range topN(uncovered, 24) {
			fmt.Printf("    0x%-8s %-8d %s\n", kv.k, kv.v, gapExample[kv.k])
		}
	}

	if len(overSeen) > 0 {
		fmt.Printf("\n  ENCODINGS THE SLEIGH SPEC GETS WRONG\n")
		fmt.Printf("  Here the spec claims a *shorter* instruction than the vendor's own\n")
		fmt.Printf("  toolchain. Ghidra reads the same spec through a separate\n")
		fmt.Printf("  implementation and agrees with pi32d byte for byte, which is what\n")
		fmt.Printf("  establishes that the spec is at fault. Each has a committed\n")
		fmt.Printf("  reproducer; re-prove any of them with `verify -bin ... -with-ghidra`.\n\n")
		for _, d := range xcheck.KnownSpecDefects() {
			if overSeen[d.Key()] == 0 {
				continue
			}
			fmt.Printf("    %-18s hit %d time(s)\n", d.Key(), overSeen[d.Key()])
			fmt.Printf("    %-18s spec:     %s\n", "", d.SpecSays)
			fmt.Printf("    %-18s vendor:   %s\n", "", d.VendorSays)
			fmt.Printf("    %-18s evidence: %s\n", "", d.Verified)
		}
	}

	fmt.Println()
	if failures > 0 {
		return fmt.Errorf("%d of %d programs had a genuine decoder disagreement", failures, compared)
	}
	if totalInsns == 0 {
		return fmt.Errorf("nothing was compared; check the toolchain")
	}
	fmt.Printf("  RESULT: pi32d and llvm-objdump agree on all %d instruction boundaries\n", totalInsns)
	fmt.Printf("          they both decode, across %d generated programs.\n", compared)
	if gapCount > 0 {
		fmt.Printf("          %d encodings (%d distinct) are outside the specification's\n",
			gapCount, len(uncovered))
		fmt.Printf("          coverage; see the table above.\n")
	}
	if overCount > 0 {
		fmt.Printf("          %d encodings (%d distinct) are specification over-matches,\n",
			overCount, len(overSeen))
		fmt.Printf("          each verified against Ghidra; see the table above.\n")
	}
	return nil
}

// firstHalfword renders a byte list's little-endian first halfword.
func firstHalfword(bytesHex string) string {
	f := strings.Fields(bytesHex)
	if len(f) < 2 {
		return bytesHex
	}
	return f[1] + f[0]
}

func optLevel(rng *rand.Rand) string {
	// Different optimisation levels select different instruction forms,
	// which is most of the point of varying them.
	return []string{"-O0", "-O1", "-O2", "-Os", "-Oz", "-O3"}[rng.Intn(6)]
}

type kv struct {
	k string
	v int
}

func topN(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	// Descending by count, then by name so the report is stable.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].v > out[i].v || (out[j].v == out[i].v && out[j].k < out[i].k) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// ── program generation ────────────────────────────────────────────────

var (
	intTypes = []string{
		"signed char", "unsigned char", "short", "unsigned short",
		"int", "unsigned int", "long long", "unsigned long long",
	}
	binOps   = []string{"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"}
	cmpOps   = []string{"==", "!=", "<", "<=", ">", ">="}
	unaryOps = []string{"-", "~", "!"}
)

// generateProgram emits a small freestanding C translation unit built to
// exercise instruction selection: mixed widths, every arithmetic and bitwise
// operator, comparisons, branches, loops, memory access through volatile
// pointers, 64-bit arithmetic, and calls.
func generateProgram(rng *rand.Rand) string {
	var b strings.Builder
	b.WriteString("/* generated by pi32v2ctl fuzz */\n")
	b.WriteString("typedef unsigned int u32; typedef unsigned long long u64;\n")
	b.WriteString("typedef signed int i32; typedef signed long long i64;\n")
	// The device window is a fixed absolute address on pi32v2 and an
	// ordinary array on the host, so `pi32v2ctl exec` can run and compare a
	// program that touches it instead of skipping it. Both sides see the same
	// zero-initialised eight words through the same `volatile` pointer; the
	// emulator gets the window with `--map`.
	b.WriteString("#ifdef PI32V2_HOST\n")
	b.WriteString("static u32 mmio_window[8];\n")
	b.WriteString("volatile u32 * const mmio = (volatile u32 *)mmio_window;\n")
	b.WriteString("#else\n")
	b.WriteString("volatile u32 * const mmio = (volatile u32 *)0x1c08000;\n")
	b.WriteString("#endif\n")
	b.WriteString("static u32 table[8];\n")

	nfuncs := 1 + rng.Intn(5)
	for f := 0; f < nfuncs; f++ {
		switch rng.Intn(6) {
		case 0:
			genArith(&b, rng, f)
		case 1:
			genBranch(&b, rng, f)
		case 2:
			genLoop(&b, rng, f)
		case 3:
			genMemory(&b, rng, f)
		case 4:
			genWide(&b, rng, f)
		default:
			genMixed(&b, rng, f)
		}
	}
	return b.String()
}

func genArith(b *strings.Builder, rng *rand.Rand, id int) {
	t := intTypes[rng.Intn(len(intTypes))]
	fmt.Fprintf(b, "%s arith%d(%s a, %s c) {\n", t, id, t, t)
	fmt.Fprintf(b, "  %s r = a;\n", t)
	for i := 0; i < 2+rng.Intn(6); i++ {
		op := binOps[rng.Intn(len(binOps))]
		switch op {
		case "/", "%":
			// Keep the divisor non-zero and constant so the compiler may
			// strength-reduce it, which selects different instructions.
			fmt.Fprintf(b, "  if (c) r = r %s c; else r %s= %d;\n", op, op, 1+rng.Intn(31))
		case "<<", ">>":
			fmt.Fprintf(b, "  r %s= %d;\n", op, rng.Intn(16))
		default:
			if rng.Intn(2) == 0 {
				fmt.Fprintf(b, "  r = r %s c;\n", op)
			} else {
				fmt.Fprintf(b, "  r = r %s %d;\n", op, rng.Intn(4096)-2048)
			}
		}
	}
	fmt.Fprintf(b, "  r = %sr;\n", unaryOps[rng.Intn(len(unaryOps))])
	fmt.Fprintf(b, "  return r;\n}\n")
}

func genBranch(b *strings.Builder, rng *rand.Rand, id int) {
	fmt.Fprintf(b, "i32 branch%d(i32 a, i32 c) {\n", id)
	fmt.Fprintf(b, "  i32 r = 0;\n")
	depth := 1 + rng.Intn(3)
	for d := 0; d < depth; d++ {
		op := cmpOps[rng.Intn(len(cmpOps))]
		if rng.Intn(2) == 0 {
			fmt.Fprintf(b, "  if (a %s c) r += %d; else r -= %d;\n",
				op, rng.Intn(256), rng.Intn(256))
		} else {
			fmt.Fprintf(b, "  if (a %s %d) r ^= %d;\n", op, rng.Intn(4096)-2048, rng.Intn(65536))
		}
	}
	// A switch tends to produce comparison chains or a jump table.
	if rng.Intn(2) == 0 {
		fmt.Fprintf(b, "  switch (a & %d) {\n", (1<<(1+rng.Intn(3)))-1)
		for k := 0; k < 2+rng.Intn(4); k++ {
			fmt.Fprintf(b, "    case %d: r += %d; break;\n", k, rng.Intn(1000))
		}
		fmt.Fprintf(b, "    default: r = c;\n  }\n")
	}
	fmt.Fprintf(b, "  return r;\n}\n")
}

func genLoop(b *strings.Builder, rng *rand.Rand, id int) {
	fmt.Fprintf(b, "u32 loop%d(u32 n, u32 s) {\n", id)
	fmt.Fprintf(b, "  u32 acc = s;\n")
	switch rng.Intn(3) {
	case 0:
		fmt.Fprintf(b, "  for (u32 i = 0; i < n; i++) acc = acc %s i;\n",
			binOps[rng.Intn(6)])
	case 1:
		fmt.Fprintf(b, "  while (n--) { acc += n; acc ^= acc >> %d; }\n", 1+rng.Intn(15))
	default:
		fmt.Fprintf(b, "  do { acc = acc * %d + %d; n--; } while (n);\n",
			1+rng.Intn(255), rng.Intn(255))
	}
	fmt.Fprintf(b, "  return acc;\n}\n")
}

func genMemory(b *strings.Builder, rng *rand.Rand, id int) {
	fmt.Fprintf(b, "void mem%d(u32 v) {\n", id)
	for i := 0; i < 2+rng.Intn(5); i++ {
		switch rng.Intn(4) {
		case 0:
			fmt.Fprintf(b, "  mmio[%d] = v;\n", rng.Intn(8))
		case 1:
			fmt.Fprintf(b, "  v = mmio[%d];\n", rng.Intn(8))
		case 2:
			fmt.Fprintf(b, "  table[%d] = v %s %d;\n", rng.Intn(8),
				binOps[rng.Intn(6)], rng.Intn(256))
		default:
			fmt.Fprintf(b, "  *(volatile unsigned char *)&table[%d] = (unsigned char)v;\n",
				rng.Intn(8))
		}
	}
	fmt.Fprintf(b, "  mmio[0] = v;\n}\n")
}

// genWide emits 64-bit arithmetic, which forces register pairs, the widening
// multiply and the carry-propagating add and shift sequences.
//
// The signature is deliberately narrow: two words in, one word out, with the
// 64-bit value built and folded inside the function. A `u64` parameter would
// occupy a register pair and a `u64` return value another, and
// `pi32v2ctl exec` compares answers one word at a time -- so a `u64`-typed
// probe is excluded from the semantic differential and its instructions are
// only ever decoded, never run. Keeping the interface to words is what lets
// the same body be both disassembled and executed.
func genWide(b *strings.Builder, rng *rand.Rand, id int) {
	fmt.Fprintf(b, "u32 wide%d(u32 lo, u32 c) {\n", id)
	fmt.Fprintf(b, "  u64 a = ((u64)c << 32) | lo;\n")
	for i := 0; i < 2+rng.Intn(4); i++ {
		switch rng.Intn(6) {
		case 0:
			fmt.Fprintf(b, "  a = a * (u64)c;\n")
		case 1:
			fmt.Fprintf(b, "  a += (u64)c << %d;\n", rng.Intn(32))
		case 2:
			fmt.Fprintf(b, "  a ^= (u64)c * %dULL;\n", 1+rng.Intn(1<<20))
		case 3:
			// A variable divisor reaches the compiler-runtime helpers; see
			// `runtimeHelpers` in exec.go. `| 1` keeps it non-zero.
			fmt.Fprintf(b, "  a /= ((u64)c | 1);\n")
		case 4:
			fmt.Fprintf(b, "  a = (i64)a >> %d;\n", 1+rng.Intn(31))
		default:
			fmt.Fprintf(b, "  a >>= %d;\n", 1+rng.Intn(31))
		}
	}
	fmt.Fprintf(b, "  return (u32)(a >> 32) ^ (u32)a;\n}\n")
}

func genMixed(b *strings.Builder, rng *rand.Rand, id int) {
	fmt.Fprintf(b, "u32 mixed%d(u32 a, u32 c) {\n", id)
	fmt.Fprintf(b, "  u32 r = a ^ c;\n")
	for i := 0; i < 3+rng.Intn(6); i++ {
		switch rng.Intn(6) {
		case 0:
			fmt.Fprintf(b, "  r = (r < c) ? (r %s c) : (r %s %d);\n",
				binOps[rng.Intn(6)], binOps[rng.Intn(6)], rng.Intn(255)+1)
		case 1:
			fmt.Fprintf(b, "  r += __builtin_popcount(r);\n")
		case 2:
			fmt.Fprintf(b, "  r = (r << %d) | (r >> %d);\n", 1+rng.Intn(15), 17+rng.Intn(14))
		case 3:
			fmt.Fprintf(b, "  r = r > %d ? r - %d : r + %d;\n",
				rng.Intn(4096), rng.Intn(100), rng.Intn(100))
		case 4:
			fmt.Fprintf(b, "  mmio[%d] = r;\n", rng.Intn(8))
		default:
			fmt.Fprintf(b, "  r ^= table[%d];\n", rng.Intn(8))
		}
	}
	fmt.Fprintf(b, "  return r;\n}\n")
}
