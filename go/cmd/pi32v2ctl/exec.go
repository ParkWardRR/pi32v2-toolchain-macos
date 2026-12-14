// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

// cmdExec differential-tests the *semantics* against compiled C.
//
// # Why this is the only real oracle for an emulator
//
// `pi32v2ctl verify` and `pi32v2ctl fuzz` compare *decoding*: pi32d against
// llvm-objdump, and optionally Ghidra as a third opinion. All three read the
// same instruction and say what it is called. None of them says what it does.
//
// For semantics there is nothing to compare against. The vendor ships a
// compiler and no simulator. Ghidra decompiles pi32v2 but cannot execute it.
// So the specification's p-code has, until now, never been run at all — which
// is exactly why two instruction pairs in it turn out to have their selector
// bit assigned backwards (`pi32emu --divergences`).
//
// There is one oracle left, and it is a good one. The vendor's compiler knows
// what its own instructions do, because it chose them to implement a C
// program. So: compile the same C twice, once for pi32v2 and once for the
// machine this runs on, call the same function with the same arguments, and
// require the same answer. A disagreement is a real semantic defect in
// something — the emulator, the generated semantics, or the specification —
// and the C is a minimal reproducer for it.
//
// # What a disagreement means
//
// The same three-way reasoning as the decode cross-check applies, one level
// down:
//
//   - the emulator computed it wrong — a bug here;
//   - the generated semantics are wrong — a bug in pi32v2-isa's build.rs;
//   - the specification is wrong — a bug upstream, and `--faithful` plus
//     `pi32d --classify --pure-sleigh` tells them apart, because the
//     specification's own text is right there to read.
//
// A program whose *host* answer depends on undefined behaviour is not a
// finding about pi32v2. The generator avoids signed overflow, shifts by a
// word width, and division by zero for that reason, and anything that still
// slips through shows up as a disagreement that reproduces identically on two
// different host compilers -- which is the check to run before filing one.
func cmdExec(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	n := fs.Int("n", 100, "number of generated programs")
	seed := fs.Int64("seed", 0, "random seed (0 = time-based)")
	keep := fs.String("keep-failures", "", "directory to write disagreeing cases to")
	verbose := fs.Bool("v", false, "report every program")
	faithful := fs.Bool("faithful", false,
		"run the emulator in --faithful mode, which executes the specification's\n"+
			"reading of the encodings where it disagrees with the vendor toolchain.\n"+
			"Expect failures: that is the point of the flag.")
	src := fs.String("src", "", "a single C file to run instead of generating programs")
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
	emu, err := findTool("pi32emu", "PI32EMU")
	if err != nil {
		return err
	}
	hostCC := os.Getenv("CC")
	if hostCC == "" {
		hostCC = "cc"
	}

	work, err := os.MkdirTemp("", "pi32v2-exec-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	fmt.Printf("==> semantic differential: pi32emu vs the same C on this host\n")
	if *src != "" {
		fmt.Printf("    source     %s\n", *src)
	} else {
		fmt.Printf("    programs   %d\n", *n)
		fmt.Printf("    seed       %d\n", *seed)
	}
	fmt.Printf("    emulator   %s%s\n", emu, map[bool]string{true: " (--faithful)"}[*faithful])
	fmt.Printf("    host cc    %s\n", hostCC)
	fmt.Printf("    spec       %s\n\n", shortSHA(toolchain.SpecCommit))

	var (
		programs  int
		skipped   int
		calls     int
		mismatch  int
		traps     = map[string]int{}
		trapped   int
		funcsSeen = map[string]int{}
	)
	start := time.Now()

	count := *n
	if *src != "" {
		count = 1
	}
	for i := 0; i < count; i++ {
		var program string
		if *src != "" {
			b, err := os.ReadFile(*src)
			if err != nil {
				return err
			}
			program = string(b)
		} else {
			program = generateProgram(rng)
		}
		probes := probeFuncs(program)
		if len(probes) == 0 {
			skipped++
			continue
		}

		dir := filepath.Join(work, fmt.Sprintf("p%d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		cSrc := filepath.Join(dir, "f.c")
		if err := os.WriteFile(cSrc, []byte(program), 0o644); err != nil {
			return err
		}

		// Arguments are shared between the two runs, so the comparison is of
		// the machines and not of the inputs.
		inputs := make([][]int32, 0, 6)
		for k := 0; k < 6; k++ {
			row := make([]int32, 4)
			for j := range row {
				row[j] = interestingArg(rng, k, j)
			}
			inputs = append(inputs, row)
		}

		want, err := hostAnswers(hostCC, dir, cSrc, program, probes, inputs)
		if err != nil {
			skipped++
			if *verbose {
				fmt.Printf("  program %d: host build failed: %v\n", i, err)
			}
			continue
		}

		rtSrc := filepath.Join(dir, "rt.c")
		if err := os.WriteFile(rtSrc, []byte(runtimeHelpers), 0o644); err != nil {
			return err
		}

		elf := filepath.Join(dir, "f.elf")
		if err := run(filepath.Join(bin, "clang"), "--target=pi32v2",
			// -fwrapv on both sides, or this compares two compilers
			// rather than a compiler and an emulator. The generated
			// programs add, multiply and shift signed values freely, so
			// they overflow; left undefined, `(r * c) / c` folds to `r`
			// under one optimiser and not the other, and the differential
			// reports a disagreement that is nobody's bug.
			// `arith2([32 -2147483648])` was exactly that: pi32v2 clang
			// kept the fold, host clang did not, and both were right.
			// Wrapping makes the two agree by construction, so what is
			// left to find is the emulator's.
			optLevel(rng), "-fwrapv", "-ffreestanding", "-nostdlib",
			"-Wl,-e,"+probes[0].name, "-o", elf, cSrc, rtSrc); err != nil {
			skipped++
			if *verbose {
				fmt.Printf("  program %d: pi32v2 link failed\n", i)
			}
			continue
		}
		programs++

		for _, p := range probes {
			funcsSeen[p.kind]++
			for _, row := range inputs {
				in := argsFor(p, row)
				argv := []string{elf, "--entry", p.name, "--steps", "20000000",
					"--map", mmioWindow}
				if *faithful {
					argv = append(argv, "--faithful")
				}
				for a := 0; a < p.arity; a++ {
					argv = append(argv, "--arg", strconv.FormatInt(int64(in[a]), 10))
				}
				out, runErr := capture(emu, argv...)
				calls++
				got, trap, ok := parseEmuOutput(string(out))
				if !ok || runErr != nil {
					trapped++
					traps[trap]++
					if *verbose {
						fmt.Printf("  %s/%s%v: %s\n", filepath.Base(dir), p.name, in, trap)
					}
					continue
				}
				key := answerKey(p.name, in)
				exp, have := want[key]
				if !have {
					continue
				}
				if got != exp {
					mismatch++
					fmt.Printf("  SEMANTIC DISAGREEMENT  %s(%v)\n", p.name, in)
					fmt.Printf("    host     %d (%#08x)\n", exp, uint32(exp))
					fmt.Printf("    pi32emu  %d (%#08x)\n", got, uint32(got))
					if *keep != "" {
						if err := os.MkdirAll(*keep, 0o755); err == nil {
							base := filepath.Join(*keep,
								fmt.Sprintf("exec-%d-%d-%s", *seed, i, p.name))
							_ = os.WriteFile(base+".c", []byte(program), 0o644)
							fmt.Printf("    wrote %s.c\n", base)
						}
					}
				}
			}
		}
		if *verbose {
			fmt.Printf("  program %4d: %d probe function(s)\n", i, len(probes))
		}
	}

	elapsed := time.Since(start)
	fmt.Printf("\n  programs built for both targets  %d\n", programs)
	fmt.Printf("  programs skipped                 %d\n", skipped)
	fmt.Printf("  calls compared                   %d\n", calls-trapped)
	fmt.Printf("  calls that trapped               %d\n", trapped)
	for t, c := range traps {
		fmt.Printf("      %-28s %d\n", truncate(t, 28), c)
	}
	fmt.Printf("  semantic disagreements           %d\n", mismatch)
	fmt.Printf("  elapsed                          %s\n", elapsed.Round(time.Millisecond))

	if mismatch > 0 {
		return fmt.Errorf("%d semantic disagreement(s) between pi32emu and this host", mismatch)
	}
	if programs == 0 {
		return fmt.Errorf("no program built for both targets; nothing was compared")
	}
	fmt.Printf("\n  pi32emu and this host agree on every call compared.\n")
	return nil
}

// probe is a function the generated program exposes, and how to call it.
type probe struct {
	name  string
	arity int
	kind  string
}

var probeRe = regexp.MustCompile(
	`(?m)^\s*(?:static\s+)?((?:unsigned |signed |u32|i32|u64|i64|int|unsigned int|long long)[a-z0-9_ ]*)\s+(arith|branch|loop|memory|wide|mixed)(\d+)\s*\(([^)]*)\)`)

// narrowRe matches a C type that is not a machine word: `char` and `short`,
// with or without a sign qualifier.
var narrowRe = regexp.MustCompile(`\b(char|short)\b`)

// argsFor is the argument row a probe is actually called with.
//
// A `loop` probe's first parameter is its trip count, and the generator draws
// edge-case values: `(u32)-6935` is 4.29 billion iterations, which says
// nothing about semantics that a thousand do not and which no step budget
// should have to cover. The count is reduced to its low ten bits. Both
// machines are called with the reduced value, so the comparison is still of
// the same program on the same inputs.
func argsFor(p probe, row []int32) []int32 {
	args := append([]int32(nil), row[:p.arity]...)
	if p.kind == "loop" && p.arity > 0 {
		args[0] &= 0x3ff
	}
	return args
}

// probeFuncs finds the callable functions in a generated program.
//
// Only functions whose parameters and return value are all single-word
// integers are usable, for two reasons that both come from the calling
// convention rather than from the emulator:
//
//   - `pi32emu --arg` puts one word in one register, which is the pi32v2
//     convention for exactly that case. A 64-bit parameter occupies a
//     register pair and would need the ABI's pairing rule, which is not
//     written down anywhere this repository can cite.
//   - A `char` or `short` parameter is passed in a register whose upper bits
//     the callee is entitled to ignore, and `clang --target=pi32v2 -O1` does
//     ignore them: `unsigned short f(unsigned short a, unsigned short c) {
//     return a % c; }` compiles to a bare 32-bit `div` with no truncation.
//     Calling it from C narrows the arguments first; calling it with
//     `--arg` does not, so the two machines would be running the same code on
//     different inputs. The same goes for a narrow return value, whose high
//     bits the callee may leave as it likes.
func probeFuncs(program string) []probe {
	var out []probe
	for _, m := range probeRe.FindAllStringSubmatch(program, -1) {
		ret, kind, id, params := m[1], m[2], m[3], strings.TrimSpace(m[4])
		if narrowRe.MatchString(ret) {
			continue
		}
		if params == "" || params == "void" {
			out = append(out, probe{name: kind + id, arity: 0, kind: kind})
			continue
		}
		parts := strings.Split(params, ",")
		if len(parts) > 4 {
			continue
		}
		unusable := false
		for _, p := range parts {
			if strings.Contains(p, "64") || strings.Contains(p, "long long") ||
				narrowRe.MatchString(p) {
				unusable = true
			}
		}
		if unusable {
			continue
		}
		out = append(out, probe{name: kind + id, arity: len(parts), kind: kind})
	}
	return out
}

// interestingArg picks arguments that reach the edges of the operand models.
//
// Random 32-bit values almost never hit zero, one, a sign boundary or a shift
// count at a word width, and those are where the divergences live — the same
// reason the extension-form derivation verifies field boundaries rather than
// sampling.
func interestingArg(rng *rand.Rand, row, col int) int32 {
	edges := []int32{0, 1, -1, 2, -2, 7, 31, 32, 255, 256, 65535,
		0x7fffffff, -0x80000000, 0x55555555, -0x55555556}
	switch row {
	case 0:
		return edges[(col*3+1)%len(edges)]
	case 1:
		return edges[(col*5+7)%len(edges)]
	case 2:
		return int32(rng.Intn(256))
	case 3:
		return int32(rng.Intn(65536)) - 32768
	default:
		return int32(rng.Uint32())
	}
}

func answerKey(name string, args []int32) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = strconv.FormatInt(int64(a), 10)
	}
	return name + "(" + strings.Join(parts, ",") + ")"
}

// hostAnswers compiles the same C for this host with a driver that prints
// each probe call's result, and returns them keyed by call.
func hostAnswers(cc, dir, cSrc, program string, probes []probe, inputs [][]int32) (map[string]int32, error) {
	var b strings.Builder
	b.WriteString("#include <stdio.h>\n")
	b.WriteString("#include <stdint.h>\n")
	// The generated program declares its own types and the mmio pointer; it
	// is included rather than linked so the host sees exactly the same code
	// the pi32v2 compiler saw.
	fmt.Fprintf(&b, "#include %q\n", cSrc)
	b.WriteString("int main(void) {\n")
	for _, p := range probes {
		for _, row := range inputs {
			in := argsFor(p, row)
			args := make([]string, p.arity)
			for i := 0; i < p.arity; i++ {
				args[i] = fmt.Sprintf("(%d)", in[i])
			}
			fmt.Fprintf(&b, "  printf(\"%s|%%d\\n\", (int)%s(%s));\n",
				answerKey(p.name, in), p.name, strings.Join(args, ","))
		}
	}
	b.WriteString("  return 0;\n}\n")

	drv := filepath.Join(dir, "drv.c")
	if err := os.WriteFile(drv, []byte(b.String()), 0o644); err != nil {
		return nil, err
	}
	exe := filepath.Join(dir, "host")
	// -DPI32V2_HOST points the generated program's device window at an
	// ordinary array. On pi32v2 it is the absolute address 0x1c08000, which on
	// the host is an unmapped page; programs that touch it used to be skipped
	// for that reason alone, and half of them touch it. The emulator is given
	// the same window with `--map`, so both machines read back what they wrote
	// and the comparison is of the arithmetic around the accesses.
	//
	// -fwrapv so a signed overflow the generator did not avoid is defined the
	// same way on both sides rather than being a licence to miscompile.
	if err := run(cc, "-O1", "-fwrapv", "-w", "-DPI32V2_HOST", "-o", exe, drv); err != nil {
		return nil, err
	}
	out, err := capture(exe)
	if err != nil {
		return nil, err
	}
	want := map[string]int32{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			continue
		}
		want[k] = int32(n)
	}
	return want, nil
}

var emuR0Re = regexp.MustCompile(`(?m)^r0 = (0x[0-9a-f]+) \((-?\d+)\)`)

// parseEmuOutput reads pi32emu's report: the trap line and r0.
func parseEmuOutput(out string) (val int32, trap string, ok bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		if strings.HasSuffix(l, "halted") || strings.Contains(l, ": halted") {
			trap = "halted"
		} else if strings.Contains(l, "step limit") {
			trap = "step limit"
		} else if m := emuR0Re.FindStringSubmatch(l); m != nil {
			n, err := strconv.ParseInt(m[2], 10, 64)
			if err == nil {
				val = int32(n)
			}
		}
	}
	if trap != "halted" {
		if trap == "" && len(lines) > 0 {
			trap = strings.TrimSpace(lines[0])
		}
		return val, trap, false
	}
	return val, trap, true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// mmioWindow is the device window the generated programs use, as pi32emu's
// `--map` wants it. One page covers the eight words they index; the address
// is the one `generateProgram` writes into the source.
const mmioWindow = "0x1c08000:0x1000"

// runtimeHelpers is linked into every pi32v2 program alongside the generated
// source.
//
// `-nostdlib` means no compiler-rt and no libgcc, and clang lowers 64-bit
// division to calls into them. Without these four symbols the link fails, and
// a link failure is not local: it discards the whole translation unit, so one
// `long long` modulo in a probe that the differential already excludes also
// costs every usable probe beside it. On a 200-program run that was 123
// programs skipped out of 200.
//
// A real freestanding pi32v2 project would link the vendor's runtime for
// these. Rather than assume one is installed, the harness supplies the
// textbook shift-and-subtract implementation, which is portable C and so
// compiles for the host as well if it is ever needed there. The routines are
// correct rather than fast: they are the subject of the comparison when a
// `wide` probe divides, not a dependency of it, and the emulator runs them at
// the same speed either way.
//
// Division by zero returns zero rather than faulting. That is undefined in C,
// but the generator guards every variable divisor with `| 1`, so the case is
// unreachable from generated code and a defined answer beats a trap that only
// one of the two machines would take.
const runtimeHelpers = `/* written by pi32v2ctl exec: 64-bit division for -nostdlib */
typedef unsigned long long rt_u64;
typedef long long rt_i64;

static rt_u64 rt_udivmod(rt_u64 n, rt_u64 d, rt_u64 *rem) {
  rt_u64 q = 0, r = 0;
  int i;
  if (d == 0) {
    if (rem) *rem = 0;
    return 0;
  }
  for (i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) { r -= d; q |= (rt_u64)1 << i; }
  }
  if (rem) *rem = r;
  return q;
}

static rt_u64 rt_abs64(rt_i64 v) {
  return v < 0 ? (rt_u64)(-(v + 1)) + 1 : (rt_u64)v;
}

rt_u64 __udivdi3(rt_u64 a, rt_u64 b) { return rt_udivmod(a, b, 0); }

rt_u64 __umoddi3(rt_u64 a, rt_u64 b) {
  rt_u64 r;
  rt_udivmod(a, b, &r);
  return r;
}

rt_i64 __divdi3(rt_i64 a, rt_i64 b) {
  rt_u64 q = rt_udivmod(rt_abs64(a), rt_abs64(b), 0);
  return (a < 0) != (b < 0) ? -(rt_i64)q : (rt_i64)q;
}

rt_i64 __moddi3(rt_i64 a, rt_i64 b) {
  rt_u64 r;
  rt_udivmod(rt_abs64(a), rt_abs64(b), &r);
  return a < 0 ? -(rt_i64)r : (rt_i64)r;
}
`
