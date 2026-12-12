// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// cmdSweep runs the exhaustive encoding-space sweep on the GPU and on the
// CPU, and compares them.
//
// A GPU result nobody checked is a number, not a measurement. The Metal
// kernel is a second, independent implementation of the matching rules --
// written in a different language, running on different hardware, with its
// own copy of the tables -- so running both over the same range and
// demanding identical counters is the only thing that makes the fast path
// trustworthy. It also happens to be a decent test of the matching rules
// themselves: the kernel has caught nothing so far, but it would.
func cmdSweep(args []string) error {
	fs := flag.NewFlagSet("sweep", flag.ExitOnError)
	lo := fs.String("lo", "0x0000", "first halfword-0 value")
	hi := fs.String("hi", "0x10000", "one past the last halfword-0 value")
	cpuOnly := fs.Bool("cpu", false, "skip the GPU and sweep on the CPU only")
	gpuOnly := fs.Bool("gpu", false, "skip the CPU cross-check (not recommended)")
	threads := fs.Int("threads", 0, "CPU worker threads (0 for all cores)")
	witnesses := fs.Int("witnesses", 64, "undetermined-width examples to keep")
	keep := fs.Bool("keep", false, "keep the build directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	loV, err := parseHex(*lo)
	if err != nil {
		return fmt.Errorf("-lo: %w", err)
	}
	hiV, err := parseHex(*hi)
	if err != nil {
		return fmt.Errorf("-hi: %w", err)
	}
	if loV >= hiV || hiV > 0x10000 {
		return fmt.Errorf("range %s:%s is not within 0:0x10000", *lo, *hi)
	}

	root := repoRoot()
	pi32d, err := findPi32d()
	if err != nil {
		return err
	}

	fmt.Printf("==> exhaustive encoding-space sweep\n")
	fmt.Printf("    halfword 0   0x%04x..0x%05x\n", loV, hiV)
	fmt.Printf("    halfword 1   0x0000..0x10000 (all)\n")
	fmt.Printf("    encodings    %d\n", (hiV-loV)*0x10000)

	var gpu *sweepResult
	if !*cpuOnly {
		gpu, err = runGPUSweep(root, pi32d, loV, hiV, *witnesses, *keep)
		if err != nil {
			// A machine without a usable Metal device is a reason to fall
			// back, not to fail: the CPU sweep answers the same question.
			fmt.Printf("\n    GPU sweep unavailable: %v\n", err)
			fmt.Printf("    continuing with the CPU sweep alone.\n")
			gpu = nil
		}
	}

	var cpu *sweepResult
	if !*gpuOnly {
		cpu, err = runCPUSweep(pi32d, loV, hiV, *threads, *witnesses)
		if err != nil {
			return err
		}
	}

	switch {
	case gpu != nil && cpu != nil:
		return reportBoth(gpu, cpu, loV == 0 && hiV == 0x10000)
	case gpu != nil:
		fmt.Printf("\n")
		gpu.print("GPU")
		fmt.Printf("\n  NOT CROSS-CHECKED: -gpu skipped the CPU sweep, so these\n")
		fmt.Printf("  numbers rest on one implementation only.\n")
		return nil
	case cpu != nil:
		fmt.Printf("\n")
		cpu.print("CPU")
		return nil
	default:
		return fmt.Errorf("no sweep ran")
	}
}

// sweepResult is the comparable part of a sweep: counts, not timings.
type sweepResult struct {
	Encodings uint64
	Holes     uint64
	Forced2   uint64
	Forced4   uint64
	Forced6   uint64
	Tiebreak  uint64
	Ambiguous uint64
	Forms     int
	Reached   int
	Unreached []int
	Seconds   float64
	Device    string
}

func (r *sweepResult) print(label string) {
	fmt.Printf("  %s (%s)\n", label, r.Device)
	fmt.Printf("    %-22s %14d\n", "encodings", r.Encodings)
	fmt.Printf("    %-22s %14d\n", "not an instruction", r.Holes)
	fmt.Printf("    %-22s %14d\n", "forced 2-byte", r.Forced2)
	fmt.Printf("    %-22s %14d\n", "forced 4-byte", r.Forced4)
	fmt.Printf("    %-22s %14d\n", "forced 6-byte", r.Forced6)
	fmt.Printf("    %-22s %14d\n", "decided by tiebreak", r.Tiebreak)
	fmt.Printf("    %-22s %14d\n", "UNDETERMINED width", r.Ambiguous)
	fmt.Printf("    %-22s %14s\n", "elapsed", fmt.Sprintf("%.3fs", r.Seconds))
	if r.Seconds > 0 {
		fmt.Printf("    %-22s %14.1f\n", "M encodings/s",
			float64(r.Encodings)/r.Seconds/1e6)
	}
}

// mismatch lists the counters on which two sweeps disagree.
//
// `whole` says whether the full space was swept. Form reachability is only
// compared then: over a sub-range "this form matched nothing" means only
// that it matched nothing *here*, and `pi32d --sweep` rightly declines to
// report it, so comparing it would fail on a difference that is not one.
func mismatch(a, b *sweepResult, whole bool) []string {
	var out []string
	cmp := func(name string, x, y uint64) {
		if x != y {
			out = append(out, fmt.Sprintf("%s: GPU %d, CPU %d", name, x, y))
		}
	}
	cmp("encodings", a.Encodings, b.Encodings)
	cmp("holes", a.Holes, b.Holes)
	cmp("forced2", a.Forced2, b.Forced2)
	cmp("forced4", a.Forced4, b.Forced4)
	cmp("forced6", a.Forced6, b.Forced6)
	cmp("tiebreak", a.Tiebreak, b.Tiebreak)
	cmp("ambiguous", a.Ambiguous, b.Ambiguous)
	if whole && a.Reached != b.Reached {
		out = append(out, fmt.Sprintf("forms reached: GPU %d, CPU %d", a.Reached, b.Reached))
	}
	return out
}

func reportBoth(gpu, cpu *sweepResult, whole bool) error {
	fmt.Printf("\n")
	gpu.print("GPU")
	fmt.Printf("\n")
	cpu.print("CPU")

	diffs := mismatch(gpu, cpu, whole)
	fmt.Printf("\n")
	if len(diffs) > 0 {
		fmt.Printf("  CROSS-CHECK FAILED — the Metal kernel and the Rust sweep are two\n")
		fmt.Printf("  implementations of the same matching rules, so a difference means\n")
		fmt.Printf("  at least one of them is wrong. Do not trust either number:\n")
		for _, d := range diffs {
			fmt.Printf("    %s\n", d)
		}
		return fmt.Errorf("%d counter(s) differ between GPU and CPU", len(diffs))
	}

	fmt.Printf("  CROSS-CHECK PASSED — every counter is identical between the Metal\n")
	fmt.Printf("  kernel and the Rust sweep, which are independent implementations\n")
	fmt.Printf("  of the matching rules on different hardware.\n")
	if cpu.Seconds > 0 && gpu.Seconds > 0 {
		fmt.Printf("\n  GPU was %.2fx the CPU sweep (%.3fs vs %.3fs).\n",
			cpu.Seconds/gpu.Seconds, gpu.Seconds, cpu.Seconds)
	}

	// The findings themselves, reported once rather than per implementation.
	fmt.Printf("\n  FINDINGS\n")
	if cpu.Ambiguous == 0 {
		fmt.Printf("    Every encoding's width is determined. Either the matching forms\n")
		fmt.Printf("    agree, or SLEIGH's most-constrained rule settles it outright; no\n")
		fmt.Printf("    width in the swept space depends on table emission order.\n")
	} else {
		fmt.Printf("    %d encodings have an undetermined width: the matching forms\n", cpu.Ambiguous)
		fmt.Printf("    disagree and the most constrained of them disagree too. Worth\n")
		fmt.Printf("    reporting upstream; see `pi32d --sweep --witnesses N`.\n")
	}
	if !whole {
		fmt.Printf("    Form reachability needs the whole space; this was a sub-range.\n")
	} else if len(cpu.Unreached) == 0 {
		fmt.Printf("    All %d forms are reachable.\n", cpu.Forms)
	} else {
		fmt.Printf("    %d of %d forms are unreachable -- no encoding can select them.\n",
			len(cpu.Unreached), cpu.Forms)
		fmt.Printf("    Run `pi32d --sweep` for the list with SLEIGH source lines.\n")
	}
	return nil
}

// runGPUSweep builds the Metal driver if needed and runs it.
func runGPUSweep(root, pi32d string, lo, hi uint64, witnesses int, keep bool) (*sweepResult, error) {
	buildDir := filepath.Join(root, "build")
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return nil, err
	}
	if !keep {
		// Only the generated artefacts, never the directory: it may hold
		// other things.
		defer func() {
			_ = os.Remove(filepath.Join(buildDir, "tables.bin"))
		}()
	}

	tables := filepath.Join(buildDir, "tables.bin")
	if err := run(pi32d, "--export-tables", tables); err != nil {
		return nil, fmt.Errorf("exporting tables: %w", err)
	}

	bin := filepath.Join(buildDir, "pi32v2-sweep-metal")
	src := filepath.Join(root, "metal", "sweep.m")
	if err := buildMetal(src, bin); err != nil {
		return nil, err
	}

	out, err := capture(bin, tables,
		strconv.FormatUint(lo, 10), strconv.FormatUint(hi, 10),
		strconv.Itoa(witnesses))
	if err != nil {
		return nil, fmt.Errorf("running the Metal sweep: %w", err)
	}
	return parseGPUSweep(string(out))
}

// buildMetal compiles the Objective-C driver. Kept out of the Rust build so
// that `cargo build` needs no Apple frameworks and no extra crates.
func buildMetal(src, bin string) error {
	si, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("the Metal sweep source is missing: %w", err)
	}
	if bi, err := os.Stat(bin); err == nil && bi.ModTime().After(si.ModTime()) {
		return nil // already current
	}
	cmd := exec.Command("clang",
		"-O2", "-fobjc-arc",
		"-framework", "Foundation", "-framework", "Metal",
		"-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("compiling %s: %v: %s", filepath.Base(src), err,
			strings.TrimSpace(string(out)))
	}
	return nil
}

func parseGPUSweep(out string) (*sweepResult, error) {
	r := &sweepResult{Device: "unknown"}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		u := func() uint64 { n, _ := strconv.ParseUint(v, 10, 64); return n }
		switch k {
		case "device":
			r.Device = v
		case "encodings":
			r.Encodings = u()
		case "holes":
			r.Holes = u()
		case "forced2":
			r.Forced2 = u()
		case "forced4":
			r.Forced4 = u()
		case "forced6":
			r.Forced6 = u()
		case "tiebreak":
			r.Tiebreak = u()
		case "ambiguous":
			r.Ambiguous = u()
		case "forms":
			r.Forms = int(u())
		case "reached":
			r.Reached = int(u())
		case "seconds":
			r.Seconds, _ = strconv.ParseFloat(v, 64)
		case "unreached":
			r.Unreached = append(r.Unreached, int(u()))
		}
	}
	if r.Encodings == 0 {
		return nil, fmt.Errorf("the Metal sweep reported no encodings; output was:\n%s", out)
	}
	return r, nil
}

// runCPUSweep runs `pi32d --sweep` and parses its report.
func runCPUSweep(pi32d string, lo, hi uint64, threads, witnesses int) (*sweepResult, error) {
	args := []string{"--sweep",
		"--hw0", fmt.Sprintf("%#x:%#x", lo, hi),
		"--witnesses", strconv.Itoa(witnesses)}
	if threads > 0 {
		args = append(args, "--threads", strconv.Itoa(threads))
	}
	t0 := time.Now()
	out, err := capture(pi32d, args...)
	if err != nil {
		return nil, fmt.Errorf("running the CPU sweep: %w", err)
	}
	_ = t0
	return parseCPUSweep(string(out))
}

// parseCPUSweep reads the human-readable report. Parsing prose is normally a
// mistake, but a second machine-readable format for the same numbers is one
// more thing to keep in step, and this one is covered by a test.
func parseCPUSweep(out string) (*sweepResult, error) {
	r := &sweepResult{Device: "CPU"}
	// Leftmost integer, not rightmost: "reachable 321 of 322" means 321,
	// and a trailing percentage column must not be mistaken for the count.
	num := func(line string) uint64 {
		for _, f := range strings.Fields(line) {
			if n, err := strconv.ParseUint(f, 10, 64); err == nil {
				return n
			}
		}
		return 0
	}
	for _, line := range splitLines(out) {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "encodings "):
			r.Encodings = num(t)
		case strings.HasPrefix(t, "not an instruction"):
			r.Holes = num(t)
		case strings.HasPrefix(t, "forced 2-byte"):
			r.Forced2 = num(t)
		case strings.HasPrefix(t, "forced 4-byte"):
			r.Forced4 = num(t)
		case strings.HasPrefix(t, "forced 6-byte"):
			r.Forced6 = num(t)
		case strings.HasPrefix(t, "decided by tiebreak"):
			r.Tiebreak = num(t)
		case strings.HasPrefix(t, "UNDETERMINED"):
			r.Ambiguous = num(t)
		case strings.HasPrefix(t, "forms "):
			r.Forms = int(num(t))
		case strings.HasPrefix(t, "reachable "):
			r.Reached = int(num(t))
		case strings.HasPrefix(t, "elapsed "):
			f := strings.Fields(t)
			if len(f) >= 2 {
				r.Seconds, _ = strconv.ParseFloat(strings.TrimSuffix(f[1], "s"), 64)
			}
		case strings.HasPrefix(t, "[") && strings.Contains(t, ".sinc:"):
			// An unreachable form line: "[299] sub  file.sinc:11".
			if idx := strings.Index(t, "]"); idx > 1 {
				if n, err := strconv.Atoi(strings.TrimSpace(t[1:idx])); err == nil {
					r.Unreached = append(r.Unreached, n)
				}
			}
		}
	}
	if r.Encodings == 0 {
		return nil, fmt.Errorf("could not parse the CPU sweep report; output was:\n%s", out)
	}
	return r, nil
}

func parseHex(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"), 16, 32); err == nil && strings.HasPrefix(strings.ToLower(s), "0x") {
		return v, nil
	}
	return strconv.ParseUint(s, 0, 32)
}
