// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/oracle"
	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

// `pi32v2ctl gaps` enumerates where the SLEIGH specification and the vendor's
// own disassembler disagree about what is an instruction.
//
// This is not the cross-check. The cross-check compiles C and compares
// listings, which measures correctness on code a compiler emits — a few
// hundred distinct opcodes out of 65536. Differential fuzzing widens that
// sample but is still a sample: it found 58 uncovered opcodes by stumbling
// over them, and could not say whether 58 was the total or merely what it
// happened to reach.
//
// This command answers that question directly by submitting the opcode space
// itself to llvm-mc. Every halfword-0 value is probed, so the resulting gap
// list is complete with respect to the fillers used, and the fillers are
// reported alongside it so the claim stays bounded by what was actually
// tested.
//
// Four outcomes per probe:
//
//	agree      both decoders accept, and on the same width
//	gap        llvm-mc decodes it, the specification has no form — the
//	           specification is under-covering a real instruction
//	over       the specification decodes it, llvm-mc rejects it — either a
//	           specification form that is too permissive, or an encoding the
//	           vendor assembler cannot reach
//	width      both accept, and disagree about the instruction's length
//
// A `width` disagreement is the serious one: it desynchronises the entire
// subsequent instruction stream, not just one line.

// gapFills are the halfword-1 and halfword-2 values probed against every
// halfword-0. An opcode whose validity depends on bits in halfword 1 will be
// accepted for some fillers and rejected for others, so a single filler can
// report a real instruction as a non-instruction. These six are chosen to
// cover the obvious bit patterns: all-zero, all-one, both alternating
// patterns, and a single bit at each end.
//
// This is a sample of halfword 1, and the report says so. `-deep` replaces it
// with the exhaustive 65536 for one opcode, which is what characterising a
// gap well enough to write a form for it requires.
//
// These six are also a published baseline: the coverage percentages in the
// README and in docs/SPEC-COVERAGE.md are probe counts over exactly this
// sample, and some of them have been quoted upstream. Changing the set would
// silently move every one of those numbers, so `derive` — which wants breadth
// rather than a stable denominator — gets its own, wider set in
// [deriveFills] instead of widening this one.
var gapFills = []uint16{0x0000, 0xffff, 0x5555, 0xaaaa, 0x0001, 0x8000}

// deriveFills is what `derive` searches with: [gapFills] plus every value of
// each of halfword 1's four nibbles, with all the other bits clear.
//
// Group-7 blocks put their selector fields in those four bits. The double-word
// load/store block is the worked example: `imm1617` (bits 0..1) chooses one of
// four addressing modes and `imm1819` (bits 2..3) is a shift or the low
// displacement bits, so the block is sixteen renderings rather than one.
// [gapFills] reaches modes 2 and 3 only through 0xaaaa and 0xffff, which set
// the rest of halfword 1 too. Where a mode is only valid with some of those
// other bits clear the oracle rejects the probe, the opcode never becomes a
// candidate, and a form that is perfectly derivable is never attempted. That
// is what hid `d[eregB + eregC] = edregA` at 0xec58: the vendor rejects both
// 0xec58:ffff and 0xec58:5555, while 0xec58:0003 decodes cleanly.
//
// Sweeping the whole nibble rather than the two values that happened to be
// missing is the point — picking fillers to fix the block you are looking at
// leaves the same hole everywhere else.
//
// The same argument then applies to the other three nibbles, and the
// sixty-four-bit pair shift is where it was collected on: `ins0011=0x1d0`
// puts its operator in bits 10..=11 and requires bits 4..=7 clear, so
// `<<<=` and `>>>=` are reachable only through 0x0400 and 0x0c00. Every
// filler that sets bit 10 or 11 in the low-nibble set also sets bits 4..=7
// — 0x5555, 0xaaaa, 0xffff — and the vendor rejects all three, so the
// opcode never became a candidate and 991 of the 1966 encodings the vendor
// decodes there stayed holes. Sweeping each nibble in turn is the version of
// "the whole nibble" that does not have to be rediscovered per block.
//
// Widening the search costs oracle probes and nothing else. A form still has
// to pass the same verification gate to be kept, so a filler that reaches a
// real instruction can only add coverage, never weaken it.
var deriveFills = func() []uint16 {
	f := append([]uint16{}, gapFills...)
	for shift := 0; shift < 16; shift += 4 {
		for v := uint16(0); v <= 0x000f; v++ {
			x := v << shift
			if !slices.Contains(f, x) {
				f = append(f, x)
			}
		}
	}
	return f
}()

type gapKind int

const (
	kindAgree gapKind = iota
	kindGap
	kindOver
	kindWidth
	// kindValue: both decoders accept the encoding and agree on its length,
	// but render different numbers. Off by default -- see -values.
	kindValue
)

func (k gapKind) String() string {
	switch k {
	case kindGap:
		return "gap"
	case kindOver:
		return "over"
	case kindWidth:
		return "width"
	case kindValue:
		return "value"
	default:
		return "agree"
	}
}

// operandValues pulls the numeric operands out of a rendered instruction.
//
// The two tools use different syntax by design -- `r0 = r0 + 0xAB` against
// `add r0, r0, 0xab` -- so their text can never be compared directly. Their
// *numbers* can, and that is where a wrong constant shows up. Register names
// are skipped: `r11` is a name, not an operand value, and the two spell
// register pairs differently anyway.
//
// Returned as a sorted multiset of *magnitudes*, so the comparison depends on
// neither operand order nor sign, both of which the two syntaxes disagree
// about for reasons that are not defects. The vendor writes a decrementing
// post-index as `[r0++=-4]` and the specification as `[r0 --= 4]`: same
// instruction, direction carried by the sign on one side and by the mnemonic
// on the other. Comparing signed values reports 60,353 disagreements across
// 10,187 opcodes, almost all of that kind; comparing magnitudes does not, and
// still catches a constant that is simply the wrong number.
func operandValues(text string) []int64 {
	var out []int64
	runes := []byte(text)
	i := 0
	for i < len(runes) {
		c := runes[i]
		// A register name, or any other identifier: skip the whole word, so
		// the digits inside `r11` are never read as a number.
		if c == '_' || (c|0x20) >= 'a' && (c|0x20) <= 'z' {
			for i < len(runes) {
				d := runes[i]
				if d != '_' && !(d >= '0' && d <= '9') && !((d|0x20) >= 'a' && (d|0x20) <= 'z') {
					break
				}
				i++
			}
			continue
		}
		neg := false
		if c == '-' && i+1 < len(runes) && runes[i+1] >= '0' && runes[i+1] <= '9' {
			neg = true
			i++
		}
		if i >= len(runes) || runes[i] < '0' || runes[i] > '9' {
			i++
			continue
		}
		start := i
		base := 10
		if runes[i] == '0' && i+1 < len(runes) && (runes[i+1]|0x20) == 'x' {
			base = 16
			i += 2
			start = i
		}
		for i < len(runes) && isBaseDigit(runes[i], base) {
			i++
		}
		v, err := strconv.ParseUint(text[start:i], base, 64)
		if err != nil {
			continue
		}
		// Magnitude only; see the doc comment.
		_ = neg
		out = append(out, int64(v))
	}
	sort.Slice(out, func(a, b int) bool { return out[a] < out[b] })
	return out
}

func isBaseDigit(c byte, base int) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	return base == 16 && (c|0x20) >= 'a' && (c|0x20) <= 'f'
}

func sameValues(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// gapFinding is one opcode-and-form pair the two decoders disagree about.
type gapFinding struct {
	HW0        uint16 `json:"hw0"`
	Kind       string `json:"kind"`
	VendorText string `json:"vendor_text,omitempty"`
	VendorLen  int    `json:"vendor_len,omitempty"`
	SpecText   string `json:"spec_text,omitempty"`
	SpecLen    int    `json:"spec_len,omitempty"`
	SpecKind   string `json:"spec_verdict,omitempty"`
	// Fills is how many of the probed halfword-1 fillers produced this
	// finding, out of how many were probed. A gap seen under every filler is
	// unconditional; one seen under a single filler depends on halfword 1.
	Fills  int `json:"fills"`
	OfFill int `json:"of_fills"`
	// Example is the full probe encoding, as hex, that produced it.
	Example string `json:"example"`
}

type gapReport struct {
	Spec       string       `json:"spec_commit"`
	Release    string       `json:"llvm_release"`
	HW0Lo      uint32       `json:"hw0_lo"`
	HW0Hi      uint32       `json:"hw0_hi"`
	Fills      []string     `json:"fills"`
	Probes     int          `json:"probes"`
	Agree      int          `json:"agree"`
	Gaps       int          `json:"gap_probes"`
	Overs      int          `json:"over_probes"`
	Widths     int          `json:"width_probes"`
	GapOps     int          `json:"gap_opcodes"`
	OverOps    int          `json:"over_opcodes"`
	WidthOps   int          `json:"width_opcodes"`
	Values     int          `json:"value_probes,omitempty"`
	ValueOps   int          `json:"value_opcodes,omitempty"`
	Findings   []gapFinding `json:"findings"`
	Elapsed    string       `json:"elapsed"`
	Exhaustive bool         `json:"halfword1_exhaustive"`
}

func cmdGaps(args []string) error {
	fs := flag.NewFlagSet("gaps", flag.ExitOnError)
	hw0spec := fs.String("hw0", "0:65536", "halfword-0 range to probe, lo:hi (hex with 0x)")
	deep := fs.String("deep", "", "probe one halfword-0 against all 65536 halfword-1 values")
	jsonOut := fs.String("json", "", "write the full findings to this file as JSON")
	top := fs.Int("top", 40, "how many findings to print (0 = all)")
	widthsOnly := fs.Bool("width-only", false, "report only width disagreements")
	dump := fs.Bool("dump", false, "print every probe's two verdicts, agreements included")
	fill1 := fs.String("fill", "", "probe only this halfword-1 value (hex), instead of the sample")
	values := fs.Bool("values", false,
		"also report encodings both decoders accept at the same length but render with\n"+
			"\tdifferent numbers. Off by default: the two tools use different syntax, so\n"+
			"\tsome of these are representational rather than wrong, and triage is manual")
	pure := fs.Bool("pure", true,
		"measure the SLEIGH specification alone; -pure=false measures pi32d as shipped,\n"+
			"\tincluding the derived extension forms")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := toolchain.DefaultConfig()
	bin, err := cfg.BinDir()
	if err != nil {
		return err
	}
	mc := filepath.Join(bin, "llvm-mc")
	if _, err := os.Stat(mc); err != nil {
		return fmt.Errorf("llvm-mc not found at %s: run `pi32v2ctl setup`", mc)
	}
	pi32d, err := findPi32d()
	if err != nil {
		return err
	}

	lo, hi, fills, exhaustive, err := gapPlan(*hw0spec, *deep)
	if err != nil {
		return err
	}
	if *fill1 != "" {
		v, perr := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(*fill1, "0x"), "0X"), 16, 16)
		if perr != nil {
			return fmt.Errorf("bad -fill value %q", *fill1)
		}
		fills, exhaustive = []uint16{uint16(v)}, false
	}

	subject := "specification coverage: SLEIGH"
	if !*pure {
		subject = "decoder coverage: pi32d as shipped"
	}
	fmt.Printf("==> %s vs llvm-mc, over the opcode space\n", subject)
	if exhaustive {
		fmt.Printf("    halfword 0 0x%04x (one opcode)\n", lo)
		fmt.Printf("    halfword 1 all 65536 values\n")
	} else {
		fmt.Printf("    halfword 0 0x%04x..0x%04x (%d values)\n", lo, hi-1, hi-lo)
		fmt.Printf("    halfword 1 %s (sample)\n", fillList(fills))
	}
	fmt.Printf("    probes     %d\n", (hi-lo)*uint32(len(fills)))
	fmt.Printf("    spec       %s\n", shortSHA(toolchain.SpecCommit))
	fmt.Printf("    oracle     %s\n", mc)
	if *pure {
		fmt.Printf("    decoder    --pure-sleigh (specification forms only)\n\n")
	} else {
		fmt.Printf("    decoder    default (specification plus derived forms)\n\n")
	}

	start := time.Now()
	probes, keys := buildGapProbes(lo, hi, fills)

	vendor, err := oracle.NewRunner(mc).Run(probes)
	if err != nil {
		return fmt.Errorf("llvm-mc oracle: %w", err)
	}
	spec, err := runClassify(pi32d, *pure, probes)
	if err != nil {
		return fmt.Errorf("pi32d --classify: %w", err)
	}
	if len(vendor) != len(probes) || len(spec) != len(probes) {
		return fmt.Errorf("verdict count mismatch: %d probes, %d from llvm-mc, %d from pi32d",
			len(probes), len(vendor), len(spec))
	}

	// Deriving a replacement form for a defective opcode needs the agreements
	// too -- which neighbouring opcodes the vendor accepts, and what it calls
	// them, is how a form's mask and operand fields get pinned down. Reading
	// that off llvm-mc by hand is where this work goes wrong: the stream is
	// continuous, so a script that forgets to account for rejected encodings
	// misattributes every decode after the first rejection. This prints the
	// oracle's verdicts after that accounting has been checked.
	if *dump {
		dumpGapProbes(probes, keys, vendor, spec)
		return nil
	}

	rep := compareGapVerdicts(probes, keys, vendor, spec, fills, exhaustive, *values)
	rep.Spec = toolchain.SpecCommit
	rep.Release = cfg.Release
	rep.HW0Lo, rep.HW0Hi = lo, hi
	rep.Elapsed = time.Since(start).Round(time.Millisecond).String()

	printGapReport(rep, *top, *widthsOnly, *values)

	if *jsonOut != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Printf("\n    findings written to %s\n", *jsonOut)
	}

	// A width disagreement desynchronises the stream, so it fails the command.
	// Coverage gaps do not: they are a property of the upstream specification
	// that this command exists to measure, and failing on them would make the
	// measurement unrunnable.
	if rep.WidthOps > 0 {
		return fmt.Errorf("%d opcodes disagree about instruction width", rep.WidthOps)
	}
	return nil
}

// gapPlan resolves the flags into a halfword-0 range and a halfword-1 filler
// set.
func gapPlan(hw0spec, deep string) (lo, hi uint32, fills []uint16, exhaustive bool, err error) {
	if deep != "" {
		v, perr := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(deep, "0x"), "0X"), 16, 16)
		if perr != nil {
			// Accept decimal too, so -deep 60944 works as well as -deep 0xee10.
			v, perr = strconv.ParseUint(deep, 0, 16)
			if perr != nil {
				return 0, 0, nil, false, fmt.Errorf("bad -deep halfword %q", deep)
			}
		}
		fills = make([]uint16, 65536)
		for i := range fills {
			fills[i] = uint16(i)
		}
		return uint32(v), uint32(v) + 1, fills, true, nil
	}
	parts := strings.SplitN(hw0spec, ":", 2)
	if len(parts) != 2 {
		return 0, 0, nil, false, fmt.Errorf("bad -hw0 range %q, want lo:hi", hw0spec)
	}
	l, err := strconv.ParseUint(parts[0], 0, 32)
	if err != nil {
		return 0, 0, nil, false, fmt.Errorf("bad -hw0 low bound %q", parts[0])
	}
	h, err := strconv.ParseUint(parts[1], 0, 32)
	if err != nil {
		return 0, 0, nil, false, fmt.Errorf("bad -hw0 high bound %q", parts[1])
	}
	if h > 65536 {
		h = 65536
	}
	if l >= h {
		return 0, 0, nil, false, fmt.Errorf("empty -hw0 range %q", hw0spec)
	}
	return uint32(l), uint32(h), gapFills, false, nil
}

// gapKey identifies which probe a verdict came from.
type gapKey struct {
	hw0  uint16
	fill uint16
}

// buildGapProbes lays out one six-byte probe per (halfword 0, filler) pair.
// Halfword 1 and halfword 2 both get the filler: a six-byte form needs
// halfword 2 to be non-trivial before it can match, and the sweep established
// that nothing in the specification constrains halfword 2, so reusing the
// filler costs nothing and exercises the vendor's wide forms.
func buildGapProbes(lo, hi uint32, fills []uint16) ([][]byte, []gapKey) {
	n := int(hi-lo) * len(fills)
	probes := make([][]byte, 0, n)
	keys := make([]gapKey, 0, n)
	// One backing array: 393216 individually allocated six-byte slices is a
	// lot of pointer chasing for no reason.
	backing := make([]byte, n*6)
	i := 0
	for hw0 := lo; hw0 < hi; hw0++ {
		for _, f := range fills {
			p := backing[i*6 : i*6+6 : i*6+6]
			p[0] = byte(hw0)
			p[1] = byte(hw0 >> 8)
			p[2] = byte(f)
			p[3] = byte(f >> 8)
			p[4] = byte(f)
			p[5] = byte(f >> 8)
			probes = append(probes, p)
			keys = append(keys, gapKey{hw0: uint16(hw0), fill: f})
			i++
		}
	}
	return probes, keys
}

// specVerdict is one line of `pi32d --classify` output.
type specVerdict struct {
	kind string // hole, forced, tiebreak, ambiguous, derived, truncated, malformed
	len  int
	text string
}

func (s specVerdict) valid() bool {
	switch s.kind {
	case "forced", "tiebreak", "ambiguous":
		return true
	case "derived":
		// pi32d decoded it with a derived extension form, which exists
		// precisely because the specification cannot. Counting it as valid is
		// what lets this tool measure the extension layer; run pi32d with
		// --pure-sleigh to measure the specification alone.
		return true
	}
	return false
}

// runClassify feeds the probes to `pi32d --classify` and returns one verdict
// per probe. The line numbers pi32d echoes are checked against the submission
// order rather than trusted, so a dropped or reordered line is an error
// instead of a silent misattribution — the same discipline the oracle parser
// applies to llvm-mc.
//
// pure selects `--pure-sleigh`, which must be set by any caller measuring the
// specification. Without it pi32d also decodes with the derived extension
// forms, and a measurement of "what the specification cannot do" that counts
// the derivation's own output as specification coverage would report the gap
// closing simply because something filled it — and `pi32v2ctl derive` would
// then find no candidates at all on a second run.
func runClassify(pi32d string, pure bool, probes [][]byte) ([]specVerdict, error) {
	var in bytes.Buffer
	in.Grow(len(probes) * 30)
	for _, p := range probes {
		for i, b := range p {
			if i > 0 {
				in.WriteByte(' ')
			}
			fmt.Fprintf(&in, "0x%02x", b)
		}
		in.WriteByte('\n')
	}

	args := []string{"--classify"}
	if pure {
		args = append(args, "--pure-sleigh")
	}
	cmd := exec.Command(pi32d, args...)
	cmd.Stdin = &in
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, err
	}

	return parseClassify(out.String(), len(probes))
}

// parseClassify turns `pi32d --classify` output into one verdict per probe.
//
// Verdicts are attributed by position, so the line number pi32d echoes is
// checked against the submission order rather than trusted: a dropped or
// reordered line would shift every later verdict, which is the same failure
// the oracle's replay guards against on the other side of the comparison.
func parseClassify(out string, nprobes int) ([]specVerdict, error) {
	res := make([]specVerdict, 0, nprobes)
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "|", 5)
		if len(f) != 5 || f[0] != "PI32C" {
			return nil, fmt.Errorf("unrecognised pi32d --classify output: %q", line)
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("unparsable line number in %q", line)
		}
		if n != len(res)+1 {
			return nil, fmt.Errorf("pi32d --classify reported line %d where %d was expected; "+
				"output cannot be attributed to probes", n, len(res)+1)
		}
		nbytes := 0
		if f[2] != "" {
			nbytes = len(strings.Fields(f[2]))
		}
		res = append(res, specVerdict{kind: f[3], len: nbytes, text: f[4]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(res) != nprobes {
		return nil, fmt.Errorf("submitted %d probes, pi32d classified %d", nprobes, len(res))
	}
	return res, nil
}

// compareGapVerdicts folds the per-probe comparison into per-opcode findings.
//
// Grouping is by (halfword 0, outcome, form shape) rather than by probe:
// `r0 = r1 + r0` and `r5 = r2 + r7` are the same missing form seen through
// two operand encodings, and listing both as separate findings is how the
// fuzzer's "58 gaps" overstated the diversity of what it had found.
func compareGapVerdicts(probes [][]byte, keys []gapKey, vendor []oracle.Decode,
	spec []specVerdict, fills []uint16, exhaustive, values bool) gapReport {

	type agg struct {
		f     gapFinding
		count int
	}
	byForm := map[string]*agg{}
	gapOps := map[uint16]bool{}
	overOps := map[uint16]bool{}
	widthOps := map[uint16]bool{}
	valueOps := map[uint16]bool{}

	rep := gapReport{Probes: len(probes), Exhaustive: exhaustive}
	for _, f := range fills {
		rep.Fills = append(rep.Fills, fmt.Sprintf("0x%04x", f))
	}
	if exhaustive {
		rep.Fills = []string{"all 65536"}
	}

	for i := range probes {
		v, s := vendor[i], spec[i]
		var kind gapKind
		switch {
		case v.Valid && s.valid() && v.Len == s.len:
			// Same instruction, same length -- but possibly a different
			// constant, which nothing above would notice. The confirmed
			// packedimm12 defect looks exactly like agreement here: both
			// decoders read four bytes and call it an add, and only the
			// immediate differs.
			kind = kindAgree
			if values && !sameValues(operandValues(v.Text), operandValues(s.text)) {
				kind = kindValue
			}
		case v.Valid && s.valid():
			kind = kindWidth
		case v.Valid:
			kind = kindGap
		case s.valid():
			kind = kindOver
		default:
			kind = kindAgree // both reject: agreement, and the common case
		}

		switch kind {
		case kindAgree:
			rep.Agree++
			continue
		case kindGap:
			rep.Gaps++
			gapOps[keys[i].hw0] = true
		case kindOver:
			rep.Overs++
			overOps[keys[i].hw0] = true
		case kindWidth:
			rep.Widths++
			widthOps[keys[i].hw0] = true
		case kindValue:
			rep.Values++
			valueOps[keys[i].hw0] = true
		}

		shape := v.Shape()
		if kind == kindOver {
			shape = oracle.Decode{Text: s.text}.Shape()
		}
		k := fmt.Sprintf("%04x|%s|%s", keys[i].hw0, kind, shape)
		a := byForm[k]
		if a == nil {
			a = &agg{f: gapFinding{
				HW0:        keys[i].hw0,
				Kind:       kind.String(),
				VendorText: v.Text,
				VendorLen:  v.Len,
				SpecText:   s.text,
				SpecLen:    s.len,
				SpecKind:   s.kind,
				OfFill:     len(fills),
				Example:    hexOf(probes[i]),
			}}
			byForm[k] = a
		}
		a.count++
	}

	rep.GapOps, rep.OverOps, rep.WidthOps = len(gapOps), len(overOps), len(widthOps)
	rep.ValueOps = len(valueOps)
	for _, a := range byForm {
		a.f.Fills = a.count
		rep.Findings = append(rep.Findings, a.f)
	}
	// Width disagreements first — they are the ones that break a listing —
	// then by how widely the finding reproduces, then by opcode so the order
	// is stable between runs.
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if rank(a.Kind) != rank(b.Kind) {
			return rank(a.Kind) < rank(b.Kind)
		}
		if a.Fills != b.Fills {
			return a.Fills > b.Fills
		}
		if a.HW0 != b.HW0 {
			return a.HW0 < b.HW0
		}
		return a.VendorText < b.VendorText
	})
	return rep
}

// dumpGapProbes prints one line per probe, agreements included, as
// `hw0 hw1 | vendor | spec`. Intended to be read by eye or piped to a filter
// while deriving a form, so it is deliberately plain.
func dumpGapProbes(probes [][]byte, keys []gapKey, vendor []oracle.Decode, spec []specVerdict) {
	out := bufio.NewWriterSize(os.Stdout, 1<<16)
	defer out.Flush()
	fmt.Fprintf(out, "%-6s %-6s  %-4s %-34s  %-4s %s\n",
		"hw0", "hw1", "len", "llvm-mc", "len", "specification")
	for i := range probes {
		v, s := vendor[i], spec[i]
		vl, vt := "-", "(rejected)"
		if v.Valid {
			vl, vt = strconv.Itoa(v.Len), v.Text
		}
		sl, st := "-", "("+s.kind+")"
		if s.valid() {
			sl, st = strconv.Itoa(s.len), s.text
		}
		fmt.Fprintf(out, "0x%04x 0x%04x  %-4s %-34s  %-4s %s\n",
			keys[i].hw0, keys[i].fill, vl, trunc(vt, 34), sl, st)
	}
}

func rank(kind string) int {
	switch kind {
	case "width":
		return 0
	case "value":
		return 1
	case "gap":
		return 2
	default:
		return 3
	}
}

func hexOf(p []byte) string {
	var b strings.Builder
	for i, by := range p {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02x", by)
	}
	return b.String()
}

func fillList(fills []uint16) string {
	parts := make([]string, len(fills))
	for i, f := range fills {
		parts[i] = fmt.Sprintf("0x%04x", f)
	}
	return strings.Join(parts, " ")
}

func printGapReport(rep gapReport, top int, widthsOnly, values bool) {
	fmt.Printf("==> outcomes over %d probes in %s\n\n", rep.Probes, rep.Elapsed)
	fmt.Printf("    agree            %9d  (%.4f%%)\n", rep.Agree, pct(rep.Agree, rep.Probes))
	fmt.Printf("    width disagree   %9d  across %d opcodes\n", rep.Widths, rep.WidthOps)
	fmt.Printf("    spec gap         %9d  across %d opcodes\n", rep.Gaps, rep.GapOps)
	fmt.Printf("    spec over-match  %9d  across %d opcodes\n", rep.Overs, rep.OverOps)
	if values {
		fmt.Printf("    operand value    %9d  across %d opcodes\n", rep.Values, rep.ValueOps)
	}
	fmt.Println()

	shown := rep.Findings
	if widthsOnly {
		shown = nil
		for _, f := range rep.Findings {
			if f.Kind == "width" {
				shown = append(shown, f)
			}
		}
	}
	if len(shown) == 0 {
		fmt.Printf("    no disagreements\n")
		return
	}

	fmt.Printf("==> %d distinct opcode/form findings", len(shown))
	if top > 0 && len(shown) > top {
		fmt.Printf(", showing the first %d", top)
		shown = shown[:top]
	}
	fmt.Printf("\n\n")
	fmt.Printf("    %-6s %-5s %-5s  %-34s %s\n", "hw0", "kind", "seen", "llvm-mc says", "specification says")
	fmt.Printf("    %-6s %-5s %-5s  %-34s %s\n",
		"------", "-----", "-----", strings.Repeat("-", 34), strings.Repeat("-", 30))
	for _, f := range shown {
		seen := fmt.Sprintf("%d/%d", f.Fills, f.OfFill)
		if rep.Exhaustive {
			seen = strconv.Itoa(f.Fills)
		}
		vend := f.VendorText
		if vend == "" {
			vend = "(rejected)"
		} else {
			vend = fmt.Sprintf("%s  [%dB]", vend, f.VendorLen)
		}
		spec := f.SpecText
		if spec == "" {
			spec = "(" + f.SpecKind + ")"
		} else {
			spec = fmt.Sprintf("%s  [%dB]", spec, f.SpecLen)
		}
		fmt.Printf("    %04x   %-5s %-5s  %-34s %s\n", f.HW0, f.Kind, seen, trunc(vend, 34), spec)
	}

	fmt.Println()
	if !rep.Exhaustive {
		fmt.Printf("    `seen` counts how many of the %d halfword-1 fillers reproduced the\n", len(rep.Fills))
		fmt.Printf("    finding. n/%d means unconditional; 1/%d means it depends on halfword 1.\n",
			len(rep.Fills), len(rep.Fills))
		fmt.Printf("    To characterise one opcode exhaustively:  pi32v2ctl gaps -deep 0x<hw0>\n")
	}
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return 100 * float64(n) / float64(d)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
