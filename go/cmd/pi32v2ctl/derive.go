// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/derive"
	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/oracle"
	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

// `pi32v2ctl derive` recovers forms for the instructions the specification is
// missing, by interrogating the vendor's disassembler, and writes them as a
// data file the ISA crate's build script compiles into an extension table.
//
// The forms it emits are *not* from the specification, and nothing here
// pretends otherwise: the output records, per form, the encoding it was
// derived from, what the oracle said about that encoding, and how many random
// encodings the derived rendering was then checked against. See
// docs/SPEC-COVERAGE.md for why that distinction is kept so carefully.

// mcOracle adapts the llvm-mc runner to the derivation's Oracle interface.
type mcOracle struct {
	run *oracle.Runner
	// probes counts encodings submitted, for the report: derivation is
	// oracle-bound, and knowing the cost makes the sample count a considered
	// choice rather than a guess.
	probes int
}

func (m *mcOracle) Decode(encs []derive.Encoding) ([]string, []int, []bool, error) {
	probes := make([][]byte, len(encs))
	for i, e := range encs {
		probes[i] = e.Bytes()
	}
	m.probes += len(probes)
	got, err := m.run.Run(probes)
	if err != nil {
		return nil, nil, nil, err
	}
	texts := make([]string, len(got))
	lens := make([]int, len(got))
	oks := make([]bool, len(got))
	for i, d := range got {
		texts[i], lens[i], oks[i] = d.Text, d.Len, d.Valid
	}
	return texts, lens, oks, nil
}

func cmdDerive(args []string) error {
	fs := flag.NewFlagSet("derive", flag.ExitOnError)
	out := fs.String("o", "crates/pi32v2-isa/extensions/derived.ext",
		"where to write the derived form table")
	samples := fs.Int("samples", 64, "random encodings to verify each form against")
	seed := fs.Int64("seed", 1, "verification seed (fixed by default, so runs are reproducible)")
	hw0spec := fs.String("hw0", "0:65536", "halfword-0 range to derive over")
	verbose := fs.Bool("v", false, "report every form, accepted or rejected")
	dry := fs.Bool("n", false, "derive and report, but write nothing")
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

	lo, hi, _, _, err := gapPlan(*hw0spec, "")
	if err != nil {
		return err
	}
	// Deliberately not the plan's fillers: see [deriveFills].
	fills := deriveFills

	fmt.Printf("==> deriving forms for the instructions the specification is missing\n")
	fmt.Printf("    halfword 0 0x%04x..0x%04x\n", lo, hi-1)
	fmt.Printf("    oracle     %s\n", mc)
	fmt.Printf("    spec       %s\n", shortSHA(toolchain.SpecCommit))
	fmt.Printf("    verify     %d random encodings per form, seed %d\n\n", *samples, *seed)

	start := time.Now()

	// Find the gaps first: the halfword-0 values the oracle decodes and the
	// specification has no form for. Deriving a form for anything else would
	// either duplicate the specification or contradict it, and contradicting
	// it is a separate decision that is not taken silently here.
	cands, err := gapCandidates(mc, pi32d, lo, hi, fills)
	if err != nil {
		return err
	}
	distinct := map[uint16]bool{}
	for _, c := range cands {
		distinct[c.HW0] = true
	}
	fmt.Printf("==> %d halfword-0 values the specification cannot fully decode,\n"+
		"    across %d (halfword 0, filler) probes it fails\n\n", len(distinct), len(cands))

	var logw *os.File
	if *verbose {
		logw = os.Stdout
	}
	o := &mcOracle{run: oracle.NewRunner(mc)}
	res, err := derive.Run(o, cands, *samples, rand.New(rand.NewSource(*seed)), logw)
	if err != nil {
		return fmt.Errorf("derivation: %w", err)
	}

	printDeriveReport(res, o.probes, time.Since(start))

	if *dry {
		fmt.Printf("\n    -n given, nothing written\n")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	n, err := writeExtFile(*out, res, cfg, *samples, *seed)
	if err != nil {
		return err
	}
	fmt.Printf("\n    %d forms written to %s\n", n, *out)
	return nil
}

// gapCandidates returns, for each halfword-0 value the oracle decodes and the
// specification does not, the filler it was observed under and what it
// rendered as.
//
// A filler matters because a 4- or 6-byte instruction's operands live in the
// halfwords after the first, and some of them have to be non-zero for the
// oracle to decode anything at all. The first filler that works is used.
func gapCandidates(mc, pi32d string, lo, hi uint32, fills []uint16) ([]derive.Candidate, error) {
	probes, keys := buildGapProbes(lo, hi, fills)
	vendor, err := oracle.NewRunner(mc).Run(probes)
	if err != nil {
		return nil, fmt.Errorf("llvm-mc oracle: %w", err)
	}
	// --pure-sleigh: the question here is what the *specification* cannot
	// decode. Asking the extended decoder would make this command's own
	// previous output look like specification coverage.
	spec, err := runClassify(pi32d, true, probes)
	if err != nil {
		return nil, fmt.Errorf("pi32d --classify: %w", err)
	}

	// A probe is a candidate when the oracle decodes it and the specification
	// does not. That includes partially-covered opcodes -- ones the
	// specification handles for some halfword-1 values and not others -- which
	// an earlier version of this skipped, on the grounds that a derived form
	// would overlap the specification's own.
	//
	// It no longer needs skipping. The decoder consults derived forms only
	// after every specification candidate has been rejected, so an overlap
	// cannot change a listing the specification already produced; that is
	// checked over the whole halfword-0 space against four fillers by
	// `extensions_never_change_a_specification_decode`. Skipping them left
	// 1490 opcodes uncovered, which is most of what remained.
	//
	// One candidate per (halfword 0, filler): the same opcode can need
	// different forms for different halfword-1 values, which is exactly what
	// partial coverage means.
	type probeKey struct{ hw0, fill uint16 }
	seen := map[probeKey]bool{}
	var cands []derive.Candidate
	for i := range probes {
		k := probeKey{keys[i].hw0, keys[i].fill}
		if seen[k] || spec[i].valid() || !vendor[i].Valid {
			continue
		}
		seen[k] = true
		cands = append(cands, derive.Candidate{
			HW0: k.hw0, Fill: k.fill, Len: vendor[i].Len, Text: vendor[i].Text,
		})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].HW0 < cands[j].HW0 })
	return cands, nil
}

func printDeriveReport(res derive.Result, probes int, elapsed time.Duration) {
	accepted, rejected := 0, 0
	for _, o := range res.Outcomes {
		if o.Accepted() {
			accepted++
		} else {
			rejected++
		}
	}
	// Covered is a union over the candidate opcodes, not a sum of per-form
	// member counts. Summing over-counts: two forms split apart on a bit of
	// halfword 1 cover the same halfword-0 values, and a form narrowed during
	// derivation covers fewer than the cube it came from.
	// Both sides of this ratio count *distinct halfword-0 values*. An earlier
	// version divided by the candidate count, which is one per (halfword 0,
	// filler) pair and so several times larger -- a ratio of opcodes to
	// probes, which means nothing.
	covered := res.Covered()
	total := len(res.CandidateHW0)
	fmt.Printf("==> %d forms attempted in %s, %d oracle probes\n\n",
		len(res.Outcomes), elapsed.Round(time.Millisecond), probes)
	fmt.Printf("    verified         %6d forms, covering %d of %d opcodes (%.1f%%)\n",
		accepted, covered, total, pct(covered, total))
	// Per probe as well as per opcode, because the two can disagree and the
	// opcode figure is the flattering one: a form narrowed to one corner of its
	// cube still counts its opcode as covered while leaving most of the
	// encodings the oracle decodes it under with no form at all.
	cp, tp := res.CoveredProbes(), len(res.Probes)
	fmt.Printf("                     %6s  and %d of %d probes (%.1f%%), in %d pass(es)\n",
		"", cp, tp, pct(cp, tp), res.Passes)
	fmt.Printf("    not derivable    %6d forms\n", rejected)

	if rejected == 0 {
		return
	}
	// Rejections are grouped by reason, because the same cause usually
	// accounts for many forms and the list is otherwise unreadable.
	byReason := map[string]int{}
	example := map[string]derive.Outcome{}
	for _, o := range res.Outcomes {
		if o.Accepted() {
			continue
		}
		r := rejectionClass(o.Rejected)
		byReason[r]++
		if _, ok := example[r]; !ok {
			example[r] = o
		}
	}
	type kv2 struct {
		reason string
		n      int
	}
	var list []kv2
	for r, n := range byReason {
		list = append(list, kv2{r, n})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].n > list[j].n })

	fmt.Printf("\n==> why forms were not derivable\n\n")
	for _, e := range list {
		ex := example[e.reason]
		fmt.Printf("    %5d  %s\n", e.n, e.reason)
		fmt.Printf("           e.g. %dB %-30s  %s\n", ex.Len, ex.Template, ex.Example)
	}
	// A rejection is one attempt that failed, not one instruction left out.
	// When a later pass derives the same instruction from a filler the first
	// attempt did not reach, the rejection stays in the record — the attempt
	// did happen — while the coverage above is complete. Saying so is cheaper
	// than letting a reader conclude these are still missing.
	if cp == tp && tp > 0 {
		fmt.Printf("\n    Every probe is nonetheless covered: each rejection above was an\n")
		fmt.Printf("    attempt from one filler that a later pass derived from another.\n")
	}
}

// rejectionClass collapses a rejection message to its kind, dropping the
// encoding-specific detail so the counts group usefully.
func rejectionClass(msg string) string {
	switch {
	case contains(msg, "is not free"):
		return "a bit the form left free is part of the opcode"
	case contains(msg, "changes the instruction length"):
		return "a free bit changes the instruction's length"
	case contains(msg, "changes the instruction from"):
		return "a free bit changes which instruction it is"
	case contains(msg, "mask is too wide"):
		return "the form covers encodings the oracle rejects"
	case contains(msg, "is a different instruction from"):
		return "two instructions share the cube and single-bit probing cannot split them"
	case contains(msg, "renders as"):
		return "operands are not the sum of their bits' weights"
	case contains(msg, "but the oracle says") && contains(msg, "bytes"):
		return "length disagrees on some covered encodings"
	case contains(msg, "does not decode"):
		return "the base encoding does not decode"
	default:
		return msg
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
