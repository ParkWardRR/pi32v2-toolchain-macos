// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"testing"
)

// A single pass of derivation produces at most one form per (rendering, cube),
// derived from one filler the oracle was seen to decode that cube under. That
// is not enough whenever the same rendering is reachable from two disjoint
// values of a selector field: derivation narrows the form onto whichever cube
// of the selector the first filler happened to land in, and the other is left
// with no form at all.
//
// The real instance is the vendor's vector compare. A four-bit condition in
// halfword 1 selects the operator, and the six values it has no name for all
// print `??`, in two disjoint groups — 4..7 and 14..15. Deriving from condition
// 15 fixes the two bits that separate {6,7,14,15} from the named operators
// around them, and conditions 4 and 5 then match nothing.
//
// The fake below is that shape, reduced to what matters: one opcode, a two-bit
// register operand, and a condition field whose unnamed values form two
// separate cubes.
func isaSplitCondition(e Encoding) (string, int, bool) {
	if e[0] != 0xe538 {
		return "", 0, false
	}
	rd := (e[1] >> 12) & 0x3
	op := ""
	switch e[1] & 0xf {
	case 0:
		op = "=="
	case 1:
		op = "!="
	case 2:
		op = ">="
	case 3:
		op = "<"
	case 8:
		op = ">"
	case 9:
		op = "<="
	case 10, 11, 12, 13:
		op = "s<"
	default: // 4, 5, 6, 7, 14, 15 -- two disjoint cubes, one rendering
		op = "??"
	}
	return fmt.Sprintf("r%d = all(r%d %s r%d) (v)", rd, rd, op, rd), 4, true
}

// everyCondition is one candidate per condition value, as the gap scan would
// hand them over: the same opcode, once per filler the specification fails.
func everyCondition(t *testing.T, o Oracle) []Candidate {
	t.Helper()
	var cands []Candidate
	for c := uint16(0); c <= 0xf; c++ {
		text, length, ok := isaSplitCondition(Encoding{0xe538, c, 0})
		if !ok {
			t.Fatalf("fake oracle rejects condition %d", c)
		}
		cands = append(cands, Candidate{HW0: 0xe538, Fill: c, Len: length, Text: text})
	}
	return cands
}

// The regression this file exists for: every probe handed to Run must come back
// covered, not merely every opcode. The opcode figure cannot see this failure —
// the `??` form covers halfword 0 either way — which is exactly why the probe
// figure is reported alongside it.
func TestEveryProbeIsCoveredNotJustEveryOpcode(t *testing.T) {
	o := &fakeOracle{isa: isaSplitCondition}
	cands := everyCondition(t, o)

	res, err := Run(o, cands, 64, rand.New(rand.NewSource(1)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, out := range res.Outcomes {
		if !out.Accepted() {
			t.Errorf("form rejected: %s: %s", out.Template, out.Rejected)
		}
	}
	if got, want := res.Covered(), len(res.CandidateHW0); got != want {
		t.Errorf("covered %d of %d opcodes", got, want)
	}
	if got, want := res.CoveredProbes(), len(res.Probes); got != want {
		t.Fatalf("covered %d of %d probes; the narrowed form left its own "+
			"probes behind and no later pass picked them up", got, want)
	}
	if res.Passes < 2 {
		t.Errorf("Passes = %d, want at least 2: the disjoint condition cubes "+
			"cannot both be derived in one pass", res.Passes)
	}
}

// Coverage has to be read per probe, not per opcode, or the shortfall above is
// invisible. This pins the distinction directly, without going through Run.
func TestCoveredProbesSeesWhatCoveredCannot(t *testing.T) {
	// A form for condition 14..15 only, as deriving from filler 15 yields.
	narrow := &Form{
		Mask:  Encoding{0xffff, 0x000e, 0x0000},
		Value: Encoding{0xe538, 0x000e, 0x0000},
		Len:   4,
	}
	res := Result{
		Outcomes: []Outcome{{Form: narrow}},
		Probes: []Candidate{
			{HW0: 0xe538, Fill: 0x000f, Len: 4}, // inside the form
			{HW0: 0xe538, Fill: 0x0004, Len: 4}, // the cube it left behind
			{HW0: 0xe538, Fill: 0x0005, Len: 4},
		},
		CandidateHW0: []uint16{0xe538},
	}
	if got := res.Covered(); got != 1 {
		t.Errorf("Covered() = %d, want 1: the opcode does have a form", got)
	}
	if got := res.CoveredProbes(); got != 1 {
		t.Errorf("CoveredProbes() = %d, want 1 of 3", got)
	}

	// And those two are what a second pass must be given.
	left := uncoveredProbes(res.Probes, res.Accepted())
	if len(left) != 2 {
		t.Fatalf("uncoveredProbes returned %d, want 2", len(left))
	}
	for _, c := range left {
		if c.Fill != 0x0004 && c.Fill != 0x0005 {
			t.Errorf("unexpected leftover filler %#04x", c.Fill)
		}
	}
}

// A probe whose opcode has no form at all is a different situation: the
// instruction could not be derived, and re-deriving it from another filler
// would reject it again for the same reason. Those are left out, so a
// pass that can only fail is not run.
func TestUncoveredProbesExcludesOpcodesWithNoFormAtAll(t *testing.T) {
	forms := []*Form{{
		Mask:  Encoding{0xffff, 0x0000, 0x0000},
		Value: Encoding{0xe538, 0x0000, 0x0000},
		Len:   4,
	}}
	probes := []Candidate{
		{HW0: 0xea10, Fill: 0xaaaa, Len: 4}, // no form covers this opcode
		{HW0: 0xe538, Fill: 0x0004, Len: 4}, // covered
	}
	left := uncoveredProbes(probes, forms)
	if len(left) != 0 {
		t.Fatalf("uncoveredProbes returned %d, want 0: %+v", len(left), left)
	}
}

// Length is part of covering a probe. A six-byte form whose mask happens to
// match a four-byte encoding's first two halfwords does not decode it, and
// counting it as coverage would hide a real gap.
func TestProbeCoverageDistinguishesLengths(t *testing.T) {
	six := &Form{
		Mask:  Encoding{0xffff, 0x0000, 0x0000},
		Value: Encoding{0xe538, 0x0000, 0x0000},
		Len:   6,
	}
	res := Result{
		Outcomes:     []Outcome{{Form: six}},
		Probes:       []Candidate{{HW0: 0xe538, Fill: 0x1234, Len: 4}},
		CandidateHW0: []uint16{0xe538},
	}
	if got := res.CoveredProbes(); got != 0 {
		t.Errorf("CoveredProbes() = %d, want 0: a 6B form does not cover a 4B probe", got)
	}
}
