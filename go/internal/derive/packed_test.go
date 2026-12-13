// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// The first tests here are the ones that matter: EvalPacked is a rule read off
// someone else's hardware, and the specification's own version of it is
// demonstrably wrong in two places, so "it matches the spec" would be the
// wrong check. These are real observations taken from the vendor assembler
// through the checked probe path, at halfword 0 = 0xef80.
func TestExpandedImmediateMatchesTheProbedValues(t *testing.T) {
	cases := []struct {
		hw1  uint16
		want int64
	}{
		{0x0000, 0x0},
		{0x0001, 0x1},
		{0x0010, 0x10},
		{0x0046, 0x46},
		// The four replication selectors, with 0xAB as the byte. This is the
		// progression the specification gets wrong: it gives selector 1 the
		// value belonging to selector 2, and has no selector 2 at all.
		{0x00ab, 0xAB},
		{0x01ab, 0xAB00AB},
		{0x02ab, 0xAB00AB00},
		{0x03ab, 0xABABABAB},
		// Selector 1 with a zero byte replicates nothing, which is why a
		// single-bit probe of bit 8 sees no change at all — the observation
		// that first showed the immediate was not linear.
		{0x0100, 0x0},
		// The shifted forms.
		{0x0800, 0x800000},
		{0x9a0f, 0x8F000},
		// Selector 1 again, with a byte that has a letter digit. This is the
		// encoding that exposed the specification's error: the spec's rule
		// renders it 0xCF00CF00, the hardware 0xCF00CF.
		{0x21cf, 0xCF00CF},
	}

	for _, c := range cases {
		if got := EvalPacked(Packed12, c.hw1); got != c.want {
			t.Errorf("hw1=%#06x: got %#X, want %#X", c.hw1, got, c.want)
		}
	}
}

func TestTheExpandedImmediateIsTotal(t *testing.T) {
	// Every one of the 4096 values decodes. The specification has a hole at
	// selector 2; the hardware does not, and a form built on the assumption
	// that it did would needlessly refuse a sixteenth of the encoding space.
	seen := map[int64]bool{}
	for hw1 := 0; hw1 < 1<<PackedWidth; hw1++ {
		seen[EvalPacked(Packed12, uint16(hw1))] = true
	}
	// A sanity floor rather than an exact count: the value sets of the
	// different selectors overlap, so the total is below 4096, but a rule that
	// collapsed everything to a handful of values would be badly wrong.
	if len(seen) < 1000 {
		t.Errorf("only %d distinct values over 4096 encodings", len(seen))
	}
	if !seen[0xAB00AB00] {
		t.Error("the selector the specification omits produced nothing")
	}
}

func TestNotPackedIsThePackedValueComplemented(t *testing.T) {
	for hw1 := 0; hw1 < 1<<16; hw1 += 7 {
		p := EvalPacked(Packed12, uint16(hw1))
		n := EvalPacked(NotPacked12, uint16(hw1))
		if uint32(n) != ^uint32(p) {
			t.Fatalf("hw1=%#06x: notpacked %#X is not the complement of %#X", hw1, n, p)
		}
	}
}

// packedAnswerKey states the rule independently of EvalPacked — as a table of
// bit positions rather than as arithmetic — so the end-to-end test below is
// checking the derivation against a second statement of the rule and not
// against the implementation it is meant to recover.
func packedAnswerKey(hw1 uint16) uint32 {
	b := uint32(hw1 & 0xff)
	if hw1&0x0c00 == 0 {
		// Which bytes of the result carry the byte, per selector.
		bytes := map[uint16][]uint{0: {0}, 1: {0, 2}, 2: {1, 3}, 3: {0, 1, 2, 3}}
		var res uint32
		for _, pos := range bytes[(hw1>>8)&3] {
			res |= b << (8 * pos)
		}
		return res
	}
	// 0x80 | the low seven bits, landing with its top bit at bit 31, 23 or 15
	// according to bits 10..11, then shifted down by bits 7..9.
	top := map[uint16]uint{1: 31, 2: 23, 3: 15}[(hw1>>10)&3]
	v := uint32(0x80|(hw1&0x7f)) << (top - 7)
	return v >> ((hw1 >> 7) & 7)
}

func TestTheTwoStatementsOfTheRuleAgree(t *testing.T) {
	for hw1 := 0; hw1 < 1<<16; hw1++ {
		want := packedAnswerKey(uint16(hw1))
		if got := uint32(EvalPacked(Packed12, uint16(hw1))); got != want {
			t.Fatalf("hw1=%#06x: EvalPacked says %#X, the bit-position table says %#X",
				hw1, got, want)
		}
	}
}

// isaPackedImm mirrors the real instruction at halfword 0 = 0xef80:
// `[rN+0] &= imm`, with the register in halfword 1's top nibble and the
// immediate expanded from the low twelve bits.
func isaPackedImm(e Encoding) (string, int, bool) {
	if e[0] != 0xef80 {
		return "", 0, false
	}
	return fmt.Sprintf("[r%d+0] &= 0x%X", (e[1]>>12)&0xf, packedAnswerKey(e[1])), 4, true
}

func TestRunRecoversAnExpandedImmediateTheLinearModelCannot(t *testing.T) {
	o := &fakeOracle{isa: isaPackedImm}
	cands := []Candidate{{HW0: 0xef80, Fill: 0, Len: 4, Text: "[r0+0] &= 0x0"}}

	res, err := Run(o, cands, 64, rand.New(rand.NewSource(7)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	forms := res.Accepted()
	if len(forms) != 1 {
		var why []string
		for _, out := range res.Outcomes {
			why = append(why, out.Rejected)
		}
		t.Fatalf("got %d forms, want 1:\n  %s", len(forms), strings.Join(why, "\n  "))
	}
	for _, out := range res.Outcomes {
		if out.Accepted() && !out.Packed {
			t.Error("the form was accepted without the expanded-immediate fallback, so " +
				"the linear model claimed an immediate it cannot represent")
		}
	}

	// The form must cover the whole twelve-bit field and render every value of
	// it exactly as the answer key says — including selector 2, which the
	// specification cannot decode at all.
	f := forms[0]
	for hw1 := 0; hw1 < 1<<PackedWidth; hw1++ {
		e := Encoding{0xef80, uint16(hw1) | 0x3000, 0}
		if !f.Covers(e) {
			t.Fatalf("%s is not covered by the derived form", e)
		}
		want := fmt.Sprintf("[r3+0] &= 0x%X", packedAnswerKey(e[1]))
		if got := f.Text(e); got != want {
			t.Fatalf("%s: got %q, want %q", e, got, want)
		}
	}
}

func TestTheFallbackIsRefusedWhenTheShapeDoesNotFit(t *testing.T) {
	rng := rand.New(rand.NewSource(1))

	// A two-byte instruction never reaches halfword 1, so there is nothing for
	// an expanded immediate to read and the fallback must say so rather than
	// inventing one.
	if f, why := TryPacked(nil, &Form{Len: 2}, 8, rng); f != nil {
		t.Errorf("got a form for a 2-byte instruction, want none (%s)", why)
	}

	// An immediate that draws bits from halfword 0 as well is not this rule's
	// twelve-bit field, whatever else it might be.
	proto := &Form{
		Len:    4,
		Fields: []Field{{Slot: 0, Kind: SlotNum, Weights: map[int]int64{1: 1, 16: 2}}},
	}
	f, why := TryPacked(nil, proto, 8, rng)
	if f != nil {
		t.Error("got a form for a field spanning both halfwords, want none")
	}
	if why == "" {
		t.Error("no reason given for the refusal")
	}

	// A register over those bits is not an expanded immediate either.
	proto = &Form{
		Len:    4,
		Fields: []Field{{Slot: 0, Kind: SlotReg, Weights: map[int]int64{16: 1, 17: 2}}},
	}
	if f, _ := TryPacked(nil, proto, 8, rng); f != nil {
		t.Error("got a form for a register field, want none")
	}
}

// A wrong rule must be rejected, not accepted because it is non-linear and the
// linear model failed. The fallback is only worth having if it still gates.
func TestAWrongExpandedImmediateIsStillRejected(t *testing.T) {
	// An ISA that uses the *specification's* mistaken selector-1 value. The
	// derivation must not accept it as packed12, because packed12 is not what
	// it does.
	bent := func(e Encoding) (string, int, bool) {
		if e[0] != 0xef80 {
			return "", 0, false
		}
		b := uint32(e[1] & 0xff)
		res := packedAnswerKey(e[1])
		if e[1]&0x0f00 == 0x0100 {
			res = b<<24 | b<<8 // what pi32v2.slaspec says, and the hardware does not
		}
		return fmt.Sprintf("[r%d+0] &= 0x%X", (e[1]>>12)&0xf, res), 4, true
	}
	o := &fakeOracle{isa: bent}
	cands := []Candidate{{HW0: 0xef80, Fill: 0, Len: 4, Text: "[r0+0] &= 0x0"}}
	res, err := Run(o, cands, 256, rand.New(rand.NewSource(11)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if forms := res.Accepted(); len(forms) != 0 {
		t.Errorf("accepted %d forms for an ISA that does not match the rule", len(forms))
	}
}

// Pinning the hex spelling, because getting it wrong is invisible: a form
// rendering 0x1ee000 against an oracle saying 0x1EE000 is the same number and
// looks like a derivation failure. Measured over all 65536 halfword-0 values
// against four fillers, the vendor assembler printed 2124 hex literals with a
// letter digit, every one uppercase, and never a 0X prefix.
func TestHexImmediatesAreSpelledTheWayTheOracleSpellsThem(t *testing.T) {
	s := Slot{Kind: SlotNum, Text: "0x0"}
	for _, c := range []struct {
		v    int64
		want string
	}{
		{0x0, "0x0"},
		{0x46, "0x46"},
		{0x8f000, "0x8F000"},
		{0x1ee000, "0x1EE000"},
		{0xcabfffff, "0xCABFFFFF"},
		{-0x5, "-0x5"},
		{-0x1b, "-0x1B"},
	} {
		if got := s.spell(c.v); got != c.want {
			t.Errorf("spell(%#x) = %q, want %q", c.v, got, c.want)
		}
	}
	if got := (Slot{Kind: SlotNum, Text: "-1249"}).spell(-1249); got != "-1249" {
		t.Errorf("decimal slot spelled as %q", got)
	}
	// And the spelling has to round-trip: what spell writes, Parse must read
	// back as the same number, or a derived form cannot be checked at all.
	for _, v := range []int64{0, 0x46, 0x8f000, 0xcabfffff} {
		txt := s.spell(v)
		got, err := strconv.ParseInt(strings.TrimPrefix(txt, "0x"), 16, 64)
		if err != nil || got != v {
			t.Errorf("%q did not round-trip to %#x (%v)", txt, v, err)
		}
	}
}

// A packed field has no weights, so the reporting helpers must not claim it is
// an ordinary contiguous field — the .ext writer uses them to choose how to
// spell a field, and a packed field spelled as a bit range would be silently
// wrong.
func TestAPackedFieldDoesNotPassItselfOffAsContiguous(t *testing.T) {
	f := Field{Slot: 0, Kind: SlotNum, Packed: Packed12, PackedHW: 1}
	if _, _, _, ok := f.Contiguous(); ok {
		t.Error("a packed field reported itself as contiguous")
	}
	if f.Signed() {
		t.Error("a packed field reported itself as signed")
	}
	if len(f.Bits()) != 0 {
		t.Errorf("a packed field reported %d bits", len(f.Bits()))
	}
	if f.Eval(Encoding{0, 0x0800, 0}) != 0x800000 {
		t.Error("Eval did not dispatch to the packed rule")
	}
}

// A mode bit that is invisible from the base is the subtlest failure the
// derivation can hit: a flag choosing between two readings of an immediate
// leaves no trace at all when that immediate is zero, and the base has it
// zero. Single-bit probing calls the bit a don't-care, the form then claims
// both instructions, and only verification notices.
//
// Here halfword 0 bit 6 doubles the immediate. At the base both readings give
// zero, so the bit must be recovered by re-probing from the encoding where
// verification failed.
func isaHiddenMode(e Encoding) (string, int, bool) {
	if e[0]&0xffbf != 0x7700 {
		return "", 0, false
	}
	imm := int64(e[1] & 0x0fff)
	if e[0]&0x40 != 0 {
		imm *= 2
	}
	return fmt.Sprintf("r%d = %d", (e[1]>>12)&0xf, imm), 4, true
}

func TestAModeBitInvisibleAtTheBaseIsStillFound(t *testing.T) {
	o := &fakeOracle{isa: isaHiddenMode}
	cands := []Candidate{
		{HW0: 0x7700, Fill: 0, Len: 4, Text: "r0 = 0"},
		{HW0: 0x7740, Fill: 0, Len: 4, Text: "r0 = 0"},
	}
	res, err := Run(o, cands, 64, rand.New(rand.NewSource(3)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	forms := res.Accepted()
	if len(forms) != 2 {
		var why []string
		for _, out := range res.Outcomes {
			why = append(why, fmt.Sprintf("[%s] %s", out.Template, out.Rejected))
		}
		t.Fatalf("got %d forms, want 2 (one per mode):\n  %s", len(forms), strings.Join(why, "\n  "))
	}
	if n := res.Covered(); n != 2 {
		t.Errorf("covered %d of 2 candidate opcodes", n)
	}
	// Both readings must now render correctly, including at values where they
	// differ — which is every non-zero one.
	for _, hw0 := range []uint16{0x7700, 0x7740} {
		for _, hw1 := range []uint16{0x0001, 0x0abc, 0x3fff, 0xf7ff} {
			e := Encoding{hw0, hw1, 0}
			want, _, _ := isaHiddenMode(e)
			found := false
			for _, f := range forms {
				if !f.Covers(e) {
					continue
				}
				found = true
				if got := f.Text(e); got != want {
					t.Errorf("%s: got %q, want %q", e, got, want)
				}
			}
			if !found {
				t.Errorf("%s is covered by no form", e)
			}
		}
	}
}

// Coverage has to be a union. Splitting a form on a bit of halfword 1 leaves
// both halves covering every halfword-0 value of the original, so summing
// member counts double-counts — which is how a run once reported covering
// 101.2% of its own candidates.
func TestCoverageCountsEachOpcodeOnce(t *testing.T) {
	// Two forms that split halfword 1 between them but cover the same four
	// halfword-0 values.
	a := &Form{Mask: Encoding{0xfffc, 0x0040, 0}, Value: Encoding{0x1230, 0x0000, 0}, Len: 4}
	b := &Form{Mask: Encoding{0xfffc, 0x0040, 0}, Value: Encoding{0x1230, 0x0040, 0}, Len: 4}
	res := Result{
		CandidateHW0: []uint16{0x1230, 0x1231, 0x1232, 0x1233},
		Candidates:   4,
		Outcomes: []Outcome{
			{Form: a, Members: members(a)},
			{Form: b, Members: members(b)},
		},
	}
	if sum := res.Outcomes[0].Members + res.Outcomes[1].Members; sum != 8 {
		t.Fatalf("test setup: member counts sum to %d, expected the double-count of 8", sum)
	}
	if got := res.Covered(); got != 4 {
		t.Errorf("Covered() = %d, want 4", got)
	}

	// And a form reaching beyond the candidate set must not inflate the count.
	wide := &Form{Mask: Encoding{0xff00, 0, 0}, Value: Encoding{0x1200, 0, 0}, Len: 4}
	res.Outcomes = append(res.Outcomes, Outcome{Form: wide, Members: members(wide)})
	if got := res.Covered(); got != 4 {
		t.Errorf("Covered() = %d after adding a wider form, want 4", got)
	}
}
