// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// The derivation is checked against a synthetic instruction set whose field
// layouts are known here, in this file. Testing it only against llvm-mc would
// confirm that the two agree without ever showing that the recovered layout
// is the real one — and the whole point is to recover layouts nobody has
// written down. A synthetic oracle has an answer key.
//
// The fakes below deliberately include the awkward cases: a scaled
// displacement, a sign-extended immediate, a field split across
// non-contiguous bits, a bit that is genuinely ignored, and an operand that
// appears twice in one rendering.

// fakeISA renders an encoding, or reports that it does not decode.
type fakeISA func(Encoding) (text string, length int, ok bool)

type fakeOracle struct {
	isa   fakeISA
	calls int
}

func (f *fakeOracle) Decode(encs []Encoding) ([]string, []int, []bool, error) {
	f.calls++
	texts := make([]string, len(encs))
	lens := make([]int, len(encs))
	oks := make([]bool, len(encs))
	for i, e := range encs {
		texts[i], lens[i], oks[i] = f.isa(e)
	}
	return texts, lens, oks, nil
}

func sext(v int64, bits uint) int64 {
	shift := 64 - bits
	return (v << shift) >> shift
}

// A four-byte instruction: a register from halfword 0, a sign-extended
// 12-bit immediate and a 4-bit register from halfword 1.
func isaSignedImm(e Encoding) (string, int, bool) {
	if e[0]&0xfff0 != 0x4520 {
		return "", 0, false
	}
	rd := e[0] & 0xf
	imm := sext(int64(e[1]&0x0fff), 12)
	rs := (e[1] >> 12) & 0xf
	return fmt.Sprintf("r%d = r%d + %d", rd, rs, imm), 4, true
}

func TestDerivesASignedImmediateAndTwoRegisters(t *testing.T) {
	o := &fakeOracle{isa: isaSignedImm}
	form := &Form{
		Mask:  Encoding{0xfff0, 0x0000, 0x0000},
		Value: Encoding{0x4520, 0x0000, 0x0000},
		Len:   4,
	}
	d, err := Derive(o, Encoding{0x4520, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	if ref.Template != "{0} = {1} + {2}" {
		t.Fatalf("template = %q", ref.Template)
	}
	if len(fields) != 3 {
		t.Fatalf("got %d fields, want 3", len(fields))
	}

	byslot := map[int]Field{}
	for _, f := range fields {
		byslot[f.Slot] = f
	}
	// Slot 0: rd, halfword 0 bits 0..3.
	if lo, hi, scale, ok := byslot[0].Contiguous(); !ok || lo != 0 || hi != 3 || scale != 1 {
		t.Errorf("rd = bits %d..%d scale %d contiguous=%v, want 0..3 scale 1", lo, hi, scale, ok)
	}
	// Slot 1: rs, halfword 1 bits 12..15, i.e. 28..31 of the encoding.
	if lo, hi, scale, ok := byslot[1].Contiguous(); !ok || lo != 28 || hi != 31 || scale != 1 {
		t.Errorf("rs = bits %d..%d scale %d contiguous=%v, want 28..31 scale 1", lo, hi, scale, ok)
	}
	// Slot 2: the immediate, halfword 1 bits 0..11, signed.
	imm := byslot[2]
	if !imm.Signed() {
		t.Errorf("immediate not recognised as signed: weights %v", imm.Weights)
	}
	if got := imm.Weights[16+11]; got != -2048 {
		t.Errorf("immediate top bit weight = %d, want -2048", got)
	}

	// And the whole thing must then survive verification, which is what says
	// the per-bit weights compose.
	form.Render, form.Fields = ref, fields
	form.Constants = map[int]int64{}
	if _, err := Verify(o, form, 200, rand.New(rand.NewSource(1))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Checked exceeds the 200 asked for: verification adds the boundary
	// encodings on top of the random draws. What matters is that none failed.
	if form.Matched != form.Checked || form.Checked < 200 {
		t.Errorf("matched %d of %d", form.Matched, form.Checked)
	}
}

// A displacement scaled by 2 and relative to the instruction's own address,
// which is the 0xff__ branch family's real shape.
func isaScaledBranch(e Encoding) (string, int, bool) {
	if e[0]&0xffff != 0xff0c {
		return "", 0, false
	}
	rs := (e[1] >> 12) & 0xf
	imm := sext(int64(e[1]&0x0fff), 12)
	disp := sext(int64(e[2]), 16) * 2
	return fmt.Sprintf("ifs (r%d > %d) goto %d", rs, imm, disp), 6, true
}

func TestDerivesAScaledDisplacement(t *testing.T) {
	o := &fakeOracle{isa: isaScaledBranch}
	form := &Form{Mask: Encoding{0xffff, 0, 0}, Value: Encoding{0xff0c, 0, 0}, Len: 6}
	d, err := Derive(o, Encoding{0xff0c, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	var disp Field
	for _, f := range fields {
		if f.Slot == 2 {
			disp = f
		}
	}
	lo, hi, scale, ok := disp.Contiguous()
	if ok {
		t.Fatalf("a sign-extended field should not read as a plain scaled field: %d..%d scale %d",
			lo, hi, scale)
	}
	// The low bit must weigh 2, which is the scaling, and the top bit must be
	// negative, which is the sign.
	if got := disp.Weights[32]; got != 2 {
		t.Errorf("displacement low bit weight = %d, want 2", got)
	}
	if !disp.Signed() {
		t.Errorf("displacement not recognised as signed: weights %v", disp.Weights)
	}

	form.Render, form.Fields, form.Constants = ref, fields, map[int]int64{}
	if _, err := Verify(o, form, 200, rand.New(rand.NewSource(2))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// A field split across non-contiguous bits. Deriving from weights handles
// this for free; deriving by assuming a lo..hi range would get it wrong, and
// this is why Field carries weights rather than a range.
func isaSplitField(e Encoding) (string, int, bool) {
	// The opcode is bits 4..11 only, which is what leaves bits 12..15 free to
	// carry the immediate's high nibble. An earlier version of this fake
	// required bits 8..15 to equal 0x77 *and* used 12..15 as the immediate,
	// which cannot both be true.
	if e[0]&0x0ff0 != 0x0770 {
		return "", 0, false
	}
	// Low nibble of the immediate in bits 0..3, high nibble in bits 12..15.
	imm := int64(e[0]&0x000f) | int64((e[0]&0xf000)>>12)<<4
	return fmt.Sprintf("x = %d", imm), 2, true
}

func TestDerivesANonContiguousField(t *testing.T) {
	o := &fakeOracle{isa: isaSplitField}
	form := &Form{Mask: Encoding{0x0ff0, 0, 0}, Value: Encoding{0x0770, 0, 0}, Len: 2}

	d, err := Derive(o, Encoding{0x0770, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	if len(fields) != 1 {
		t.Fatalf("got %d fields, want 1", len(fields))
	}
	f := fields[0]
	if _, _, _, ok := f.Contiguous(); ok {
		t.Error("a split field should not report as contiguous")
	}
	if f.Weights[0] != 1 || f.Weights[12] != 16 {
		t.Errorf("weights = %v, want bit 0 -> 1 and bit 12 -> 16", f.Weights)
	}

	form.Render, form.Fields, form.Constants = ref, fields, map[int]int64{}
	if _, err := Verify(o, form, 300, rand.New(rand.NewSource(3))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	_ = ref
}

// A bit the decoder ignores must be attributed to no field, and must not stop
// the form verifying.
func isaIgnoredBit(e Encoding) (string, int, bool) {
	if e[0]&0xfff0 != 0x3330 {
		return "", 0, false
	}
	// Bit 3 is ignored entirely.
	return fmt.Sprintf("y = %d", e[0]&0x7), 2, true
}

func TestIgnoredBitsAreNotAttributedToAField(t *testing.T) {
	o := &fakeOracle{isa: isaIgnoredBit}
	form := &Form{Mask: Encoding{0xfff0, 0, 0}, Value: Encoding{0x3330, 0, 0}, Len: 2}
	d, err := Derive(o, Encoding{0x3330, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	if len(fields) != 1 {
		t.Fatalf("got %d fields, want 1", len(fields))
	}
	if _, found := fields[0].Weights[3]; found {
		t.Errorf("the ignored bit was attributed to a field: %v", fields[0].Weights)
	}

	form.Render, form.Fields, form.Constants = ref, fields, map[int]int64{}
	if _, err := Verify(o, form, 200, rand.New(rand.NewSource(4))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// One field rendered in two places, as a register pair naming both halves.
func isaRepeatedOperand(e Encoding) (string, int, bool) {
	if e[0]&0xfff0 != 0x9990 {
		return "", 0, false
	}
	n := e[0] & 0xf
	return fmt.Sprintf("r%d_r%d = acc", n+1, n), 2, true
}

func TestDerivesAFieldRenderedTwice(t *testing.T) {
	o := &fakeOracle{isa: isaRepeatedOperand}
	form := &Form{Mask: Encoding{0xfff0, 0, 0}, Value: Encoding{0x9990, 0, 0}, Len: 2}
	d, err := Derive(o, Encoding{0x9990, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	if len(fields) != 2 {
		t.Fatalf("got %d fields, want 2 — the same bits feed both slots", len(fields))
	}
	form.Render, form.Fields, form.Constants = ref, fields, map[int]int64{}
	if _, err := Verify(o, form, 200, rand.New(rand.NewSource(5))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// The central safety property: a hypothesis that is right bit by bit but
// wrong in combination must be rejected. Here the immediate is not the sum of
// its bits — the top bit multiplies the rest — so single-bit probing sees a
// plausible linear field that does not hold when several bits are set.
func isaNonLinear(e Encoding) (string, int, bool) {
	if e[0]&0xffff != 0xabcd {
		return "", 0, false
	}
	v := int64(e[1] & 0x7fff)
	if e[1]&0x8000 != 0 {
		v *= 3
	}
	return fmt.Sprintf("z = %d", v), 4, true
}

func TestVerifyRejectsAFormThatIsOnlyRightOneBitAtATime(t *testing.T) {
	o := &fakeOracle{isa: isaNonLinear}
	form := &Form{Mask: Encoding{0xffff, 0, 0}, Value: Encoding{0xabcd, 0, 0}, Len: 4}
	d, err := Derive(o, Encoding{0xabcd, 0, 0}, form.FreeBits())
	fields, ref := d.Fields, d.Render
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	form.Render, form.Fields, form.Constants = ref, fields, map[int]int64{}

	_, err = Verify(o, form, 200, rand.New(rand.NewSource(6)))
	if err == nil {
		t.Fatal("a non-linear field verified, so Verify is not actually checking composition")
	}
	if !strings.Contains(err.Error(), "oracle says") {
		t.Errorf("error should quote the disagreement: %v", err)
	}
}

// A mask wider than the real opcode must be detected and narrowed, not
// papered over: left alone it would make the form match encodings that are
// something else entirely.
func TestDeriveReportsBitsThatBelongToTheOpcode(t *testing.T) {
	o := &fakeOracle{isa: isaSignedImm} // requires halfword 0 == 0x452_
	// Claim every bit is free. Bits 0..3 really are (they select rd); bits
	// 4..15 are the opcode and must come back as such.
	form := &Form{Mask: Encoding{0x0000, 0, 0}, Value: Encoding{0x0000, 0, 0}, Len: 4}
	base := Encoding{0x4520, 0, 0}
	d, err := Derive(o, base, form.FreeBits())
	fields, opcodeBits := d.Fields, d.Opcode
	if err != nil {
		t.Fatalf("DeriveFields: %v", err)
	}
	if len(opcodeBits) == 0 {
		t.Fatal("no opcode bits reported for a mask that leaves the opcode free")
	}
	// Every bit of halfword 0 above the low nibble must come back as opcode.
	for b := 4; b < 16; b++ {
		found := false
		for _, ob := range opcodeBits {
			if ob == b {
				found = true
			}
		}
		if !found {
			t.Errorf("bit %d belongs to the opcode but was not reported", b)
		}
	}

	// Narrowing must then produce a form that verifies.
	form.Narrow(opcodeBits, base)
	if form.Mask[0] != 0xfff0 || form.Value[0] != 0x4520 {
		t.Fatalf("after narrowing, mask=%#04x value=%#04x; want 0xfff0/0x4520",
			form.Mask[0], form.Value[0])
	}
	form.Fields = fields
	d2, err := Derive(o, base, form.FreeBits())
	ref := d2.Render
	if err != nil {
		t.Fatalf("re-derivation after narrowing: %v", err)
	}
	form.Render, form.Constants = ref, map[int]int64{}
	if _, err := Verify(o, form, 100, rand.New(rand.NewSource(9))); err != nil {
		t.Fatalf("Verify after narrowing: %v", err)
	}
}

// Register-list syntax prints literal braces, which must survive a parse and
// render round trip without being mistaken for an operand placeholder.
func TestLiteralBracesSurviveRoundTrip(t *testing.T) {
	for _, text := range []string{
		"[--sp] = {rets} (c)",
		"[--r0] = {}",
		"{r0} = [sp++]",
		"x = {0} literal",
	} {
		r := Parse(text)
		vals := make([]int64, len(r.Slots))
		for i, s := range r.Slots {
			vals[i] = s.Num
		}
		if got := r.Render(vals); got != text {
			t.Errorf("round trip of %q gave %q (template %q)", text, got, r.Template)
		}
	}
}

// Two register lists differing only in their registers must still be one
// form, and one with a literal `{0}` must not swallow an operand.
func TestBraceTemplatesStayDistinct(t *testing.T) {
	a := Parse("[--r0] = {}")
	b := Parse("[--r5] = {}")
	if !a.SameForm(b) {
		t.Errorf("same form read differently: %q vs %q", a.Template, b.Template)
	}
	if c := Parse("[--r0] = {rets}"); a.SameForm(c) {
		t.Errorf("different register lists read as one form: %q vs %q", a.Template, c.Template)
	}
}

func TestVerifyRejectsAFormCoveringUndecodableEncodings(t *testing.T) {
	o := &fakeOracle{isa: isaScaledBranch} // only 0xff0c decodes
	form := &Form{Mask: Encoding{0xfff0, 0, 0}, Value: Encoding{0xff00, 0, 0}, Len: 6,
		Render: Rendering{Template: "x"}, Constants: map[int]int64{}}
	_, err := Verify(o, form, 50, rand.New(rand.NewSource(7)))
	if err == nil {
		t.Fatal("a form covering undecodable encodings verified")
	}
	if !strings.Contains(err.Error(), "mask is too wide") {
		t.Errorf("unhelpful error: %v", err)
	}
}

// Sample must not randomise halfwords the instruction does not reach: those
// bytes are the *next* instruction, and randomising them makes the oracle
// decode something else there.
func TestSampleLeavesUnreachedHalfwordsZero(t *testing.T) {
	rng := rand.New(rand.NewSource(8))
	f := &Form{Mask: Encoding{0xff00, 0, 0}, Value: Encoding{0x1200, 0, 0}, Len: 2}
	for i := 0; i < 50; i++ {
		e := f.Sample(rng)
		if e[1] != 0 || e[2] != 0 {
			t.Fatalf("2-byte form sampled %s, want halfwords 1 and 2 zero", e)
		}
		if e[0]&0xff00 != 0x1200 {
			t.Fatalf("sample %s does not satisfy the form", e)
		}
	}
	f4 := &Form{Mask: Encoding{0xffff, 0, 0}, Value: Encoding{0x3456, 0, 0}, Len: 4}
	sawNonZero := false
	for i := 0; i < 50; i++ {
		e := f4.Sample(rng)
		if e[2] != 0 {
			t.Fatalf("4-byte form sampled %s, want halfword 2 zero", e)
		}
		if e[1] != 0 {
			sawNonZero = true
		}
	}
	if !sawNonZero {
		t.Error("a 4-byte form never sampled a non-zero halfword 1")
	}
}

func TestParseAndRenderRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		text     string
		template string
		nslots   int
	}{
		{"r0 = r1 + r0", "{0} = {1} + {2}", 3},
		{"ifs (r12 > -1249) goto -27074", "ifs ({0} > {1}) goto {2}", 3},
		{"or [r0+0x10], #0x0", "or [{0}+{1}], #{2}", 3},
		{"nop", "nop", 0},
		{"r0 = [sp+128]", "{0} = [sp+{1}]", 2},
	} {
		r := Parse(tc.text)
		if r.Template != tc.template {
			t.Errorf("Parse(%q).Template = %q, want %q", tc.text, r.Template, tc.template)
		}
		if len(r.Slots) != tc.nslots {
			t.Errorf("Parse(%q) got %d slots, want %d", tc.text, len(r.Slots), tc.nslots)
		}
		// Rendering the parsed values back must reproduce the input exactly,
		// including each operand's original spelling.
		vals := make([]int64, len(r.Slots))
		for i, s := range r.Slots {
			vals[i] = s.Num
		}
		if got := r.Render(vals); got != tc.text {
			t.Errorf("round trip of %q gave %q", tc.text, got)
		}
	}
}

func TestSameFormDistinguishesSlotKinds(t *testing.T) {
	// `r0 = r1 + r0` and `r0 = r1 + 5` share no form: the third operand is a
	// register in one and an immediate in the other.
	a := Parse("r0 = r1 + r0")
	b := Parse("r0 = r1 + 5")
	if a.SameForm(b) {
		t.Error("a register and an immediate in the same position read as one form")
	}
	if !a.SameForm(Parse("r9 = r4 + r2")) {
		t.Error("two encodings of one form read as different forms")
	}
}

func TestFieldEvalMatchesItsWeights(t *testing.T) {
	f := Field{Weights: map[int]int64{0: 1, 1: 2, 2: 4, 3: -8}, Base: 0}
	if got := f.Eval(Encoding{0b0111, 0, 0}); got != 7 {
		t.Errorf("Eval = %d, want 7", got)
	}
	if got := f.Eval(Encoding{0b1000, 0, 0}); got != -8 {
		t.Errorf("Eval = %d, want -8", got)
	}
	if !f.Signed() {
		t.Error("a negative top weight should read as signed")
	}
}
