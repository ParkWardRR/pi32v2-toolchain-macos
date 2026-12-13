// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// isaShiftCount is the real pattern at halfword 0 = 0xe419: a 4-bit count in
// halfword 1 bits 0..3 holding 1..16, with 16 spelled as zero, and a register
// in bits 4..7.
func isaShiftCount(e Encoding) (string, int, bool) {
	if e[0] != 0xe419 {
		return "", 0, false
	}
	n := int64(e[1] & 0xf)
	if n == 0 {
		n = 16
	}
	return fmt.Sprintf("r0 = r%d << %d (v)", (e[1]>>4)&0xf, n), 4, true
}

func TestRunRecoversACountFieldWhoseZeroMeansItsWidth(t *testing.T) {
	o := &fakeOracle{isa: isaShiftCount}
	cands := []Candidate{{HW0: 0xe419, Fill: 0, Len: 4, Text: "r0 = r0 << 16 (v)"}}

	res, err := Run(o, cands, 128, rand.New(rand.NewSource(5)), nil)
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
		if out.Accepted() && !out.ZeroMeans {
			t.Error("the form was accepted without the count-field fallback, so the " +
				"linear model claimed a field it cannot represent")
		}
	}

	// Exhaustive over the whole of halfword 1: the count and the register are
	// only eight bits between them, so there is no reason to sample.
	f := forms[0]
	for hw1 := 0; hw1 < 1<<8; hw1++ {
		e := Encoding{0xe419, uint16(hw1), 0}
		want, _, _ := isaShiftCount(e)
		if !f.Covers(e) {
			t.Fatalf("%s is not covered", e)
		}
		if got := f.Text(e); got != want {
			t.Fatalf("%s: got %q, want %q", e, got, want)
		}
	}
}

// The correction is arithmetic, so it can be checked directly: every weight
// derived from a zero base is short by exactly the derived base.
func TestTheCountFieldCorrectionRecoversPlainPowersOfTwo(t *testing.T) {
	// What a 4-bit count field looks like after probing from a zero base,
	// where the oracle reported 16: each delta is value(bit) - 16.
	derived := Field{
		Slot: 2, Kind: SlotNum, Base: 16,
		Weights: map[int]int64{16: 1 - 16, 17: 2 - 16, 18: 4 - 16, 19: 8 - 16},
	}
	got, full, ok := correctZeroMeansFull(derived)
	if !ok {
		t.Fatal("the pattern was not recognised")
	}
	if full != 16 {
		t.Errorf("zero means %d, want 16", full)
	}
	for i, want := range []int64{1, 2, 4, 8} {
		if got.Weights[16+i] != want {
			t.Errorf("bit %d weight = %d, want %d", 16+i, got.Weights[16+i], want)
		}
	}
	if got.Eval(Encoding{0, 0, 0}) != 16 {
		t.Error("an all-clear field did not evaluate to its full width")
	}
	if got.Eval(Encoding{0, 0x000f, 0}) != 15 {
		t.Error("a full field did not evaluate to 15")
	}

	// The other pattern: derived from a base where the field was already
	// non-zero, so the weights are right and only the all-clear case is not.
	// This is the shape of an ordinary unsigned immediate, and is accepted
	// here only because nothing reaches this function until the plain reading
	// has already failed verification.
	fromNonZero := Field{
		Slot: 2, Kind: SlotNum, Base: 0,
		Weights: map[int]int64{16: 1, 17: 2, 18: 4, 19: 8, 20: 16},
	}
	got2, full2, ok2 := correctZeroMeansFull(fromNonZero)
	if !ok2 || full2 != 32 {
		t.Fatalf("a non-zero-base count field was not recognised (full=%d ok=%v)", full2, ok2)
	}
	if got2.Eval(Encoding{0, 0x0000, 0}) != 32 {
		t.Error("an all-clear field did not evaluate to 32")
	}
	if got2.Eval(Encoding{0, 0x0011, 0}) != 17 {
		t.Errorf("got %d, want 17", got2.Eval(Encoding{0, 0x0011, 0}))
	}

	// A non-contiguous field is fine — the real `<>=` count is split across
	// halfword 1 bits 0..3 and 8..9 — as long as the weights come out as the
	// powers of two.
	split := Field{
		Slot: 2, Kind: SlotNum, Base: 64,
		Weights: map[int]int64{
			16: 1 - 64, 17: 2 - 64, 18: 4 - 64, 19: 8 - 64, 24: 16 - 64, 25: 32 - 64,
		},
	}
	if _, full, ok := correctZeroMeansFull(split); !ok || full != 64 {
		t.Errorf("a split 6-bit count field was not recognised (full=%d ok=%v)", full, ok)
	}
}

func TestTheCountFieldCorrectionRefusesWhatDoesNotFit(t *testing.T) {
	cases := []struct {
		name string
		f    Field
	}{
		{"a register", Field{Kind: SlotReg, Base: 16,
			Weights: map[int]int64{16: -15, 17: -14, 18: -12, 19: -8}}},
		{"a base that is not a power of two", Field{Kind: SlotNum, Base: 20,
			Weights: map[int]int64{16: -19, 17: -18, 18: -16, 19: -12}}},
		{"a base that is the wrong power of two for the width", Field{Kind: SlotNum, Base: 32,
			Weights: map[int]int64{16: -31, 17: -30, 18: -28, 19: -24}}},
		{"an ordinary signed immediate", Field{Kind: SlotNum, Base: 0,
			Weights: map[int]int64{16: 1, 17: 2, 18: 4, 19: -8}}},
		{"a zero base with scaled weights", Field{Kind: SlotNum, Base: 0,
			Weights: map[int]int64{16: 2, 17: 4, 18: 8, 19: 16}}},
		{"a base that is neither zero nor the full width", Field{Kind: SlotNum, Base: 7,
			Weights: map[int]int64{16: 1, 17: 2, 18: 4, 19: 8}}},
		{"a scaled field", Field{Kind: SlotNum, Base: 16,
			Weights: map[int]int64{16: 2 - 16, 17: 4 - 16, 18: 8 - 16, 19: 16 - 16}}},
		{"a single bit", Field{Kind: SlotNum, Base: 2,
			Weights: map[int]int64{16: -1}}},
		{"an already-packed field", Field{Kind: SlotNum, Base: 16, Packed: Packed12,
			Weights: map[int]int64{16: -15, 17: -14, 18: -12, 19: -8}}},
	}
	for _, c := range cases {
		if _, _, ok := correctZeroMeansFull(c.f); ok {
			t.Errorf("%s was accepted as a count field", c.name)
		}
	}
}

// The gate must still bite. An ISA that is non-linear in some *other* way must
// not be waved through just because the count-field correction is available.
func TestAWrongCountFieldIsStillRejected(t *testing.T) {
	bent := func(e Encoding) (string, int, bool) {
		if e[0] != 0xe419 {
			return "", 0, false
		}
		n := int64(e[1] & 0xf)
		if n == 0 {
			n = 16
		} else if n > 8 {
			n = 100 - n // nothing any rule here describes
		}
		return fmt.Sprintf("r0 = r%d << %d (v)", (e[1]>>4)&0xf, n), 4, true
	}
	o := &fakeOracle{isa: bent}
	cands := []Candidate{{HW0: 0xe419, Fill: 0, Len: 4, Text: "r0 = r0 << 16 (v)"}}
	res, err := Run(o, cands, 256, rand.New(rand.NewSource(13)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if forms := res.Accepted(); len(forms) != 0 {
		t.Errorf("accepted %d forms for an ISA no rule describes", len(forms))
	}
}

// The case random sampling is worst at: a count field whose zero means its
// full width, reached from a base where the count is neither zero nor made of
// bits the probe can read cleanly in isolation.
//
// This is the real bug at halfword 0 = 0xe86c, the read-modify-write block's
// rotate form. Its three siblings -- `<<=`, `>>=` and `>>>=` -- all came out
// with the count field correctly modelled; `<<<=` came out as a plain linear
// field, identical in every weight, and so rendered a count of zero as `0`
// where the vendor says `32`. Nothing distinguished them but which encodings
// the sampler happened to draw: the field is five bits, so one encoding in 32
// exposes the defect and 64 random draws miss it about an eighth of the time.
//
// The layout is the real one, which is part of the point -- the count is split
// across halfword 0 bit 0 and halfword 1 bits 8..11, so no single probe sees
// the whole field.
func isaRotateCount32(e Encoding) (string, int, bool) {
	if e[0]&0xfffe != 0xe86c {
		return "", 0, false
	}
	op := map[uint16]string{0: "<<=", 1: "<<<=", 2: ">>=", 3: ">>>="}[e[1]&3]
	n := int64((e[0]&1)<<4 | (e[1]>>8)&0xf)
	if n == 0 {
		n = 32
	}
	disp := sext(int64((e[1]>>2)&0x3f), 6) * 4
	return fmt.Sprintf("[r%d+%d] %s %d", (e[1]>>12)&0xf, disp, op, n), 4, true
}

func TestACountFieldIsNotAcceptedAsLinearJustBecauseSamplingMissedItsZero(t *testing.T) {
	o := &fakeOracle{isa: isaRotateCount32}
	// Both halves of the cube, as the real gap scan supplies them: the count's
	// top bit is halfword 0 bit 0, so a cube holding only one of the two
	// opcodes cannot see the whole field and would mis-measure its width.
	var cands []Candidate
	for _, hw0 := range []uint16{0xe86c, 0xe86d} {
		text, _, ok := isaRotateCount32(Encoding{hw0, 0x5555, 0})
		if !ok {
			t.Fatalf("fake oracle rejects the base %#04x", hw0)
		}
		cands = append(cands, Candidate{HW0: hw0, Fill: 0x5555, Len: 4, Text: text})
	}

	res, err := Run(o, cands, 64, rand.New(rand.NewSource(1)), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	forms := res.Accepted()
	if len(forms) == 0 {
		var why []string
		for _, out := range res.Outcomes {
			why = append(why, out.Rejected)
		}
		t.Fatalf("no form accepted:\n  %s", strings.Join(why, "\n  "))
	}

	// The point of the test: whatever is accepted must render the zero
	// encoding the way the vendor does. A linear field would say 0.
	zero := Encoding{0xe86c, 0x0001, 0}
	want, _, ok := isaRotateCount32(zero)
	if !ok {
		t.Fatal("fake oracle rejects its own zero case")
	}
	var covering *Form
	for _, f := range forms {
		if f.Covers(zero) {
			covering = f
			break
		}
	}
	if covering == nil {
		t.Fatalf("no accepted form covers %s", zero)
	}
	if got := covering.Text(zero); got != want {
		t.Errorf("count zero renders as %q, want %q", got, want)
	}
	if covering.Checked <= 64 {
		t.Errorf("Checked = %d: boundary encodings were not added on top of the "+
			"64 random samples", covering.Checked)
	}
}
