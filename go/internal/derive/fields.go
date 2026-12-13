// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"sort"
	"strings"
)

// Encoding is one six-byte candidate instruction, as three halfwords.
type Encoding [3]uint16

// Bytes returns the little-endian byte form.
func (e Encoding) Bytes() []byte {
	return []byte{
		byte(e[0]), byte(e[0] >> 8),
		byte(e[1]), byte(e[1] >> 8),
		byte(e[2]), byte(e[2] >> 8),
	}
}

// WithBit returns e with bit b of the 48-bit encoding flipped on. Bits 0..15
// are halfword 0, 16..31 halfword 1, 32..47 halfword 2.
func (e Encoding) WithBit(b int) Encoding {
	e[b/16] |= 1 << (b % 16)
	return e
}

// Bit reports bit b of the 48-bit encoding.
func (e Encoding) Bit(b int) bool {
	return e[b/16]&(1<<(b%16)) != 0
}

func (e Encoding) String() string {
	var sb strings.Builder
	for i, by := range e.Bytes() {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", by)
	}
	return sb.String()
}

// Field is one operand's bit layout, as recovered from the oracle.
//
// A field is a set of (bit, weight) pairs rather than a lo..hi range, because
// nothing guarantees the hardware lays an operand out contiguously, and
// pi32v2 demonstrably does not always do so. Weights come straight from the
// measurement: flipping bit b changed this operand's value by Weights[b].
type Field struct {
	// Slot is which operand position this field feeds.
	Slot int
	// Kind mirrors the slot's kind.
	Kind SlotKind
	// Weights maps a bit index of the 48-bit encoding to the amount setting
	// that bit adds to the operand's value. A negative weight is a sign bit.
	Weights map[int]int64
	// Base is the operand's value when every bit in Weights is clear.
	Base int64
	// Packed, when set, replaces the linear model entirely: the operand is
	// decoded by an expanded-immediate rule reading halfword PackedHW.
	// Weights and Base are then unused. See packed.go.
	Packed   PackedRule
	PackedHW int
	// ZeroMeans, when non-zero, is the operand's value when every bit of the
	// field is clear. The weights still apply to every other value, and Base
	// is unused. Shift and rotate counts use this: the field holds 1..2^w and
	// spells 2^w as zero. See zerofull.go.
	ZeroMeans int64
}

// Bits lists the field's bits, low to high.
func (f Field) Bits() []int {
	bits := make([]int, 0, len(f.Weights))
	for b := range f.Weights {
		bits = append(bits, b)
	}
	sort.Ints(bits)
	return bits
}

// Eval computes the operand's value for an encoding.
func (f Field) Eval(e Encoding) int64 {
	if f.Packed != PackedNone {
		return EvalPacked(f.Packed, e[f.PackedHW])
	}
	if f.ZeroMeans != 0 {
		v := int64(0)
		for b, w := range f.Weights {
			if e.Bit(b) {
				v += w
			}
		}
		if v == 0 {
			return f.ZeroMeans
		}
		return v
	}
	v := f.Base
	for b, w := range f.Weights {
		if e.Bit(b) {
			v += w
		}
	}
	return v
}

// Contiguous reports whether the field is a plain scaled integer field — all
// weights positive powers of two times one scale, over consecutive bits —
// and returns that scale. Nothing depends on this being true; it is reported
// so a derived form can say how ordinary it is.
func (f Field) Contiguous() (lo, hi int, scale int64, ok bool) {
	bits := f.Bits()
	if len(bits) == 0 {
		return 0, 0, 0, false
	}
	lo, hi = bits[0], bits[len(bits)-1]
	if hi-lo+1 != len(bits) {
		return lo, hi, 0, false
	}
	scale = f.Weights[lo]
	if scale <= 0 {
		return lo, hi, 0, false
	}
	for i, b := range bits {
		if f.Weights[b] != scale<<i {
			return lo, hi, 0, false
		}
	}
	return lo, hi, scale, true
}

// Signed reports whether the field's top bit carries a negative weight, which
// is how two's-complement sign extension shows up in the measurement.
func (f Field) Signed() bool {
	bits := f.Bits()
	if len(bits) == 0 {
		return false
	}
	return f.Weights[bits[len(bits)-1]] < 0
}

// Oracle is the disassembler being interrogated. Implemented by the llvm-mc
// runner; an interface so the derivation can be tested against a synthetic
// instruction set with known field layouts, which is the only way to check
// the derivation itself rather than just its agreement with llvm-mc.
type Oracle interface {
	// Decode returns the rendered text and byte length at offset 0 of each
	// encoding, or ok=false where nothing decodes.
	Decode(encs []Encoding) (texts []string, lens []int, ok []bool, err error)
}

// Derivation is everything one field-derivation pass learned about a form.
type Derivation struct {
	// Fields are the operand layouts, one per slot that any bit feeds.
	Fields []Field
	// Opcode lists bits that turned out to select the instruction rather than
	// feed an operand: flipping one stopped the encoding decoding, changed its
	// length, or changed which instruction it was.
	Opcode []int
	// Ignored lists bits that changed nothing visible.
	//
	// These are the dangerous ones. A bit can be a genuine don't-care, or it
	// can be a mode bit whose two settings happen to agree at this particular
	// base — a flag choosing between two readings of an immediate agrees
	// perfectly when that immediate is zero, and the base usually has it zero.
	// Single-bit probing cannot tell those apart, so they are reported for the
	// caller to re-examine if the form fails verification.
	Ignored []int
	// Render is the template and the original slot spellings.
	Render Rendering
}

// Derive recovers the operand field layout of one form.
//
// base must be an encoding the oracle decodes. free is the set of bits that
// may vary within the form — the operand bits of halfword 0 plus every bit of
// the halfwords the instruction actually covers. Bits outside free are opcode
// bits and are held fixed.
//
// Each free bit is probed once, from the same base, so the result is a set of
// independent per-bit effects. That is only a complete description if the
// bits really are independent, which is why [Verify] then checks the
// hypothesis against encodings with many bits set at once.
// Opcode bits are returned rather than treated as an error. The first version
// of this errored on them, on the assumption that halfword 0 held the opcode
// and the later halfwords held operands. That is false: a four-byte
// instruction's halfword 1 routinely carries opcode-extension bits, and
// 352 of 566 attempted forms were rejected for it. The caller narrows the
// form's mask to fix those bits and the form then covers the subset that
// shares them.
func Derive(o Oracle, base Encoding, free []int) (Derivation, error) {
	probes := make([]Encoding, 0, len(free)+1)
	probes = append(probes, base)
	for _, b := range free {
		if base.Bit(b) {
			// Already set in the base, so flipping it on says nothing. Probe
			// with it cleared instead and negate the observed delta.
			e := base
			e[b/16] &^= 1 << (b % 16)
			probes = append(probes, e)
		} else {
			probes = append(probes, base.WithBit(b))
		}
	}

	texts, lens, ok, err := o.Decode(probes)
	if err != nil {
		return Derivation{}, err
	}
	if !ok[0] {
		return Derivation{}, fmt.Errorf("base encoding %s does not decode", base)
	}
	ref := Parse(texts[0])
	refLen := lens[0]
	var opcodeBits, ignored []int

	// One field per slot, accumulating weights.
	fields := make([]Field, len(ref.Slots))
	for i, s := range ref.Slots {
		fields[i] = Field{Slot: i, Kind: s.Kind, Weights: map[int]int64{}, Base: s.Num}
	}

	for i, b := range free {
		p := i + 1
		// Three ways a bit turns out not to be an operand bit: flipping it
		// stops the encoding decoding, changes the instruction's length, or
		// changes which instruction it is. All three mean the same thing —
		// the bit is part of the opcode and the form must fix it.
		if !ok[p] || lens[p] != refLen {
			opcodeBits = append(opcodeBits, b)
			continue
		}
		got := Parse(texts[p])
		if !ref.SameForm(got) {
			opcodeBits = append(opcodeBits, b)
			continue
		}

		// Whichever slots moved, this bit feeds. Usually exactly one, but an
		// encoding can render the same field twice (a register pair naming
		// both halves), so all of them are recorded.
		sign := int64(1)
		if base.Bit(b) {
			sign = -1 // probed by clearing, so the delta runs the other way
		}
		changed := false
		for j := range ref.Slots {
			if d := got.Slots[j].Num - ref.Slots[j].Num; d != 0 {
				fields[j].Weights[b] = sign * d
				changed = true
			}
		}
		if !changed {
			// A free bit that changes nothing visible. It is not attributed to
			// any field, but it is recorded: see Derivation.Ignored for why
			// this is the category to be suspicious of.
			ignored = append(ignored, b)
			continue
		}
	}

	// The base must be stated with the probed bits cleared, since Eval adds a
	// weight for every set bit.
	for i := range fields {
		for b, w := range fields[i].Weights {
			if base.Bit(b) {
				fields[i].Base -= w
			}
		}
	}

	// Drop slots no bit feeds: they are constants in the template, not
	// operands, and carrying them as empty fields would invite Eval to
	// return a base that happens to be right only for this encoding.
	var out []Field
	for _, f := range fields {
		if len(f.Weights) > 0 {
			out = append(out, f)
		}
	}
	return Derivation{Fields: out, Opcode: opcodeBits, Ignored: ignored, Render: ref}, nil
}

// Narrow fixes the given bits at their value in base, shrinking the form to
// the encodings that share them.
func (f *Form) Narrow(bits []int, base Encoding) {
	for _, b := range bits {
		hw, bit := b/16, uint(b%16)
		f.Mask[hw] |= 1 << bit
		if base.Bit(b) {
			f.Value[hw] |= 1 << bit
		} else {
			f.Value[hw] &^= 1 << bit
		}
	}
}

// Form is a derived instruction form: which encodings it covers, how long it
// is, how it renders, and the evidence for all of that.
type Form struct {
	// Mask and Value select the form: it covers every encoding where
	// e[i]&Mask[i] == Value[i].
	Mask, Value Encoding
	// Len is the instruction length in bytes.
	Len int
	// Render is the template and the original slot spellings.
	Render Rendering
	// Fields are the operand layouts.
	Fields []Field
	// Example is an encoding the form covers, with what the oracle said.
	Example     Encoding
	ExampleText string
	// Checked and Matched record the verification: how many random covered
	// encodings were compared against the oracle, and how many agreed.
	Checked, Matched int
	// Constants are slots in the template that no field feeds, kept so the
	// template can be rendered. Indexed by slot.
	Constants map[int]int64
}

// Covers reports whether an encoding falls under this form.
func (f *Form) Covers(e Encoding) bool {
	for i := 0; i < 3; i++ {
		if e[i]&f.Mask[i] != f.Value[i] {
			return false
		}
	}
	return true
}

// Text renders the form for one of its encodings.
func (f *Form) Text(e Encoding) string {
	vals := make([]int64, len(f.Render.Slots))
	for i := range vals {
		if c, isConst := f.Constants[i]; isConst {
			vals[i] = c
			continue
		}
		for _, fl := range f.Fields {
			if fl.Slot == i {
				vals[i] = fl.Eval(e)
				break
			}
		}
	}
	return f.Render.Render(vals)
}

// Specificity is how constrained the form is, as a bit count. Matches the
// generator's definition so derived and specification forms can be ordered
// against each other: a more constrained form wins, which is SLEIGH's own
// rule.
func (f *Form) Specificity() int {
	n := 0
	for i := 0; i < 3; i++ {
		n += popcount(f.Mask[i])
	}
	return n
}

func popcount(v uint16) int {
	n := 0
	for v != 0 {
		v &= v - 1
		n++
	}
	return n
}
