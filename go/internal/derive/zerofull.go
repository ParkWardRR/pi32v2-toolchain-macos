// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
)

// Shift and rotate counts are the second way an operand fails to be the sum of
// its bits' weights. The field holds a count of 1..2^w and spells 2^w as zero,
// which makes sense for the hardware — a shift by nothing is not worth an
// encoding, and a shift by the full width is — and makes nonsense of
// single-bit probing, because the base has the field at zero and zero is the
// one value that is special.
//
// Measured at halfword 0 = 0xe419, varying the low four bits of halfword 1:
//
//	0 -> << 16    1 -> << 1    2 -> << 2    15 -> << 15
//
// Three forms in the ISA use it, at widths 4, 5 and 6, and the width always
// matches the field: zero means 16, 32 and 64 respectively.
//
// Recovering it needs no extra probing, only arithmetic. Probing bit b from a
// base where the field is zero measures
//
//	delta(b) = value(b) - 2^w
//
// and value(b), with only bit b set, is that bit's true weight. So every
// derived weight is short by exactly the derived base, and adding the base
// back recovers the field. The result is then checked: the corrected weights
// must be precisely the powers of two from 1 to 2^(w-1), which a wrong guess
// will not satisfy, and the form still has to verify against the oracle.

// TryZeroMeansFull retries a form whose linear derivation failed, reading one
// numeric operand as a count field whose zero means its full width.
//
// Returns nil and a reason when no field fits the pattern or no corrected form
// reproduces the oracle.
func TryZeroMeansFull(o Oracle, proto *Form, samples int, rng *rand.Rand) (*Form, string) {
	var reasons []string
	for i, fl := range proto.Fields {
		corrected, full, ok := correctZeroMeansFull(fl)
		if !ok {
			continue
		}
		f := &Form{
			Mask:        proto.Mask,
			Value:       proto.Value,
			Len:         proto.Len,
			Render:      proto.Render,
			Example:     proto.Example,
			ExampleText: proto.ExampleText,
			Constants:   proto.Constants,
		}
		f.Fields = make([]Field, len(proto.Fields))
		copy(f.Fields, proto.Fields)
		f.Fields[i] = corrected

		if _, err := Verify(o, f, samples, rng); err != nil {
			reasons = append(reasons,
				fmt.Sprintf("as a count field whose zero means %d: %v", full, err))
			continue
		}
		return f, ""
	}
	if len(reasons) == 0 {
		return nil, "no operand looks like a count field whose zero means its full width"
	}
	return nil, reasons[0]
}

// correctZeroMeansFull rewrites a field as a count field, if it fits the
// pattern. Which pattern depends on what the field held in the base.
//
// From a base where the field is zero, every measured delta is short by the
// base, as described above: add it back.
//
// From a base where the field is some non-zero k, the measurement is already
// right. Setting a clear bit b moves the operand from k to k + 2^b, so the
// delta *is* that bit's weight, and the stated base works out to zero. The
// hypothesis is then wrong for exactly one encoding — the all-clear field,
// which reads as 2^w and not as 0 — and that is why verification rejected it.
// The correction is to say so.
//
// Either way the check is strict: the corrected weights must be precisely the
// powers of two from 1 to 2^(w-1), one per bit. A field that is signed, or
// scaled, or genuinely has a non-zero value at zero fails.
//
// The second pattern is the shape of an ordinary unsigned immediate, which
// this would read as a count field if asked. It is only ever asked after the
// plain reading has already failed verification, and the corrected reading has
// to pass it, so an ordinary immediate can neither arrive here nor survive.
func correctZeroMeansFull(f Field) (Field, int64, bool) {
	if f.Kind != SlotNum || f.Packed != PackedNone || len(f.Weights) < 2 {
		return Field{}, 0, false
	}
	w := len(f.Weights)
	full := int64(1) << w
	// The amount to add back: the base for a zero-base derivation, nothing for
	// a non-zero one.
	var fixup int64
	switch f.Base {
	case full:
		fixup = full
	case 0:
		fixup = 0
	default:
		return Field{}, 0, false
	}

	want := map[int64]bool{}
	for i := 0; i < w; i++ {
		want[1<<i] = true
	}
	out := Field{Slot: f.Slot, Kind: f.Kind, Weights: make(map[int]int64, w), ZeroMeans: full}
	for b, delta := range f.Weights {
		v := delta + fixup
		if !want[v] {
			return Field{}, 0, false
		}
		delete(want, v)
		out.Weights[b] = v
	}
	if len(want) != 0 {
		return Field{}, 0, false
	}
	return out, full, true
}
