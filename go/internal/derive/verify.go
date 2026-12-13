// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
)

// Verify checks a derived form against the oracle on encodings it was not
// derived from, and reports the first disagreement.
//
// This is the step that makes the rest trustworthy. [DeriveFields] probes one
// bit at a time from a single base, so its output describes each bit's
// effect *in isolation*. That is only a complete description of the form if
// the bits are independent — if the operands really are the sum of their
// bits' weights, with no carries between fields, no bit that means one thing
// when another is set, and no field that the opcode reinterprets. None of
// that is guaranteed, and the ISA has no documentation to promise it.
//
// So n random encodings covered by the form are rendered from the hypothesis
// and compared against what the oracle actually says. Many bits are set at
// once, which is exactly the case single-bit probing cannot see. A form that
// does not reproduce the oracle's text on every one of them is rejected: the
// derivation was wrong, and a wrong form is worse than a missing one because
// it decodes confidently.
// On failure the offending encoding is returned alongside the error. It is the
// most informative place to look next: it is a counterexample to the current
// hypothesis, so re-probing from there, rather than from the base, is what
// exposes a bit whose effect is invisible when the operands are all zero.
func Verify(o Oracle, f *Form, n int, rng *rand.Rand) (Encoding, error) {
	if n <= 0 {
		return Encoding{}, fmt.Errorf("verification needs at least one sample, got %d", n)
	}
	encs := make([]Encoding, 0, n)
	for i := 0; i < n; i++ {
		encs = append(encs, f.Sample(rng))
	}

	texts, lens, ok, err := o.Decode(encs)
	if err != nil {
		return Encoding{}, err
	}

	f.Checked, f.Matched = 0, 0
	for i, e := range encs {
		f.Checked++
		if !ok[i] {
			return e, fmt.Errorf("the form covers %s but the oracle rejects it, so the mask is too wide", e)
		}
		if lens[i] != f.Len {
			return e, fmt.Errorf("the form says %s is %d bytes but the oracle says %d",
				e, f.Len, lens[i])
		}
		want := texts[i]
		got := f.Text(e)
		if got != want {
			// Two different failures wear the same clothes here, and telling
			// them apart is the difference between a usable diagnosis and a
			// misleading one. If the two renderings have the same shape, the
			// operand model is wrong. If they do not, this encoding is a
			// different instruction altogether, and the form's mask covers
			// encodings belonging to something else -- which no amount of
			// fixing the operand model will repair.
			if !Parse(got).SameForm(Parse(want)) {
				return e, fmt.Errorf(
					"%s is a different instruction from the one the form describes: "+
						"the form renders it as %q but the oracle says %q", e, got, want)
			}
			return e, fmt.Errorf("%s renders as %q but the oracle says %q", e, got, want)
		}
		f.Matched++
	}
	return Encoding{}, nil
}

// Sample returns a random encoding covered by the form: the fixed bits as the
// form requires, and every other bit random.
//
// Halfwords the instruction does not reach are left zero. A 2-byte
// instruction's halfwords 1 and 2 are the *next* instructions, so randomising
// them would make the oracle decode something else there and say nothing
// about this form.
func (f *Form) Sample(rng *rand.Rand) Encoding {
	var e Encoding
	halfwords := (f.Len + 1) / 2
	for i := 0; i < 3; i++ {
		if i >= halfwords {
			e[i] = 0
			continue
		}
		e[i] = (uint16(rng.Intn(1<<16)) &^ f.Mask[i]) | f.Value[i]
	}
	return e
}

// FreeBits lists the bits a form leaves unconstrained within the halfwords it
// covers — the ones an operand field could be built from.
func (f *Form) FreeBits() []int {
	var bits []int
	halfwords := (f.Len + 1) / 2
	for hw := 0; hw < halfwords; hw++ {
		for b := 0; b < 16; b++ {
			if f.Mask[hw]&(1<<b) == 0 {
				bits = append(bits, hw*16+b)
			}
		}
	}
	return bits
}
