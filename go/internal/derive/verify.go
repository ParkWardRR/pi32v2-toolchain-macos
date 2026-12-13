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
	// Random draws first, then the boundary encodings. Random sampling is good
	// at finding bits that interact and bad at finding a field's extremes: a
	// six-bit count is zero in one encoding of 64, so 64 random samples miss
	// that case about a third of the time. The non-linear operand models live
	// at exactly those extremes — a count field spells its full width as zero —
	// so a form whose only defect is there would verify on luck. See
	// [Form.Boundaries].
	encs := make([]Encoding, 0, n+2*len(f.Fields))
	for i := 0; i < n; i++ {
		encs = append(encs, f.Sample(rng))
	}
	// Everything from here on is a boundary encoding, and the two kinds are
	// held to different standards. A random sample is a fair draw from what
	// the form claims to cover, so the oracle rejecting one means the mask
	// reaches past the instruction. A boundary is a deliberately chosen corner,
	// and plenty of sound forms have a corner the hardware does not accept --
	// a displacement field at all-ones, say. Condemning the mask for that would
	// throw away correct forms, so a rejected boundary is skipped instead. What
	// it is here to test is the *rendering*, on the encodings random draws reach
	// least often.
	firstBoundary := len(encs)
	encs = append(encs, f.Boundaries()...)

	texts, lens, ok, err := o.Decode(encs)
	if err != nil {
		return Encoding{}, err
	}

	f.Checked, f.Matched = 0, 0
	for i, e := range encs {
		if !ok[i] && i >= firstBoundary {
			continue
		}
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

// Boundaries returns encodings that drive each of the form's fields to its
// extremes: all its bits clear, and all of them set, with every other field
// left at the base value.
//
// These are the encodings random sampling is worst at reaching and the operand
// models care most about. A count field holding 1..2^w spells 2^w as zero, so
// the linear model is wrong for precisely one value of it — and a form checked
// only on random draws can match 64 of 64 and still render `0x0` where the
// vendor says `32`. Driving one field at a time keeps the counterexample
// legible: if the all-clear encoding of field 2 fails, the fault is field 2's
// model, not a combination of three fields at once.
func (f *Form) Boundaries() []Encoding {
	base := Encoding{f.Value[0], f.Value[1], f.Value[2]}
	halfwords := (f.Len + 1) / 2
	for i := halfwords; i < 3; i++ {
		base[i] = 0
	}
	out := make([]Encoding, 0, 2*len(f.Fields))
	for _, fl := range f.Fields {
		set := base
		for _, b := range fl.Bits() {
			if b/16 >= halfwords {
				continue
			}
			set[b/16] |= 1 << (b % 16)
		}
		// The cleared case is the base itself, which derivation already used,
		// so it only adds information when some other field is non-zero there.
		// It is cheap and it is the case that matters, so include it anyway.
		out = append(out, base, set)
	}
	return out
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
