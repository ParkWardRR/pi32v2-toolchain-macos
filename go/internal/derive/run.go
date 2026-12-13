// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"io"
	"math/rand"
	"sort"
)

// Candidate is one halfword-0 value the oracle decodes, as observed with some
// reference filler in the remaining halfwords.
type Candidate struct {
	HW0  uint16
	Fill uint16
	Len  int
	Text string
}

// Outcome records what happened to one attempted form, accepted or not.
type Outcome struct {
	Form *Form
	// Members is how many halfword-0 values the form covers.
	Members int
	// Rejected is why the form was not accepted, or "" if it was.
	Rejected string
	// Template is kept even for rejections, since the reason is usually only
	// legible next to the instruction it concerns.
	Template string
	// OpcodeBits is how many bits the form had to fix because they turned out
	// to select the instruction rather than feed an operand.
	OpcodeBits int
	Len        int
	Example    Encoding
	// Packed records that the form only verified once an operand was modelled
	// as an expanded immediate rather than a linear field.
	Packed bool
	// ZeroMeans records that the form only verified once an operand was read
	// as a count field whose zero means its full width.
	ZeroMeans bool
	// RegList records that an operand is a register bitmap, which lets one
	// form stand in for the 65536 the linear model would have needed.
	RegList bool
	// Split is how many times the enclosing cube had to be divided before this
	// form could be described at all.
	Split int
}

// Accepted reports whether the form survived derivation and verification.
func (o Outcome) Accepted() bool { return o.Rejected == "" }

// Result is everything one derivation run produced.
type Result struct {
	Outcomes []Outcome
	// Candidates is how many probes went in: one per (halfword 0, filler)
	// pair the specification fails, so an opcode that fails for several
	// fillers is counted several times. For a count of distinct opcodes use
	// len([Result.CandidateHW0]) — mixing the two is how a coverage figure
	// ends up divided by the wrong denominator.
	Candidates int
	// CandidateHW0 is which ones, deduplicated, so coverage can be measured
	// against the set that was actually asked about.
	CandidateHW0 []uint16
	// Probes is every candidate as given, kept so coverage can be measured per
	// probe as well as per opcode. The two differ: a form narrowed during
	// derivation can cover an opcode without covering every filler the oracle
	// decodes it under. See [Result.CoveredProbes].
	Probes []Candidate
	// Passes is how many derivation rounds it took. More than one means some
	// form was narrowed enough to leave its own probes uncovered, and those
	// probes were re-derived from a base inside the part that was left out.
	Passes int
}

// Accepted returns only the forms that verified.
func (r Result) Accepted() []*Form {
	var out []*Form
	for _, o := range r.Outcomes {
		if o.Accepted() {
			out = append(out, o.Form)
		}
	}
	return out
}

// Covered counts the candidate halfword-0 values the accepted forms account
// for.
//
// A union, not a sum of member counts. [CoverCubes] is allowed to return
// overlapping cubes, and a form narrowed during derivation covers fewer values
// than the cube it came from, so summing would both double-count and
// over-count. Only values that were actually candidates are counted, since a
// form whose mask reaches further than the candidate set says nothing about
// coverage of it.
func (r Result) Covered() int {
	if len(r.CandidateHW0) == 0 {
		return 0
	}
	n := 0
	for _, hw0 := range r.CandidateHW0 {
		for _, o := range r.Outcomes {
			if o.Accepted() && hw0&o.Form.Mask[0] == o.Form.Value[0] {
				n++
				break
			}
		}
	}
	return n
}

// encoding is the probe a candidate stands for: its halfword 0, with the
// filler it was observed under in whichever halfwords its length reaches.
func (c Candidate) encoding() Encoding {
	e := Encoding{c.HW0, 0, 0}
	if c.Len > 2 {
		e[1] = c.Fill
	}
	if c.Len > 4 {
		e[2] = c.Fill
	}
	return e
}

// CoveredProbes counts the (halfword 0, filler) probes the accepted forms
// account for.
//
// The stricter of the two coverage figures. [Result.Covered] asks whether an
// opcode has any form at all; this asks whether the specific encoding the
// oracle was observed to decode would be decoded. A form narrowed to one
// corner of its cube passes the first and fails the second, which is the
// shortfall this is here to make visible.
func (r Result) CoveredProbes() int {
	forms := r.Accepted()
	n := 0
	for _, c := range r.Probes {
		e := c.encoding()
		for _, f := range forms {
			if f.Len == c.Len && f.Covers(e) {
				n++
				break
			}
		}
	}
	return n
}

// uncoveredProbes returns the candidates no accepted form decodes, restricted
// to opcodes that do have some form.
//
// The restriction is what separates "this form was narrowed and left part of
// its own probe set behind" from "this instruction cannot be derived at all".
// Only the first is worth another pass: the second would re-derive the same
// cube from a different filler and reject it again for the same reason.
func uncoveredProbes(cands []Candidate, forms []*Form) []Candidate {
	var out []Candidate
	for _, c := range cands {
		e := c.encoding()
		covered, opcodeKnown := false, false
		for _, f := range forms {
			if f.Len != c.Len {
				continue
			}
			if c.HW0&f.Mask[0] == f.Value[0] {
				opcodeKnown = true
				if f.Covers(e) {
					covered = true
					break
				}
			}
		}
		if !covered && opcodeKnown {
			out = append(out, c)
		}
	}
	return out
}

// maxPasses bounds the re-derivation of uncovered probes. Each pass can only
// run on probes left over by the last, so the set shrinks monotonically and the
// loop terminates on its own; the bound is here so that a form which somehow
// never covers its own base cannot spin.
const maxPasses = 4

// Run derives forms for a set of candidate opcodes.
//
// Candidates are grouped by how they render, each group is decomposed into
// complete hypercubes over halfword 0 (see [CoverCubes]), and each cube is
// then put through field derivation and verification. samples is how many
// random encodings each form is checked on.
//
// Nothing here is permitted to fail softly. A group that cannot be derived,
// or that derives but does not verify, is recorded as a rejection with its
// reason and contributes no form. The run as a whole only fails on an oracle
// error, because an unexplainable instruction is an expected outcome and a
// broken oracle is not.
func Run(o Oracle, cands []Candidate, samples int, rng *rand.Rand, log io.Writer) (Result, error) {
	res := Result{Candidates: len(cands), Probes: cands}
	{
		seen := map[uint16]bool{}
		for _, c := range cands {
			if !seen[c.HW0] {
				seen[c.HW0] = true
				res.CandidateHW0 = append(res.CandidateHW0, c.HW0)
			}
		}
		sort.Slice(res.CandidateHW0, func(i, j int) bool {
			return res.CandidateHW0[i] < res.CandidateHW0[j]
		})
	}

	// Derivation is iterated, not single-shot. One pass derives at most one
	// form per (rendering, cube), from one filler the oracle was seen to decode
	// that cube under. When derivation then narrows the form — because some of
	// the filler's bits turned out to select the instruction rather than feed an
	// operand — the other fillers that render the same way but fall outside the
	// narrowed form are left with no form at all.
	//
	// That is not a rare corner. The vendor prints `??` for several disjoint
	// values of a condition field, so `all(a ?? b)` is reachable from two
	// separate cubes of it; whichever filler is tried first yields a form
	// covering only its own cube. Re-deriving from a probe the accepted forms
	// miss is what picks up the rest.
	pending := cands
	attempted := map[attemptKey]bool{}
	for res.Passes = 1; res.Passes <= maxPasses; res.Passes++ {
		n := len(res.Outcomes)
		derivePass(o, pending, samples, rng, log, attempted, &res)
		if len(res.Outcomes) == n {
			break
		}
		pending = uncoveredProbes(pending, res.Accepted())
		if len(pending) == 0 {
			break
		}
		if log != nil {
			fmt.Fprintf(log, "  ---- %d probes still uncovered, re-deriving\n", len(pending))
		}
	}
	return res, nil
}

// attemptKey identifies a derivation already tried, so a later pass does not
// repeat it. The base is part of the key: re-deriving the same cube from a
// different filler is the entire point of a second pass.
type attemptKey struct {
	length      int
	template    string
	mask, value Encoding
	base        Encoding
}

// derivePass derives forms for one round of candidates, appending outcomes to
// res and recording what it tried in attempted.
func derivePass(o Oracle, cands []Candidate, samples int, rng *rand.Rand, log io.Writer, attempted map[attemptKey]bool, res *Result) {
	// Group by what the instruction *is*: its length and its rendered shape
	// with operand values abstracted away.
	type groupKey struct {
		length   int
		template string
		kinds    string
	}
	groups := map[groupKey][]Candidate{}
	for _, c := range cands {
		r := Parse(c.Text)
		kinds := ""
		for _, s := range r.Slots {
			kinds += s.Kind.String() + ","
		}
		k := groupKey{length: c.Len, template: r.Template, kinds: kinds}
		groups[k] = append(groups[k], c)
	}

	// Deterministic order so a run is reproducible and its output diffable.
	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].length != keys[j].length {
			return keys[i].length < keys[j].length
		}
		if keys[i].template != keys[j].template {
			return keys[i].template < keys[j].template
		}
		return keys[i].kinds < keys[j].kinds
	})

	for _, k := range keys {
		members := groups[k]
		hw0s := make([]uint16, 0, len(members))
		fillOf := map[uint16]uint16{}
		for _, m := range members {
			hw0s = append(hw0s, m.HW0)
			fillOf[m.HW0] = m.Fill
		}

		for _, cube := range CoverCubes(hw0s) {
			// The base encoding must be one the oracle decodes, so take an
			// actual member with the filler it was observed under. Prefer one
			// this run has not already derived from, so a repeat pass starts
			// somewhere new rather than reproducing the first pass's form.
			base := Encoding{cube.Value, 0, 0}
			for _, m := range members {
				if !cube.Contains(m.HW0) {
					continue
				}
				e := m.encoding()
				base = e
				if !attempted[attemptKey{k.length, k.template,
					Encoding{cube.Mask, 0, 0}, Encoding{cube.Value, 0, 0}, e}] {
					break
				}
			}
			if attempted[attemptKey{k.length, k.template,
				Encoding{cube.Mask, 0, 0}, Encoding{cube.Value, 0, 0}, base}] {
				continue
			}
			attempted[attemptKey{k.length, k.template,
				Encoding{cube.Mask, 0, 0}, Encoding{cube.Value, 0, 0}, base}] = true

			// A worklist rather than a single attempt, because one cube can
			// turn out to hold two instructions that render identically and
			// differ only in how they read their immediate. When that shows
			// up, the cube is split on the bits responsible and each half is
			// derived from scratch.
			work := []job{{
				mask:  Encoding{cube.Mask, 0, 0},
				value: Encoding{cube.Value, 0, 0},
				base:  base,
			}}
			for len(work) > 0 {
				j := work[0]
				work = work[1:]
				out, split := attempt(o, j, k.length, k.template, samples, rng)
				if len(split) > 0 && j.depth < maxSplitDepth {
					work = append(work, j.splitOn(split)...)
					continue
				}
				res.Outcomes = append(res.Outcomes, out)
				logLine(log, out)
			}
		}
	}
}

// maxSplitDepth bounds the re-derivation above. Two rounds is enough for
// everything observed — a mode bit, and at most one more inside a half — and a
// bound is needed because a form that keeps asking to be split would otherwise
// never stop.
const maxSplitDepth = 2

type job struct {
	mask, value Encoding
	base        Encoding
	depth       int
}

// splitOn fixes the given bits every possible way, returning one job per
// combination with a base adjusted to match.
func (j job) splitOn(bits []int) []job {
	out := make([]job, 0, 1<<len(bits))
	for combo := 0; combo < 1<<len(bits); combo++ {
		n := job{mask: j.mask, value: j.value, base: j.base, depth: j.depth + 1}
		for i, b := range bits {
			hw, bit := b/16, uint(b%16)
			n.mask[hw] |= 1 << bit
			if combo&(1<<i) != 0 {
				n.value[hw] |= 1 << bit
				n.base[hw] |= 1 << bit
			} else {
				n.value[hw] &^= 1 << bit
				n.base[hw] &^= 1 << bit
			}
		}
		out = append(out, n)
	}
	return out
}

// attempt derives and verifies one form. A non-empty split says the job should
// be retried as several narrower ones rather than recorded as a rejection.
func attempt(o Oracle, j job, length int, template string, samples int, rng *rand.Rand) (Outcome, []int) {
	form := &Form{Mask: j.mask, Value: j.value, Len: length}
	out := Outcome{Template: template, Len: length, Example: j.base, Split: j.depth}

	d, err := Derive(o, j.base, form.FreeBits())
	if err != nil {
		out.Rejected = err.Error()
		out.Members = members(form)
		return out, nil
	}
	// The register-list model goes first, because the failure it corrects is
	// not a failed verification. A bitmap form derives and verifies perfectly
	// well with its whole halfword pinned as opcode bits — it is simply one
	// form per bitmap, and there are 65536 of those. See [TryRegList].
	if baseText, ok := soleText(o, j.base); ok {
		probe := &Form{Mask: j.mask, Value: j.value, Len: length,
			Example: j.base, ExampleText: baseText}
		if listed, _ := TryRegList(o, probe, baseText, samples, rng); listed != nil {
			out.Form, out.RegList = listed, true
			out.Members = members(listed)
			return out, nil
		}
	}

	fields, opcodeBits, ref := d.Fields, d.Opcode, d.Render
	// Bits that turned out to belong to the opcode get fixed at the base's
	// value. The form then covers only the encodings sharing them; the rest
	// are a different instruction and are left for another pass rather than
	// folded in here.
	form.Narrow(opcodeBits, j.base)
	out.OpcodeBits = len(opcodeBits)
	out.Members = members(form)
	form.Render, form.Fields = ref, fields
	form.Example, form.ExampleText = j.base, ref.Render(slotValues(ref))

	// Slots no field feeds are constants of the form. They have to be recorded
	// explicitly: rendering would otherwise leave `{n}` in the output, and a
	// form that renders a literal brace is wrong in a way no amount of
	// verification would make right.
	form.Constants = map[int]int64{}
	for i := range ref.Slots {
		fed := false
		for _, f := range fields {
			if f.Slot == i {
				fed = true
				break
			}
		}
		if !fed {
			form.Constants[i] = ref.Slots[i].Num
		}
	}

	bad, err := Verify(o, form, samples, rng)
	if err == nil {
		out.Form = form
		return out, nil
	}

	// The linear model is not the only one. Before giving up, try the
	// expanded-immediate rule, which is the one reason this ISA breaks
	// linearity often enough to be worth handling.
	packed, why := TryPacked(o, form, samples, rng)
	if packed != nil {
		out.Form, out.Packed = packed, true
		return out, nil
	}
	// And the other way an operand is not the sum of its bits: a count field
	// whose zero means its full width.
	if counted, whyCount := TryZeroMeansFull(o, form, samples, rng); counted != nil {
		out.Form, out.ZeroMeans = counted, true
		return out, nil
	} else {
		why += "; " + whyCount
	}
	out.Rejected = err.Error() + "; " + why

	// An operand reading the twelve expanded-immediate bits plus a bit or two
	// elsewhere: those extra bits select how the twelve are read, so splitting
	// on them is the only way either side can be described.
	if _, modeBits, _ := packedTarget(form); len(modeBits) > 0 && len(modeBits) <= maxSplitBits {
		return out, modeBits
	}

	// Otherwise look again at the bits whose effect was invisible. The base
	// has its operands at zero, where two readings of the same field often
	// agree exactly, so a mode bit can leave no trace in the first pass. From
	// the counterexample the model just failed on, it does.
	//
	// Bits inside the expanded immediate's twelve are left out of this. They
	// do change the rendering from a non-zero counterexample — that is what a
	// selector does — but the rule accounts for them, so splitting on them
	// would carve the immediate up instead of separating the two instructions
	// sharing this cube.
	cand := d.Ignored
	if target, _, _ := packedTarget(form); target >= 0 {
		cand = cand[:0:0]
		for _, b := range d.Ignored {
			if b/16 != packedHalfword || b%16 >= PackedWidth {
				cand = append(cand, b)
			}
		}
	}
	if mode := reprobe(o, cand, bad, form); len(mode) > 0 && len(mode) <= maxSplitBits {
		return out, mode
	}
	return out, nil
}

// maxSplitBits caps how many bits a form may be split on at once, since each
// one doubles the work and the number of resulting forms.
const maxSplitBits = 2

// reprobe re-tests bits that looked inert, from an encoding where the derived
// model is known to be wrong. Any that change the rendering there are mode
// bits: they do something, just nothing visible at the base.
//
// Returns nothing if the counterexample does not itself decode, since then
// there is no rendering to compare against and the form's trouble lies
// elsewhere.
func reprobe(o Oracle, ignored []int, bad Encoding, f *Form) []int {
	if len(ignored) == 0 {
		return nil
	}
	probes := make([]Encoding, 0, len(ignored)+1)
	probes = append(probes, bad)
	for _, b := range ignored {
		e := bad
		if bad.Bit(b) {
			e[b/16] &^= 1 << (b % 16)
		} else {
			e = e.WithBit(b)
		}
		probes = append(probes, e)
	}
	texts, _, ok, err := o.Decode(probes)
	if err != nil || !ok[0] {
		return nil
	}
	var mode []int
	for i, b := range ignored {
		if !ok[i+1] || texts[i+1] != texts[0] {
			mode = append(mode, b)
		}
	}
	return mode
}

// members is how many halfword-0 values a form covers.
func members(f *Form) int { return 1 << (16 - popcount(f.Mask[0])) }

// soleText decodes one encoding and returns its rendering.
func soleText(o Oracle, e Encoding) (string, bool) {
	texts, _, ok, err := o.Decode([]Encoding{e})
	if err != nil || len(texts) != 1 || !ok[0] {
		return "", false
	}
	return texts[0], true
}

func slotValues(r Rendering) []int64 {
	vals := make([]int64, len(r.Slots))
	for i, s := range r.Slots {
		vals[i] = s.Num
	}
	return vals
}

func logLine(w io.Writer, o Outcome) {
	if w == nil {
		return
	}
	if o.Accepted() {
		tag := "ok    "
		switch {
		case o.Packed:
			tag = "packed"
		case o.ZeroMeans:
			tag = "count "
		}
		fmt.Fprintf(w, "  %s  %-4d %dB  %s\n", tag, o.Members, o.Len, o.Template)
		return
	}
	fmt.Fprintf(w, "  REJECT  %-4d %dB  %s\n            %s\n", o.Members, o.Len, o.Template, o.Rejected)
}
