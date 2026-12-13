// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
)

// The register-list operand.
//
// A push/pop or multi-register load/store carries a 16-bit bitmap, one bit
// per general register, and the vendor renders the whole set as a single
// brace-delimited operand. That breaks the assumption underneath every other
// operand model here: a linear field, an expanded immediate and a count field
// all render as *one token whose text has fixed shape*, so single-bit probing
// can ask "which token moved, and by how much". Flipping a bitmap bit does not
// move a token, it adds or removes one — the operand's arity changes with its
// value.
//
// [Derive] therefore reads every bitmap bit as an opcode bit: flipping one
// changes which instruction the text describes, as far as a shape comparison
// can tell. The form that comes out is correct but useless, because its mask
// pins the whole halfword, so it covers exactly one bitmap. Covering the
// family needs 2^16 of them, and the derivation only ever writes forms for the
// bitmaps a filler happened to land on. That is why `{r15-r0} = [r0++]`
// decoded while `{r15, r13, r11, r9, r7, r5, r3, r1} = [r0++]` did not: the
// first is the all-ones filler.
//
// So the bitmap gets its own slot kind, rendered by the function below rather
// than as a number, and the halfword stays free.

// RenderRegList renders a 16-bit register bitmap the way the vendor's
// disassembler prints it.
//
// Measured over the bitmaps in `docs/SPEC-COVERAGE.md`'s sweep, the rules are:
// registers descend; a run of **three or more** consecutive registers collapses
// to `rHigh-rLow` while runs of one or two are listed individually; items are
// joined with ", " and wrapped in braces; the empty bitmap renders `{}`.
//
// The run-length threshold is the part worth stating, because two is the
// tempting place to put it and it is wrong: `0xc000` renders `{r15, r14}`,
// not `{r15-r14}`, while `0xe000` renders `{r15-r13}`.
//
// rets covers the stack forms, where the return-address register is listed
// ahead of the bitmap. It is a property of the form rather than of the bitmap
// — halfword 0 selects it — and it has to be part of this rendering rather
// than a literal in the template, because the separator after it disappears
// when the bitmap is empty: `0xe8d1` with an empty halfword 1 renders
// `{rets}`, not `{rets, }`.
func RenderRegList(bitmap uint16, rets bool) string {
	var items []string
	if rets {
		items = append(items, "rets")
	}
	for i := 15; i >= 0; {
		if bitmap&(1<<uint(i)) == 0 {
			i--
			continue
		}
		j := i
		for j-1 >= 0 && bitmap&(1<<uint(j-1)) != 0 {
			j--
		}
		if i-j+1 >= 3 {
			items = append(items, fmt.Sprintf("r%d-r%d", i, j))
		} else {
			for k := i; k >= j; k-- {
				items = append(items, fmt.Sprintf("r%d", k))
			}
		}
		i = j - 1
	}
	return "{" + strings.Join(items, ", ") + "}"
}

// regListSpan looks for a brace group in text that is exactly the rendering of
// one of the encoding's halfwords, and returns which halfword and where.
//
// Requiring the match to be unique is what keeps this from firing on
// coincidence. A one-register bitmap renders `{r5}`, which could as easily be
// some other operand that happens to sit in braces, so a candidate that
// appears twice, or whose halfword renders as the empty `{}`, is refused and
// the caller falls back to the ordinary models. Verification would catch a
// wrong guess anyway; refusing here just avoids spending probes on it.
func regListSpan(text string, e Encoding) (hw, lo int, rets, ok bool) {
	type cand struct {
		hw, lo int
		rets   bool
		n      int
	}
	var best []cand
	for h := 1; h <= 2; h++ {
		for _, r := range []bool{false, true} {
			want := RenderRegList(e[h], r)
			if want == "{}" || want == "{rets}" {
				// Too short to identify a bitmap: every form whose halfword
				// happens to be zero would match. Let the ordinary models
				// have it; those encodings are covered by a constant anyway.
				continue
			}
			if strings.Count(text, want) != 1 {
				continue
			}
			best = append(best, cand{h, strings.Index(text, want), r, len(want)})
		}
	}
	if len(best) == 0 {
		return 0, 0, false, false
	}
	// Prefer the longest match: with `rets` the rendering is a superset of the
	// one without, and the longer one is the more specific hypothesis.
	sort.Slice(best, func(i, j int) bool { return best[i].n > best[j].n })
	return best[0].hw, best[0].lo, best[0].rets, true
}

// TryRegList rebuilds a form with its register bitmap as a single list
// operand, leaving the bitmap's halfword free instead of pinned.
//
// It is tried *before* the ordinary models rather than after them, which is the
// opposite of [TryPacked] and [TryZeroMeansFull]. Those two exist because the
// linear model failed verification. This one exists because the linear model
// *succeeds* — on a form so narrow it is worthless — so waiting for a failure
// would mean waiting forever.
func TryRegList(o Oracle, f *Form, baseText string, samples int, rng *rand.Rand) (*Form, string) {
	hw, lo, rets, ok := regListSpan(baseText, f.Example)
	if !ok {
		return nil, "no register list in the rendering"
	}
	want := RenderRegList(f.Example[hw], rets)
	hi := lo + len(want)

	// Re-derive the other operands with the bitmap's halfword held fixed, so
	// its bits are neither probed nor misread as opcode bits.
	wide := &Form{Mask: f.Mask, Value: f.Value, Len: f.Len}
	wide.Mask[hw] = 0
	wide.Value[hw] = 0
	var free []int
	for _, b := range wide.FreeBits() {
		if b/16 != hw {
			free = append(free, b)
		}
	}
	d, err := Derive(o, f.Example, free)
	if err != nil {
		return nil, "re-derivation with the bitmap held fixed failed: " + err.Error()
	}
	wide.Narrow(d.Opcode, f.Example)
	if wide.Mask[hw] != 0 {
		return nil, "the bitmap halfword came back as opcode bits"
	}

	ref, fields, listSlot, ok := spliceList(baseText, d.Render.Slots, d.Fields, lo, hi, rets)
	if !ok {
		return nil, "the register list does not line up with the parsed operands"
	}
	bits := map[int]int64{}
	for i := 0; i < 16; i++ {
		bits[hw*16+i] = 1 << uint(i)
	}
	fields = append(fields, Field{Slot: listSlot, Kind: SlotList, Weights: bits})

	wide.Render, wide.Fields = ref, fields
	wide.Constants = unfedSlots(ref, fields)
	wide.Example = f.Example
	wide.ExampleText = wide.Text(f.Example)
	if wide.ExampleText != baseText {
		return nil, fmt.Sprintf("rebuilt rendering %q does not reproduce the oracle's %q",
			wide.ExampleText, baseText)
	}
	if _, err := Verify(o, wide, samples, rng); err != nil {
		return nil, "register-list form failed verification: " + err.Error()
	}
	return wide, ""
}

// spliceList rebuilds a rendering with the character span [lo,hi) replaced by
// one list slot, renumbering the operands that survive and the fields that
// feed them.
func spliceList(text string, slots []Slot, fields []Field, lo, hi int, rets bool) (Rendering, []Field, int, bool) {
	type piece struct {
		start, end int
		old        int // -1 for the list itself
	}
	var pieces []piece
	inside := 0
	for i, s := range slots {
		switch {
		case s.Start >= lo && s.End <= hi:
			inside++
		case s.End <= lo || s.Start >= hi:
			pieces = append(pieces, piece{s.Start, s.End, i})
		default:
			// Straddles the boundary: the span was not a clean operand group.
			return Rendering{}, nil, 0, false
		}
	}
	if inside == 0 {
		return Rendering{}, nil, 0, false
	}
	pieces = append(pieces, piece{lo, hi, -1})
	sort.Slice(pieces, func(i, j int) bool { return pieces[i].start < pieces[j].start })

	var (
		out      strings.Builder
		newSlots []Slot
		remap    = map[int]int{}
		listSlot = -1
		cursor   = 0
	)
	for _, p := range pieces {
		writeLiteral(&out, text[cursor:p.start])
		fmt.Fprintf(&out, "{%d}", len(newSlots))
		if p.old < 0 {
			listSlot = len(newSlots)
			newSlots = append(newSlots, Slot{
				Text: text[lo:hi], Kind: SlotList, Rets: rets,
				Start: p.start, End: p.end,
			})
		} else {
			remap[p.old] = len(newSlots)
			newSlots = append(newSlots, slots[p.old])
		}
		cursor = p.end
	}
	writeLiteral(&out, text[cursor:])

	var kept []Field
	for _, f := range fields {
		n, ok := remap[f.Slot]
		if !ok {
			// The field fed a register that is now part of the list. Its bits
			// are the bitmap's, and the list field replaces it.
			continue
		}
		f.Slot = n
		kept = append(kept, f)
	}
	return Rendering{Template: out.String(), Slots: newSlots}, kept, listSlot, true
}

// unfedSlots records the slots no field feeds, which are constants of the form.
func unfedSlots(ref Rendering, fields []Field) map[int]int64 {
	consts := map[int]int64{}
	for i := range ref.Slots {
		fed := false
		for _, f := range fields {
			if f.Slot == i {
				fed = true
				break
			}
		}
		if !fed {
			consts[i] = ref.Slots[i].Num
		}
	}
	return consts
}
