// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import "testing"

// The expectations here are not guesses: every one was read off `llvm-mc`
// disassembling that exact halfword 1 at opcode 0xeb10 (`{...} = [r0++]`) or
// 0xe8d1 (`{rets, ...} = [sp++]`). If the vendor's convention is ever revised
// these fail, which is the point — the derivation's verification gate compares
// text, so a rendering rule that is subtly wrong silently rejects correct forms
// rather than producing visibly wrong ones.
func TestRenderRegListMatchesTheVendor(t *testing.T) {
	cases := []struct {
		bitmap uint16
		rets   bool
		want   string
	}{
		{0x0000, false, "{}"},
		{0x0001, false, "{r0}"},
		{0x0002, false, "{r1}"},
		{0x8000, false, "{r15}"},

		// A run of two is listed, not ranged. Putting the threshold at two is
		// the tempting mistake and the vendor does not do it.
		{0x0003, false, "{r1, r0}"},
		{0xc000, false, "{r15, r14}"},
		{0x0006, false, "{r2, r1}"},
		{0x0018, false, "{r4, r3}"},
		{0x6000, false, "{r14, r13}"},

		// Three or more collapses.
		{0x0007, false, "{r2-r0}"},
		{0x000e, false, "{r3-r1}"},
		{0x001c, false, "{r4-r2}"},
		{0xe000, false, "{r15-r13}"},
		{0x000f, false, "{r3-r0}"},
		{0x00ff, false, "{r7-r0}"},
		{0xff00, false, "{r15-r8}"},
		{0xffff, false, "{r15-r0}"},
		{0x7ffe, false, "{r14-r1}"},

		// Several runs, descending, comma-space separated.
		{0x0f0f, false, "{r11-r8, r3-r0}"},
		{0x0005, false, "{r2, r0}"},
		{0x8001, false, "{r15, r0}"},
		{0x8003, false, "{r15, r1, r0}"},
		{0x1248, false, "{r12, r9, r6, r3}"},
		{0xaaaa, false, "{r15, r13, r11, r9, r7, r5, r3, r1}"},
		{0x5555, false, "{r14, r12, r10, r8, r6, r4, r2, r0}"},

		// The return-address register joins the list, and takes no separator
		// of its own when the bitmap is empty.
		{0x0000, true, "{rets}"},
		{0x0001, true, "{rets, r0}"},
		{0x8000, true, "{rets, r15}"},
		{0x0003, true, "{rets, r1, r0}"},
		{0x0007, true, "{rets, r2-r0}"},
		{0xaaaa, true, "{rets, r15, r13, r11, r9, r7, r5, r3, r1}"},
	}
	for _, c := range cases {
		if got := RenderRegList(c.bitmap, c.rets); got != c.want {
			t.Errorf("RenderRegList(%#04x, rets=%v) = %q, want %q",
				c.bitmap, c.rets, got, c.want)
		}
	}
}

// A list slot has to render through the ordinary slot machinery too, or a
// form carrying one would emit a literal `{0}`.
func TestListSlotRendersThroughTheTemplate(t *testing.T) {
	r := Rendering{
		Template: "{0} = [{1}++]",
		Slots: []Slot{
			{Kind: SlotList, Text: "{r15, r0}"},
			{Kind: SlotReg, Text: "r3"},
		},
	}
	got := r.Render([]int64{0x8001, 3})
	if want := "{r15, r0} = [r3++]"; got != want {
		t.Errorf("Render = %q, want %q", got, want)
	}
}

// regListSpan has to refuse a rendering it cannot identify, rather than
// guessing and spending probes on it.
func TestRegListSpanRefusesWhatItCannotIdentify(t *testing.T) {
	e := Encoding{0xeb10, 0x8001, 0x0000}
	if _, _, _, ok := regListSpan("{r15, r0} = [r0++]", e); !ok {
		t.Error("did not find the list it should have")
	}
	// Halfword 1 renders `{}`, which would match any braced text.
	empty := Encoding{0xeb10, 0x0000, 0x0000}
	if _, _, _, ok := regListSpan("{} = [r0++]", empty); ok {
		t.Error("accepted an empty bitmap, which identifies nothing")
	}
	// Two occurrences: ambiguous about which one the bitmap feeds.
	twice := Encoding{0xeb10, 0x8001, 0x0000}
	if _, _, _, ok := regListSpan("{r15, r0} = {r15, r0}", twice); ok {
		t.Error("accepted an ambiguous match")
	}
	// Nothing resembling a list.
	if _, _, _, ok := regListSpan("add r0, r1, r2", e); ok {
		t.Error("found a list in an instruction that has none")
	}
}
