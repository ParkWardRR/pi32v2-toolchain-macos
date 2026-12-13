// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"strings"
	"testing"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/oracle"
)

func TestGapPlanParsesRanges(t *testing.T) {
	lo, hi, fills, exhaustive, err := gapPlan("0x1000:0x1010", "")
	if err != nil {
		t.Fatalf("gapPlan: %v", err)
	}
	if lo != 0x1000 || hi != 0x1010 {
		t.Errorf("range = %#x:%#x, want 0x1000:0x1010", lo, hi)
	}
	if exhaustive {
		t.Error("a range plan should not claim halfword 1 was exhaustive")
	}
	if len(fills) != len(gapFills) {
		t.Errorf("got %d fillers, want %d", len(fills), len(gapFills))
	}
}

func TestGapPlanClampsToTheOpcodeSpace(t *testing.T) {
	_, hi, _, _, err := gapPlan("0:999999", "")
	if err != nil {
		t.Fatalf("gapPlan: %v", err)
	}
	if hi != 65536 {
		t.Errorf("hi = %d, want it clamped to 65536", hi)
	}
}

func TestGapPlanRejectsBadRanges(t *testing.T) {
	for _, spec := range []string{"", "0x10", "20:10", "5:5", "zz:10", "0:qq"} {
		if _, _, _, _, err := gapPlan(spec, ""); err == nil {
			t.Errorf("gapPlan(%q) succeeded, want an error", spec)
		}
	}
}

// -deep takes a bare halfword, and both 0xff04 and 65284 should name the same
// opcode: the report prints hex but the JSON carries decimal.
func TestGapPlanDeepAcceptsHexAndDecimal(t *testing.T) {
	for _, spec := range []string{"0xff04", "ff04", "65284"} {
		lo, hi, fills, exhaustive, err := gapPlan("0:65536", spec)
		if err != nil {
			t.Fatalf("gapPlan(-deep %q): %v", spec, err)
		}
		if lo != 0xff04 || hi != 0xff05 {
			t.Errorf("-deep %q gave %#x:%#x, want 0xff04:0xff05", spec, lo, hi)
		}
		if !exhaustive || len(fills) != 65536 {
			t.Errorf("-deep %q gave %d fillers, exhaustive=%v; want 65536 and true",
				spec, len(fills), exhaustive)
		}
	}
}

func TestBuildGapProbesLaysOutEveryPair(t *testing.T) {
	probes, keys := buildGapProbes(0x1234, 0x1236, []uint16{0xaabb, 0x0000})
	if len(probes) != 4 || len(keys) != 4 {
		t.Fatalf("got %d probes, want 4", len(probes))
	}
	// Little-endian halfwords, and halfword 2 repeats the filler so the
	// vendor's six-byte forms have something to match on.
	want := []byte{0x34, 0x12, 0xbb, 0xaa, 0xbb, 0xaa}
	for i := range want {
		if probes[0][i] != want[i] {
			t.Fatalf("probe 0 = % x, want % x", probes[0], want)
		}
	}
	if keys[0] != (gapKey{hw0: 0x1234, fill: 0xaabb}) {
		t.Errorf("key 0 = %+v", keys[0])
	}
	if keys[3] != (gapKey{hw0: 0x1235, fill: 0x0000}) {
		t.Errorf("key 3 = %+v", keys[3])
	}
	// Probes share one backing array; each must still be exactly six bytes,
	// or the oracle's slot arithmetic breaks.
	for i, p := range probes {
		if len(p) != 6 || cap(p) != 6 {
			t.Errorf("probe %d has len %d cap %d, want 6 and 6", i, len(p), cap(p))
		}
	}
}

func TestSpecVerdictValidity(t *testing.T) {
	for kind, want := range map[string]bool{
		"forced": true, "tiebreak": true, "ambiguous": true,
		"hole": false, "truncated": false, "malformed": false, "empty": false,
	} {
		if got := (specVerdict{kind: kind}).valid(); got != want {
			t.Errorf("%q.valid() = %v, want %v", kind, got, want)
		}
	}
}

// The four outcomes, and the rule that both decoders rejecting an encoding is
// agreement rather than a finding. Most of the opcode space is not
// instructions, so counting mutual rejection as a finding would bury the real
// ones under hundreds of thousands of non-events.
func TestCompareClassifiesTheFourOutcomes(t *testing.T) {
	probes := [][]byte{
		{0x00, 0x01, 0, 0, 0, 0}, // agree: both decode, same width
		{0x00, 0x02, 0, 0, 0, 0}, // width: both decode, different widths
		{0x00, 0x03, 0, 0, 0, 0}, // gap: only the vendor decodes
		{0x00, 0x04, 0, 0, 0, 0}, // over: only the spec decodes
		{0x00, 0x05, 0, 0, 0, 0}, // agree: neither decodes
	}
	keys := []gapKey{{hw0: 0x0100}, {hw0: 0x0200}, {hw0: 0x0300}, {hw0: 0x0400}, {hw0: 0x0500}}
	vendor := []oracle.Decode{
		{Valid: true, Len: 2, Text: "r0 = r1"},
		{Valid: true, Len: 6, Text: "if (r0 ?? 0) goto 0"},
		{Valid: true, Len: 2, Text: "ssync"},
		{},
		{},
	}
	spec := []specVerdict{
		{kind: "forced", len: 2, text: "mov r0, r1"},
		{kind: "forced", len: 4, text: "or [r0+0x10], #0x0"},
		{kind: "hole"},
		{kind: "forced", len: 2, text: "phantom"},
		{kind: "hole"},
	}

	rep := compareGapVerdicts(probes, keys, vendor, spec, gapFills, false, false)
	if rep.Agree != 2 {
		t.Errorf("agree = %d, want 2 (one mutual decode, one mutual rejection)", rep.Agree)
	}
	if rep.Widths != 1 || rep.WidthOps != 1 {
		t.Errorf("width = %d over %d opcodes, want 1 and 1", rep.Widths, rep.WidthOps)
	}
	if rep.Gaps != 1 || rep.GapOps != 1 {
		t.Errorf("gap = %d over %d opcodes, want 1 and 1", rep.Gaps, rep.GapOps)
	}
	if rep.Overs != 1 || rep.OverOps != 1 {
		t.Errorf("over = %d over %d opcodes, want 1 and 1", rep.Overs, rep.OverOps)
	}
	if len(rep.Findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(rep.Findings))
	}
	// Width disagreements desynchronise a listing, so they sort first.
	if rep.Findings[0].Kind != "width" {
		t.Errorf("first finding is %q, want width", rep.Findings[0].Kind)
	}
	if rep.Findings[0].Example != "00 02 00 00 00 00" {
		t.Errorf("example = %q, want the probe bytes", rep.Findings[0].Example)
	}
}

// Findings are grouped by form, not by probe: one missing instruction seen
// through several operand encodings is one finding. Grouping by probe is what
// made an earlier count of "58 gaps" overstate how many distinct forms had
// actually been found.
func TestFindingsGroupByFormNotByProbe(t *testing.T) {
	n := 4
	probes := make([][]byte, n)
	keys := make([]gapKey, n)
	vendor := make([]oracle.Decode, n)
	spec := make([]specVerdict, n)
	texts := []string{"r0 = [sp+4]", "r1 = [sp+8]", "r2 = [sp+12]", "r3 = [sp+16]"}
	for i := range probes {
		probes[i] = []byte{byte(i), 0x20, 0, 0, 0, 0}
		keys[i] = gapKey{hw0: 0x2000, fill: uint16(i)}
		vendor[i] = oracle.Decode{Valid: true, Len: 2, Text: texts[i]}
		spec[i] = specVerdict{kind: "hole"}
	}

	rep := compareGapVerdicts(probes, keys, vendor, spec, make([]uint16, n), false, false)
	if rep.Gaps != 4 {
		t.Errorf("gap probes = %d, want 4", rep.Gaps)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("got %d findings, want 1: four operand encodings of one form", len(rep.Findings))
	}
	if rep.Findings[0].Fills != 4 {
		t.Errorf("fills = %d, want 4", rep.Findings[0].Fills)
	}
}

func TestHexOf(t *testing.T) {
	if got := hexOf([]byte{0x04, 0xff, 0x00}); got != "04 ff 00" {
		t.Errorf("hexOf = %q", got)
	}
}

func TestTruncKeepsWidth(t *testing.T) {
	if got := trunc("abcdefghij", 5); len([]rune(got)) != 5 {
		t.Errorf("trunc = %q, want 5 runes", got)
	}
	if got := trunc("abc", 5); got != "abc" {
		t.Errorf("trunc should not pad: %q", got)
	}
}

// pi32d's --classify output is attributed by position, so a dropped or
// reordered line has to be an error rather than a silent shift.
func TestClassifyOutputIsCheckedAgainstSubmissionOrder(t *testing.T) {
	for _, tc := range []struct{ name, out string }{
		{"skipped line", "PI32C|1||hole|\nPI32C|3||hole|\n"},
		{"wrong prefix", "NOPE|1||hole|\nPI32C|2||hole|\n"},
		{"too few fields", "PI32C|1|hole\nPI32C|2||hole|\n"},
		{"short output", "PI32C|1||hole|\n"},
	} {
		if _, err := parseClassify(tc.out, 2); err == nil {
			t.Errorf("%s: want an error", tc.name)
		}
	}

	got, err := parseClassify("PI32C|1|10 1c|forced|add r0, r1, r0\nPI32C|2||hole|\n", 2)
	if err != nil {
		t.Fatalf("well-formed output rejected: %v", err)
	}
	if got[0].kind != "forced" || got[0].len != 2 || got[0].text != "add r0, r1, r0" {
		t.Errorf("verdict 0 = %+v", got[0])
	}
	if got[1].kind != "hole" || got[1].len != 0 {
		t.Errorf("verdict 1 = %+v", got[1])
	}
	// A disassembly containing the field separator must survive: SplitN with
	// a limit of 5 keeps the text intact.
	got, err = parseClassify("PI32C|1|10 1c|forced|weird|text\n", 1)
	if err != nil {
		t.Fatalf("text containing a separator was rejected: %v", err)
	}
	if got[0].text != "weird|text" {
		t.Errorf("text = %q, want %q", got[0].text, "weird|text")
	}
}

func TestShapeIsSharedWithTheOracle(t *testing.T) {
	// compareGapVerdicts keys over-match findings on the specification's text
	// rather than the vendor's, since the vendor produced none.
	if got := (oracle.Decode{Text: "or [r0+0x10], #0x0"}).Shape(); !strings.Contains(got, "#") {
		t.Errorf("Shape(%q) = %q", "or [r0+0x10], #0x0", got)
	}
}

// Operand-value extraction has one job: find the numbers and ignore the
// register names. Getting that wrong in either direction makes the value
// comparison useless -- missing a number hides a wrong constant, and reading
// the digits out of `r11` invents disagreements on every instruction.
func TestOperandValuesFindsNumbersAndSkipsRegisterNames(t *testing.T) {
	cases := []struct {
		text string
		want []int64
	}{
		// The two syntaxes for the same instruction must give the same values.
		{"r0 = r0 + 0xAB", []int64{0xab}},
		{"add r0, r0, 0xab", []int64{0xab}},
		// Register names, including the pair spellings the two tools disagree
		// about, contribute nothing.
		{"r11_r10 = r15 * r3", nil},
		{"r1_r0 = r5,r6 +|+ r7,r8 (usat)", nil},
		// Magnitudes, so a negative displacement compares equal to the
		// positive one the other syntax writes alongside a `--=` mnemonic.
		{"[r7+-32] += 0x8000008F", []int64{32, 0x8000008f}},
		{"[r0++=-4]", []int64{4}},
		{"[r0 --= 4]", []int64{4}},
		{"r1_r0 <>= 64", []int64{64}},
		// Order must not matter: the comparison is a multiset.
		{"sw r0, [r1 + 0x4]", []int64{4}},
		{"[r1+4] = r0", []int64{4}},
		// A `0x` with nothing after it is not a number.
		{"r0 = r0", nil},
	}
	for _, c := range cases {
		got := operandValues(c.text)
		if !sameValues(got, c.want) {
			t.Errorf("operandValues(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

// The case this whole comparison exists for: the confirmed packedimm12 defect
// renders the same instruction at the same length with a different constant,
// which every other check in this file reads as agreement.
func TestAWrongConstantIsNotAgreement(t *testing.T) {
	vendor := "r0 = r0 + 0xAB00AB"
	spec := "add r0, r0, 0xab00ab00"
	if sameValues(operandValues(vendor), operandValues(spec)) {
		t.Error("a wrong immediate was read as agreement")
	}
	// ...and the same instruction decoded correctly must still agree, despite
	// the two tools spelling hex in different cases.
	if !sameValues(operandValues("r0 = r0 + 0xAB"), operandValues("add r0, r0, 0xab")) {
		t.Error("the same constant in two spellings was read as a disagreement")
	}
}
