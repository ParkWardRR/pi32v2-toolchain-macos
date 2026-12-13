// SPDX-License-Identifier: BlueOak-1.0.0

package oracle

import (
	"fmt"
	"strings"
	"testing"
)

// Transcripts below are in llvm-mc's real output format, as captured from
// pi32v2-llvm-23.1.7-3. If a future llvm-mc changes the format these tests
// fail, which is the point.

func enc(text string, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "0x00"
	}
	return fmt.Sprintf("\t\t%-40s; encoding: [%s]\n", text, strings.Join(parts, ","))
}

func warn(line, col int) string {
	return fmt.Sprintf("<stdin>:%d:%d: warning: invalid instruction encoding\n"+
		"0x00 0x00\n^\n", line, col)
}

// The basic contract: with 12-byte slots, the verdict for each probe is
// whatever happened at its first byte.
func TestVerdictIsTakenAtTheSlotBoundary(t *testing.T) {
	// Slot 0: a 2-byte instruction, then five nops of padding and tail.
	// Slot 1: a 6-byte instruction, then three nops.
	stdout := enc("r0 = r1 + r0", 2) + enc("nop", 2) + enc("nop", 2) +
		enc("nop", 2) + enc("nop", 2) + enc("nop", 2) +
		enc("ifs (r0 > r0) {", 6) + enc("nop", 2) + enc("nop", 2) + enc("nop", 2)

	got, err := Parse([]byte(stdout), nil, 2, 12, 2)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !got[0].Valid || got[0].Len != 2 || got[0].Text != "r0 = r1 + r0" {
		t.Errorf("probe 0 = %+v", got[0])
	}
	// The padding nops must not be mistaken for the probe's own decode.
	if !got[1].Valid || got[1].Len != 6 || got[1].Text != "ifs (r0 > r0) {" {
		t.Errorf("probe 1 = %+v", got[1])
	}
}

// This is the case the previous, line-based version of this parser got wrong.
// llvm-mc reads one continuous stream, so a decode can begin partway through
// a slot and the next decode in the output is *not* the next probe. Only the
// decode landing exactly on a slot boundary is that probe's verdict.
func TestDecodeStartingMidSlotIsNotTheNextProbesVerdict(t *testing.T) {
	// Slot 0 (bytes 0..12): a 4-byte instruction at 0, then a 6-byte one at
	// byte 4 reaching byte 10, then one nop to the boundary.
	// Slot 1 (bytes 12..24): a 2-byte instruction, then five nops.
	stdout := enc("slot0", 4) + enc("midslot-not-a-probe", 6) + enc("nop", 2) +
		enc("slot1", 2) + enc("nop", 2) + enc("nop", 2) +
		enc("nop", 2) + enc("nop", 2) + enc("nop", 2)

	got, err := Parse([]byte(stdout), nil, 2, 12, 2)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got[0].Text != "slot0" {
		t.Errorf("probe 0 = %q, want slot0", got[0].Text)
	}
	if got[1].Text != "slot1" {
		t.Errorf("probe 1 = %q, want slot1 — a mid-slot decode was attributed to a probe",
			got[1].Text)
	}
}

func TestRejectionAtSlotBoundaryIsInvalid(t *testing.T) {
	// Slot 0: rejected at byte 0, then five nops over the rest of the slot.
	// Slot 1: accepted.
	stdout := enc("nop", 2) + enc("nop", 2) + enc("nop", 2) + enc("nop", 2) + enc("nop", 2) +
		enc("slot1", 2) + enc("nop", 2) + enc("nop", 2) +
		enc("nop", 2) + enc("nop", 2) + enc("nop", 2)
	stderr := warn(1, 1)

	got, err := Parse([]byte(stdout), []byte(stderr), 2, 12, 2)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got[0].Valid {
		t.Errorf("probe 0 = %+v, want invalid", got[0])
	}
	if !got[1].Valid || got[1].Text != "slot1" {
		t.Errorf("probe 1 = %+v", got[1])
	}
}

// A rejection inside the padding must not be mistaken for the probe's own.
func TestRejectionInsideThePaddingIsNotTheProbesVerdict(t *testing.T) {
	// Slot 0: a 2-byte decode at byte 0, a rejection at byte 2, then four nops.
	stdout := enc("real", 2) + enc("nop", 2) + enc("nop", 2) + enc("nop", 2) + enc("nop", 2)
	stderr := warn(1, 1+2*hexBytesPerCol) // byte 2

	got, err := Parse([]byte(stdout), []byte(stderr), 1, 12, 2)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !got[0].Valid || got[0].Text != "real" {
		t.Fatalf("probe 0 = %+v, want the decode at byte 0", got[0])
	}
}

// The realignment guarantee is the basis for isolating probes, so a stream
// that steps over a slot boundary must be an error and never a guess.
func TestUnreachedSlotBoundaryIsAnError(t *testing.T) {
	// A 6-byte decode at byte 8 runs to byte 14, stepping over slot 1's
	// boundary at byte 12.
	stdout := enc("a", 2) + enc("b", 2) + enc("c", 2) + enc("d", 2) +
		enc("overruns-the-boundary", 6) + enc("e", 2) + enc("f", 2) +
		enc("g", 2) + enc("h", 2) + enc("i", 2)

	_, err := Parse([]byte(stdout), nil, 2, 12, 2)
	if err == nil {
		t.Fatal("want an error when a slot boundary is stepped over")
	}
	if !strings.Contains(err.Error(), "never reached") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestTruncatedOutputIsAnError(t *testing.T) {
	_, err := Parse([]byte(enc("only", 2)), nil, 1, 12, 2)
	if err == nil {
		t.Fatal("want an error when the output does not cover the input")
	}
	if !strings.Contains(err.Error(), "neither") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestOverrunningFinalDecodeIsAnError(t *testing.T) {
	stdout := enc("a", 2) + enc("b", 2) + enc("c", 2) + enc("d", 2) + enc("e", 2) + enc("wide", 6)
	_, err := Parse([]byte(stdout), nil, 1, 12, 2)
	if err == nil {
		t.Fatal("want an error when the last decode overruns the input")
	}
	if !strings.Contains(err.Error(), "overran") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestSurplusDecodesAreAnError(t *testing.T) {
	stdout := strings.Repeat(enc("a", 2), 6) + enc("surplus", 2)
	_, err := Parse([]byte(stdout), nil, 1, 12, 2)
	if err == nil {
		t.Fatal("want an error when llvm-mc emits more than the stream can explain")
	}
	if !strings.Contains(err.Error(), "consumed") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestMissingEncodingCommentIsAnError(t *testing.T) {
	_, err := Parse([]byte("\t\tr0 = r1 + r0\n"), nil, 1, 12, 2)
	if err == nil {
		t.Fatal("want an error when --show-encoding output is absent")
	}
	if !strings.Contains(err.Error(), "show-encoding") {
		t.Errorf("error should point at the missing flag: %v", err)
	}
}

// The column-to-offset mapping depends on this package writing the input
// itself. If llvm-mc ever reports a column that is not on a byte boundary,
// that assumption has broken and the offsets would be wrong.
func TestWarningOffBoundaryIsAnError(t *testing.T) {
	_, err := Parse(nil, []byte(warn(1, 3)), 1, 12, 2)
	if err == nil {
		t.Fatal("want an error when a warning column is not on a byte boundary")
	}
	if !strings.Contains(err.Error(), "byte boundary") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestInsufficientPaddingIsRejected(t *testing.T) {
	r := &Runner{MC: "/nonexistent", Triple: "pi32v2", Align: 2, Probe: 6, Pad: 2}
	_, err := r.Run([][]byte{make([]byte, 6)})
	if err == nil || !strings.Contains(err.Error(), "realignment") {
		t.Fatalf("want a padding-width error, got %v", err)
	}
}

func TestSlotSize(t *testing.T) {
	if got := NewRunner("x").SlotSize(); got != 12 {
		t.Errorf("SlotSize() = %d, want 12", got)
	}
}

func TestShapeCollapsesOperands(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"r0 = r1 + r0", "r# = r# + r#"},
		{"r5 = r2 + r7", "r# = r# + r#"},
		{"r12 = r3 + 0x1f0", "r# = r# + #"},
		{"ifs (r0 > r0) {", "ifs (r# > r#) {"},
		{"if (r4 ?? -603) goto 12692", "if (r# ?? #) goto #"},
		{"nop", "nop"},
	} {
		if got := (Decode{Text: tc.in}).Shape(); got != tc.want {
			t.Errorf("Shape(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if a, b := (Decode{Text: "r0 = r1 + r0"}).Shape(), (Decode{Text: "r9 = r4 + r2"}).Shape(); a != b {
		t.Errorf("same form got different shapes: %q vs %q", a, b)
	}
}

func TestMnemonicOfInvalidDecodeIsEmpty(t *testing.T) {
	if got := (Decode{}).Mnemonic(); got != "" {
		t.Errorf("Mnemonic() = %q, want empty", got)
	}
}
