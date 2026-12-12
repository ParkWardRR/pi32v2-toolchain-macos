// SPDX-License-Identifier: BlueOak-1.0.0

package xcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The registry is the one place where a disagreement with the vendor can be
// declared "not our bug". These tests enforce the rules that keep it from
// becoming a dumping ground.

func TestEverySpecDefectCitesACommittedReproducer(t *testing.T) {
	// Walk up to the repository root: tests run from go/internal/xcheck.
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range KnownSpecDefects() {
		if d.Verified == "" {
			t.Errorf("defect %q has no reproducer; it cannot be re-checked", d.Bytes)
			continue
		}
		path := filepath.Join(root, d.Verified)
		if _, err := os.Stat(path); err != nil {
			t.Errorf("defect %q cites %s, which is missing: %v", d.Bytes, d.Verified, err)
		}
	}
}

func TestEverySpecDefectSaysWhatBothSidesDecode(t *testing.T) {
	for _, d := range KnownSpecDefects() {
		if d.SpecSays == "" || d.VendorSays == "" {
			t.Errorf("defect %q does not record both readings", d.Bytes)
		}
		if d.SpecSays == d.VendorSays {
			t.Errorf("defect %q records identical readings, so it is not a defect", d.Bytes)
		}
		if !strings.Contains(d.Kind, "over-match") {
			t.Errorf("defect %q: Kind should classify it; got %q", d.Bytes, d.Kind)
		}
	}
}

func TestLookupSpecDefectMatchesTheRecordedEncoding(t *testing.T) {
	d, ok := LookupSpecDefect("0c ff 5d 06 08 00", "0c ff 5d 06")
	if !ok {
		t.Fatal("the recorded ff0c over-match was not found")
	}
	if !strings.Contains(d.VendorSays, "ifs") {
		t.Errorf("wrong defect returned: %s", d)
	}
}

func TestLookupSpecDefectRejectsANeighbouringEncoding(t *testing.T) {
	// One bit different in halfword 1. A real decoder bug here must not be
	// absused by the neighbouring entry.
	if _, ok := LookupSpecDefect("0c ff 5d 07 08 00", "0c ff 5d 07"); ok {
		t.Error("a different encoding matched the registry")
	}
	// Same vendor span, but pi32d now decodes something else: the recorded
	// evidence no longer describes what happened, so it must not apply.
	if _, ok := LookupSpecDefect("0c ff 5d 06 08 00", "0c ff"); ok {
		t.Error("registry applied despite the spec side having changed")
	}
}

func TestSpecDefectsAreNotAppliedAgainstGhidra(t *testing.T) {
	// pi32d vs Ghidra: both read the same specification, so a difference is
	// a genuine bug in one implementation and must never be excused.
	vendor := Listing{Name: "llvm-objdump", Insns: map[uint64]Insn{
		0: {Addr: 0, Bytes: "0c ff 5d 06 08 00", Text: "ifs (r0 > 1629) goto 16"},
	}}
	mine := Listing{Name: "pi32d", Insns: map[uint64]Insn{
		0: {Addr: 0, Bytes: "0c ff 5d 06", Text: "or [r0+0x30], #0xdd00000"},
	}}
	ghidra := Listing{Name: "ghidra", Insns: map[uint64]Insn{
		0: {Addr: 0, Bytes: "0c ff 5d 06 08 00", Text: "something else"},
	}}

	againstVendor := Compare(vendor, mine)
	if len(againstVendor.Conflicts) != 0 {
		t.Errorf("against the vendor this is a known over-match, not a conflict: %v",
			againstVendor.Conflicts)
	}
	if len(againstVendor.Overmatches) != 1 {
		t.Errorf("expected 1 recorded over-match, got %d", len(againstVendor.Overmatches))
	}
	if againstVendor.Agree() {
		t.Error("Agree() must stay false: the vendor and pi32d really do differ")
	}
	if !againstVendor.Sound() {
		t.Error("Sound() should hold: there is no unexplained decoder disagreement")
	}

	againstGhidra := Compare(mine, ghidra)
	if len(againstGhidra.Overmatches) != 0 {
		t.Error("the registry was applied to a pi32d-vs-Ghidra comparison")
	}
	if len(againstGhidra.Conflicts) != 1 {
		t.Errorf("a pi32d/Ghidra difference must be a hard conflict, got %d",
			len(againstGhidra.Conflicts))
	}
	if againstGhidra.Sound() {
		t.Error("Sound() must be false when pi32d and Ghidra differ")
	}
}

func TestRecordedSpansReallyDescribeAnOvermatch(t *testing.T) {
	for _, d := range KnownSpecDefects() {
		if !d.IsOvermatch() {
			t.Errorf("defect %q: spec span %q is not a strict byte-aligned prefix "+
				"of the vendor span, so this is not an over-match",
				d.Bytes, d.SpecBytes)
		}
	}
}
