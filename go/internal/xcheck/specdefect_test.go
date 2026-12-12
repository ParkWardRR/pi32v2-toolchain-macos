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
	// Tests run from go/internal/xcheck; the reproducer paths are relative
	// to the repository root.
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range KnownSpecDefects() {
		if d.Verified == "" {
			t.Errorf("defect %s has no reproducer; it cannot be re-checked", d.Key())
			continue
		}
		path := filepath.Join(root, d.Verified)
		fi, err := os.Stat(path)
		if err != nil {
			t.Errorf("defect %s cites %s, which is missing: %v", d.Key(), d.Verified, err)
			continue
		}
		if fi.Size() == 0 {
			t.Errorf("defect %s cites %s, which is empty", d.Key(), d.Verified)
		}
	}
}

func TestEverySpecDefectIsFullyDescribed(t *testing.T) {
	for _, d := range KnownSpecDefects() {
		if d.Halfword == "" || d.SpecMnemonic == "" {
			t.Errorf("defect %s is not keyed on both opcode and mnemonic", d.Key())
		}
		if d.SpecSays == "" || d.VendorSays == "" {
			t.Errorf("defect %s does not record both readings", d.Key())
		}
		if d.SpecSays == d.VendorSays {
			t.Errorf("defect %s records identical readings, so it is not a defect", d.Key())
		}
		if !strings.Contains(d.Kind, "over-match") {
			t.Errorf("defect %s: Kind should classify it; got %q", d.Key(), d.Kind)
		}
		if got := normalizeHex(d.Halfword); len(strings.Fields(got)) != 2 {
			t.Errorf("defect %s: Halfword %q is not two bytes", d.Key(), d.Halfword)
		}
	}
}

func TestLookupSpecDefectMatchesEveryImmediateOfTheOvermatchingForm(t *testing.T) {
	// The defect is a property of the form, so it must be recognised across
	// the operand range -- not just for the one encoding first observed.
	for _, c := range []struct{ vendor, spec string }{
		{"0c ff 11 0a 07 00", "0c ff 11 0a"},
		{"0c ff cf 05 08 00", "0c ff cf 05"},
		{"0c ff 5d 06 08 00", "0c ff 5d 06"},
		{"0c ff c8 08 07 00", "0c ff c8 08"},
	} {
		d, ok := LookupSpecDefect(
			Insn{Bytes: c.vendor, Text: "ifs (r0 > 1629) goto 16"},
			Insn{Bytes: c.spec, Text: "or [r0+0x30], #0xdd00000"},
		)
		if !ok {
			t.Errorf("%s was not recognised as the known ff0c over-match", c.spec)
			continue
		}
		if !strings.Contains(d.VendorSays, "ifs") {
			t.Errorf("wrong defect returned for %s: %s", c.spec, d)
		}
	}
}

func TestLookupSpecDefectRejectsThingsItMustNotExcuse(t *testing.T) {
	ifs := "ifs (r0 > 1629) goto 16"
	or := "or [r0+0x30], #0xdd00000"

	cases := []struct {
		name         string
		vendor, spec Insn
	}{{
		name:   "a different opcode",
		vendor: Insn{Bytes: "0d ff 5d 06 08 00", Text: ifs},
		spec:   Insn{Bytes: "0d ff 5d 06", Text: or},
	}, {
		name: "the same opcode but a different spec form, which would be a " +
			"genuine new bug rather than this defect",
		vendor: Insn{Bytes: "0c ff 5d 06 08 00", Text: ifs},
		spec:   Insn{Bytes: "0c ff 5d 06", Text: "and r0, r1"},
	}, {
		name: "pi32d claiming a *longer* span than the vendor, which is not " +
			"an over-match at all",
		vendor: Insn{Bytes: "0c ff 5d 06", Text: ifs},
		spec:   Insn{Bytes: "0c ff 5d 06 08 00", Text: or},
	}, {
		name:   "equal spans, i.e. only the text differs",
		vendor: Insn{Bytes: "0c ff 5d 06", Text: ifs},
		spec:   Insn{Bytes: "0c ff 5d 06", Text: or},
	}, {
		name: "a prefix that is not byte-aligned",
		// "0c ff 5" is a textual prefix of "0c ff 5d ..." but not a byte
		// boundary; accepting it would make the check meaningless.
		vendor: Insn{Bytes: "0c ff 5d 06 08 00", Text: ifs},
		spec:   Insn{Bytes: "0c ff 5", Text: or},
	}}

	for _, c := range cases {
		if _, ok := LookupSpecDefect(c.vendor, c.spec); ok {
			t.Errorf("registry wrongly excused %s", c.name)
		}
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
