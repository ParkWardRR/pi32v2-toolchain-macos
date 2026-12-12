// SPDX-License-Identifier: BlueOak-1.0.0

package xcheck

import (
	"fmt"
	"strings"
)

// SpecDefect records an encoding where the ghidra-jieli SLEIGH specification
// disagrees with the vendor's own toolchain, and where pi32d has been shown to
// follow the specification faithfully.
//
// # Why this list exists, and why it is dangerous
//
// pi32d's contract is "decode exactly what the SLEIGH specification says".
// When pi32d and llvm-objdump disagree, there are two possibilities, and they
// have opposite consequences:
//
//   - pi32d is wrong. A bug in this repository. Must be fixed.
//   - the specification is wrong. A bug upstream. pi32d reproducing it is
//     correct behaviour, however unhelpful.
//
// Only one thing distinguishes them: Ghidra. Ghidra reads the same .slaspec
// through a completely separate implementation, so if Ghidra produces the same
// bytes as pi32d, the specification really does say what pi32d decoded, and
// the fault is upstream.
//
// A list like this is exactly the mechanism by which a decoder bug gets
// quietly reclassified as somebody else's problem. Three rules keep it honest:
//
//  1. An entry requires `Verified` to name a reproducer committed under
//     tests/corpus/, so the claim can be re-checked by anyone.
//  2. The match is on the exact first halfword *and* the exact byte string,
//     not a pattern. A new encoding never lands in here by accident.
//  3. `pi32v2ctl verify -with-ghidra` re-proves every entry from scratch; it
//     does not consult this list. The list only annotates the fast path.
type SpecDefect struct {
	// Bytes is the exact byte string, as the vendor's decoder spans it.
	Bytes string
	// SpecBytes is the shorter span the specification claims. Recorded
	// explicitly, and matched exactly, so that a decoder whose answer has
	// drifted to some third reading is reported rather than excused.
	SpecBytes string
	// SpecSays is what the SLEIGH spec (hence pi32d and Ghidra) decodes.
	SpecSays string
	// VendorSays is what llvm-objdump decodes.
	VendorSays string
	// Kind describes how the spec is wrong.
	Kind string
	// Verified names the committed reproducer proving Ghidra agrees with
	// pi32d, i.e. that the defect really is in the specification.
	Verified string
}

// knownSpecDefects are over-matches: the specification claims an encoding
// that actually belongs to a different, longer instruction. Unlike a coverage
// gap, both decoders produce *something*, so this cannot be detected by
// absence -- it has to be enumerated.
var knownSpecDefects = []SpecDefect{
	{
		Bytes:      "0c ff 5d 06 08 00",
		SpecBytes:  "0c ff 5d 06",
		SpecSays:   "or [r0+0x30], #0xdd00000 (4 bytes)",
		VendorSays: "ifs (r0 > 1629) goto 16 (6 bytes)",
		Kind: "over-match: pi32v2_ins_logicops.sinc's " +
			"`or [eregA+offset], #packedimm12` form constrains halfword 1 " +
			"only through the packedimm12 subtable. Some halfword-1 values " +
			"satisfy a packedimm12 production while really belonging to a " +
			"6-byte compare-and-branch, which the spec has no form for at " +
			"all (see the coverage-gap list for 0xff0c).",
		Verified: "tests/corpus/spec-overmatch-ff0c.bin",
	},
}

// LookupSpecDefect returns the recorded defect for a byte string, if any.
// Matching is on the full span both decoders disagree about, so a near-miss
// encoding is reported as an ordinary conflict rather than silently excused.
// Both spans must match exactly. Matching the vendor side alone would excuse
// any future pi32d answer at that address, including a genuinely wrong one.
func LookupSpecDefect(vendorBytes, specBytes string) (SpecDefect, bool) {
	v, s := normalizeHex(vendorBytes), normalizeHex(specBytes)
	for _, d := range knownSpecDefects {
		if normalizeHex(d.Bytes) == v && normalizeHex(d.SpecBytes) == s {
			return d, true
		}
	}
	return SpecDefect{}, false
}

// IsOvermatch reports whether the recorded spans really describe an
// over-match: the specification claiming a strict prefix of the instruction
// the vendor decodes. Checked by test rather than assumed.
func (d SpecDefect) IsOvermatch() bool {
	v, s := normalizeHex(d.Bytes), normalizeHex(d.SpecBytes)
	return len(s) < len(v) && strings.HasPrefix(v, s+" ")
}

// KnownSpecDefects exposes the registry for documentation and tests.
func KnownSpecDefects() []SpecDefect { return knownSpecDefects }

// String renders a defect for a report.
func (d SpecDefect) String() string {
	return fmt.Sprintf("%s: spec %s / vendor %s", d.Bytes, d.SpecSays, d.VendorSays)
}
