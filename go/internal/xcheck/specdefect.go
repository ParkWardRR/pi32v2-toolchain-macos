// SPDX-License-Identifier: BlueOak-1.0.0

package xcheck

import (
	"fmt"
	"strings"
)

// SpecDefect records an opcode where the ghidra-jieli SLEIGH specification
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
// quietly reclassified as somebody else's problem. These rules keep it honest:
//
//  1. An entry is scoped to one first halfword and one specification
//     mnemonic. It cannot excuse a disagreement elsewhere in the ISA.
//  2. The specification's span must be a strict, byte-aligned prefix of the
//     vendor's. That is what "over-match" means; anything else is a conflict.
//  3. `Verified` must name a reproducer committed under tests/corpus/, so
//     the claim can be re-checked by anyone.
//  4. `pi32v2ctl verify -with-ghidra` re-proves entries from scratch and
//     never consults this list. The list only annotates the fast path, and
//     is never applied to a pi32d-versus-Ghidra comparison.
//
// An entry is deliberately *not* keyed on the full byte string. The defect is
// a property of the over-matching form, so it reaches every immediate operand
// that form accepts -- 22 distinct encodings turned up in a single 1200
// program fuzz run. Enumerating them individually would mean a growing list
// that still says the same thing, and would hide how wide the defect is.
type SpecDefect struct {
	// Halfword is the first halfword, formatted as the two bytes appear in
	// a listing (little-endian, so `0c ff` is halfword 0xff0c).
	Halfword string
	// SpecMnemonic is the mnemonic the specification produces here. Part of
	// the key: a *different* form matching this opcode is not this defect.
	SpecMnemonic string
	// SpecSays and VendorSays describe the two readings, for the report.
	SpecSays   string
	VendorSays string
	// Kind explains how the specification is wrong.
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
		Halfword:     "0c ff",
		SpecMnemonic: "or",
		SpecSays:     "or [r0+0x30], #<imm> (4 bytes)",
		VendorSays:   "ifs (r0 > <imm>) goto <target> (6 bytes)",
		Kind: "over-match: pi32v2_ins_logicops.sinc's " +
			"`or [eregA+offset], #packedimm12` form constrains halfword 1 " +
			"only through the packedimm12 subtable. Many halfword-1 values " +
			"satisfy some packedimm12 production while really belonging to " +
			"a 6-byte signed compare-and-branch, which the specification " +
			"has no form for at all -- 0xff0c also appears in the " +
			"coverage-gap list for exactly that reason.",
		Verified: "tests/corpus/spec-overmatch-ff0c.bin",
	},
}

// LookupSpecDefect reports whether a disagreement is a recorded upstream
// over-match. Both the opcode and the specification's mnemonic must match,
// and the specification's span must be a strict byte-aligned prefix of the
// vendor's -- so a decoder whose answer has drifted to some third reading is
// reported as a conflict rather than excused.
func LookupSpecDefect(vendor, spec Insn) (SpecDefect, bool) {
	v, s := normalizeHex(vendor.Bytes), normalizeHex(spec.Bytes)
	if !isStrictBytePrefix(v, s) {
		return SpecDefect{}, false
	}
	for _, d := range knownSpecDefects {
		if !strings.HasPrefix(s, normalizeHex(d.Halfword)) {
			continue
		}
		if mnemonicOf(spec.Text) != d.SpecMnemonic {
			continue
		}
		return d, true
	}
	return SpecDefect{}, false
}

// isStrictBytePrefix reports whether `spec` is a shorter, byte-aligned prefix
// of `vendor`. Both are space-separated lowercase hex bytes.
func isStrictBytePrefix(vendor, spec string) bool {
	return len(spec) < len(vendor) && strings.HasPrefix(vendor, spec+" ")
}

// mnemonicOf takes the first whitespace-separated word of a disassembly line.
func mnemonicOf(text string) string {
	f := strings.Fields(text)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// KnownSpecDefects exposes the registry for documentation and tests.
func KnownSpecDefects() []SpecDefect { return knownSpecDefects }

// String renders a defect for a report.
func (d SpecDefect) String() string {
	return fmt.Sprintf("halfword %s (%s): spec %s / vendor %s",
		d.Halfword, d.SpecMnemonic, d.SpecSays, d.VendorSays)
}

// Key identifies a defect for counting.
func (d SpecDefect) Key() string { return d.Halfword + " " + d.SpecMnemonic }
