// SPDX-License-Identifier: BlueOak-1.0.0

// Package xcheck compares two independent decodings of the same bytes.
//
// # What is compared, and what deliberately is not
//
// Compared: instruction boundaries and operand values. Every address, and
// the exact byte span each decoder claims for the instruction there. A
// disagreement means one of them has an instruction length wrong, which
// desynchronises everything after it — the failure that silently corrupts a
// whole listing rather than producing one obviously bad line.
//
// Not compared: mnemonic spelling. The decoders use different syntax by
// design:
//
//	llvm-objdump   r0 = r1 + r0        r1 = r0 >> 5
//	pi32d          add r0, r1, r0      lsr r1, r0, 0x5
//	ghidra         add r0,r1,r0        lsr r1,r0,0x5
//
// Normalising any of those into another would mean encoding one tool's
// opinion of the other, which is how a cross-check turns into a tautology.
package xcheck

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Insn is one decoded instruction from one decoder.
type Insn struct {
	Addr  uint64
	Bytes string // canonical lowercase hex, space separated
	Text  string
}

// Listing maps address to instruction, as one decoder saw it.
type Listing struct {
	Name  string
	Insns map[uint64]Insn
}

// Addrs returns the sorted addresses in the listing.
func (l Listing) Addrs() []uint64 {
	out := make([]uint64, 0, len(l.Insns))
	for a := range l.Insns {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// objdumpLine matches llvm-objdump's disassembly output:
//
//	16: c1 ff 00 80 c0 01            	r1 = 29392896
var objdumpLine = regexp.MustCompile(`^\s+([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2} )+)\s*\t+(.*)$`)

// ParseObjdump reads `llvm-objdump -d` output.
func ParseObjdump(r io.Reader) (Listing, error) {
	l := Listing{Name: "llvm-objdump", Insns: map[uint64]Insn{}}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for s.Scan() {
		m := objdumpLine.FindStringSubmatch(s.Text())
		if m == nil {
			continue
		}
		addr, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			continue
		}
		l.Insns[addr] = Insn{
			Addr:  addr,
			Bytes: normalizeHex(m[2]),
			Text:  strings.TrimSpace(m[3]),
		}
	}
	return l, s.Err()
}

// ParsePiped reads the `TAG|addr|bytes|text` form that both pi32d --xcheck
// and the retired DumpAsm.java emit.
func ParsePiped(r io.Reader, name string) (Listing, error) {
	l := Listing{Name: name, Insns: map[uint64]Insn{}}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for s.Scan() {
		parts := strings.Split(strings.TrimSpace(s.Text()), "|")
		if len(parts) != 4 {
			continue
		}
		addr, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 16, 64)
		if err != nil {
			continue
		}
		l.Insns[addr] = Insn{
			Addr:  addr,
			Bytes: normalizeHex(parts[2]),
			Text:  strings.TrimSpace(parts[3]),
		}
	}
	return l, s.Err()
}

// normalizeHex lowercases and single-spaces a byte list so the two decoders'
// formatting differences cannot masquerade as a boundary disagreement.
func normalizeHex(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// UnknownText is what pi32d prints for an encoding no form matches.
const UnknownText = "<unknown>"

// IsUnknown reports whether a decoder declined to decode this instruction.
func (i Insn) IsUnknown() bool {
	return strings.Contains(i.Text, UnknownText)
}

// Gap is an encoding one decoder understands and the other does not.
//
// This is a different thing from a boundary conflict and must not be
// reported as one. A conflict means two decoders both claim to know an
// instruction and disagree about how long it is, which means at least one is
// wrong. A gap means the SLEIGH specification has no form for an encoding
// the vendor's own compiler emits — a finding about the specification, to be
// reported upstream, not a bug in a decoder derived faithfully from it.
//
// Gaps still desynchronise a listing, because the decoder that does not
// recognise the encoding realigns at the next halfword while the other skips
// the whole instruction. The addresses that differ as a result are attributed
// to the gap rather than counted as further disagreements.
type Gap struct {
	Addr      uint64
	Bytes     string // as the decoder that *did* decode it saw them
	Text      string
	MissingIn string // the decoder that declined
}

// Result is the outcome of comparing two listings.
type Result struct {
	A, B   Listing
	Common []uint64
	OnlyA  []uint64
	OnlyB  []uint64

	// Conflicts are addresses both decoders claim to know, with different
	// byte spans. These are real disagreements.
	Conflicts []uint64

	// Gaps are encodings one decoder could not decode at all.
	Gaps []Gap

	// Overmatches are encodings where the SLEIGH specification claims a
	// shorter instruction than the vendor's toolchain, and where Ghidra has
	// been shown to agree with pi32d. See [SpecDefect].
	Overmatches []Overmatch
}

// Overmatch is a recorded upstream specification over-match at an address.
type Overmatch struct {
	Addr   uint64
	Defect SpecDefect
}

// vendorIs reports whether a listing name denotes the vendor's own toolchain,
// the only reference against which a specification defect can be claimed.
func vendorIs(name string) bool {
	return strings.Contains(strings.ToLower(name), "objdump")
}

// Agree reports whether the two decoders agree wherever both claim to know
// the instruction. Coverage gaps do not count: see [Gap].
func (r Result) Agree() bool {
	return len(r.Conflicts) == 0 && len(r.Gaps) == 0 &&
		len(r.Overmatches) == 0 && len(r.OnlyA) == 0 && len(r.OnlyB) == 0
}

// Sound reports whether there is any genuine decoder disagreement, ignoring
// specification coverage gaps and the resynchronisation they cause.
func (r Result) Sound() bool {
	return len(r.Conflicts) == 0
}

// Compare diffs two listings on boundaries.
func Compare(a, b Listing) Result {
	r := Result{A: a, B: b}

	// Addresses reachable only because a gap desynchronised one sweep are
	// attributed to that gap, not counted as independent findings.
	gapSpans := map[uint64]uint64{} // start -> end (exclusive)

	for _, addr := range a.Addrs() {
		ia := a.Insns[addr]
		ib, ok := b.Insns[addr]
		if !ok {
			r.OnlyA = append(r.OnlyA, addr)
			continue
		}
		if ia.IsUnknown() || ib.IsUnknown() {
			missing, known := b.Name, ia
			if ib.IsUnknown() && !ia.IsUnknown() {
				missing, known = b.Name, ia
			} else if ia.IsUnknown() && !ib.IsUnknown() {
				missing, known = a.Name, ib
			} else {
				// Both declined: they agree, there is nothing to report.
				r.Common = append(r.Common, addr)
				continue
			}
			r.Gaps = append(r.Gaps, Gap{
				Addr:      addr,
				Bytes:     known.Bytes,
				Text:      known.Text,
				MissingIn: missing,
			})
			gapSpans[addr] = addr + uint64(len(strings.Fields(known.Bytes)))
			continue
		}
		r.Common = append(r.Common, addr)
		if ia.Bytes != ib.Bytes {
			// A recorded upstream over-match is only meaningful when one
			// side really is the vendor's toolchain. Comparing pi32d
			// against Ghidra, both sides read the same specification, so
			// any difference there is a genuine bug in one of them and
			// must never be excused by the registry.
			if vendorIs(a.Name) {
				if d, ok := LookupSpecDefect(ia.Bytes, ib.Bytes); ok {
					r.Overmatches = append(r.Overmatches, Overmatch{Addr: addr, Defect: d})
					gapSpans[addr] = addr + uint64(len(strings.Fields(ia.Bytes)))
					continue
				}
			}
			r.Conflicts = append(r.Conflicts, addr)
		}
	}

	for _, addr := range b.Addrs() {
		if _, ok := a.Insns[addr]; !ok {
			r.OnlyB = append(r.OnlyB, addr)
		}
	}

	// Drop one-sided addresses that fall inside a gap's span: they exist
	// only because the other decoder stepped over those bytes.
	inGap := func(addr uint64) bool {
		for start, end := range gapSpans {
			if addr > start && addr < end {
				return true
			}
		}
		return false
	}
	r.OnlyA = filterAddrs(r.OnlyA, inGap)
	r.OnlyB = filterAddrs(r.OnlyB, inGap)

	sort.Slice(r.OnlyB, func(i, j int) bool { return r.OnlyB[i] < r.OnlyB[j] })
	return r
}

func filterAddrs(in []uint64, drop func(uint64) bool) []uint64 {
	out := in[:0]
	for _, a := range in {
		if !drop(a) {
			out = append(out, a)
		}
	}
	return out
}

// Report writes the side-by-side table and the verdict.
func (r Result) Report(w io.Writer, sampleRows int) {
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %8s  %-17s  %-28s  %s\n", "addr", "bytes", r.A.Name, r.B.Name)
	fmt.Fprintf(w, "  %8s  %-17s  %-28s  %s\n",
		strings.Repeat("-", 8), strings.Repeat("-", 17),
		strings.Repeat("-", 28), strings.Repeat("-", 28))

	shown := r.Common
	if sampleRows > 0 && len(shown) > sampleRows {
		shown = shown[:sampleRows]
	}
	for _, a := range shown {
		fmt.Fprintf(w, "  %08x  %-17s  %-28s  %s\n",
			a, r.A.Insns[a].Bytes, r.A.Insns[a].Text, r.B.Insns[a].Text)
	}
	if len(r.Common) > len(shown) {
		fmt.Fprintf(w, "  ... %d more\n", len(r.Common)-len(shown))
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %-22s %d instructions\n", r.A.Name+" decoded", len(r.A.Insns))
	fmt.Fprintf(w, "  %-22s %d instructions\n", r.B.Name+" decoded", len(r.B.Insns))
	fmt.Fprintf(w, "  %-22s %d\n", "addresses in both", len(r.Common))
	fmt.Fprintf(w, "  %-22s %d/%d\n", "byte spans identical",
		len(r.Common)-len(r.Conflicts), len(r.Common))

	if len(r.Gaps) > 0 {
		fmt.Fprintf(w, "  %-22s %d\n", "spec coverage gaps", len(r.Gaps))
	}
	if len(r.Overmatches) > 0 {
		fmt.Fprintf(w, "  %-22s %d\n", "spec over-matches", len(r.Overmatches))
	}

	if len(r.OnlyA) > 0 {
		fmt.Fprintf(w, "\n  ONLY %s found these: %s\n", r.A.Name, hexList(r.OnlyA, 12))
	}
	if len(r.OnlyB) > 0 {
		fmt.Fprintf(w, "\n  ONLY %s found these: %s\n", r.B.Name, hexList(r.OnlyB, 12))
	}

	if len(r.Gaps) > 0 {
		fmt.Fprintf(w, "\n  SPECIFICATION COVERAGE GAPS — encodings the SLEIGH spec has no\n")
		fmt.Fprintf(w, "  form for, which %s nonetheless emits. A finding for upstream,\n", r.A.Name)
		fmt.Fprintf(w, "  not a decoder disagreement:\n")
		for i, g := range r.Gaps {
			if i >= 8 {
				fmt.Fprintf(w, "    ... and %d more\n", len(r.Gaps)-8)
				break
			}
			fmt.Fprintf(w, "    %08x  %-17s  %-28s  not decoded by %s\n",
				g.Addr, g.Bytes, g.Text, g.MissingIn)
		}
	}

	if len(r.Overmatches) > 0 {
		fmt.Fprintf(w, "\n  SPECIFICATION OVER-MATCHES — the SLEIGH spec claims a shorter\n")
		fmt.Fprintf(w, "  instruction than %s does here. Ghidra, reading the same spec\n", r.A.Name)
		fmt.Fprintf(w, "  through a separate implementation, agrees with %s, so the\n", r.B.Name)
		fmt.Fprintf(w, "  specification is at fault rather than this decoder:\n")
		for _, o := range r.Overmatches {
			fmt.Fprintf(w, "    %08x  spec: %s\n", o.Addr, o.Defect.SpecSays)
			fmt.Fprintf(w, "    %8s  vendor: %s\n", "", o.Defect.VendorSays)
			fmt.Fprintf(w, "    %8s  evidence: %s\n", "", o.Defect.Verified)
		}
	}

	if len(r.Conflicts) > 0 {
		fmt.Fprintf(w, "\n  INSTRUCTION LENGTH DISAGREEMENT — both decoders claim to know these\n")
		fmt.Fprintf(w, "  and disagree, so at least one is wrong. The listing desynchronises here:\n")
		for i, a := range r.Conflicts {
			if i >= 8 {
				break
			}
			fmt.Fprintf(w, "    %08x  %s %q vs %s %q\n",
				a, r.A.Name, r.A.Insns[a].Bytes, r.B.Name, r.B.Insns[a].Bytes)
		}
	}

	fmt.Fprintln(w)
	switch {
	case r.Agree():
		fmt.Fprintf(w, "  RESULT: %s and %s agree on all %d instruction boundaries.\n",
			r.A.Name, r.B.Name, len(r.Common))
	case r.Sound():
		fmt.Fprintf(w, "  RESULT: no decoder disagreement — %s and %s agree on all %d\n",
			r.A.Name, r.B.Name, len(r.Common))
		fmt.Fprintf(w, "          boundaries they both decode, with %d specification coverage\n", len(r.Gaps))
		fmt.Fprintf(w, "          gap(s) and %d over-match(es) listed above.\n", len(r.Overmatches))
	default:
		fmt.Fprintf(w, "  RESULT: DISAGREEMENT. Do not trust a listing past the first one.\n")
	}
}

// UncoveredOpcodes summarises gaps by their first halfword, which is what
// identifies the missing form. Suitable for an upstream report.
func (r Result) UncoveredOpcodes() map[string]int {
	out := map[string]int{}
	for _, g := range r.Gaps {
		f := strings.Fields(g.Bytes)
		if len(f) < 2 {
			continue
		}
		// Little-endian first halfword.
		out[f[1]+f[0]]++
	}
	return out
}

func hexList(addrs []uint64, max int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, a := range addrs {
		if i >= max {
			fmt.Fprintf(&b, " ...+%d", len(addrs)-max)
			break
		}
		if i > 0 {
			b.WriteString(" ")
		}
		fmt.Fprintf(&b, "%#x", a)
	}
	b.WriteByte(']')
	return b.String()
}
