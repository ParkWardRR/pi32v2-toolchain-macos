// SPDX-License-Identifier: BlueOak-1.0.0

// Package derive reconstructs instruction forms from a disassembler's output.
//
// The SLEIGH specification is missing 1742 distinct instructions (see
// docs/SPEC-COVERAGE.md). Writing forms for them by hand would mean reading
// 1742 encodings out of llvm-mc and guessing at field layouts, which is both
// enormous and exactly the kind of work where a plausible guess is
// indistinguishable from a correct one until something downstream breaks.
//
// So it is derived instead, from the only complete description of the
// instruction set that exists: the vendor's own disassembler, treated as an
// oracle that can be asked about any encoding.
//
// # How a form is recovered
//
// Rendered disassembly carries the operand *values*. Flip one bit of an
// encoding, ask again, and whichever operand changed tells you that bit
// belongs to that operand's field — and by how much it changed, the bit's
// weight within it. Do that for every bit and the field layout falls out:
// contiguous or scattered, scaled or not, signed or not, all of it readable
// off the weights rather than assumed.
//
// That is a hypothesis, not a fact. A derived form is only accepted once it
// has reproduced llvm-mc's output on random encodings it was *not* derived
// from — see [Verify]. Forms that fail stay out of the table. The point of
// deriving rather than guessing is lost if the result is not then checked
// against the thing it was derived from.
package derive

import (
	"strconv"
	"strings"
)

// Slot is one operand position in a rendered instruction, as a value plus
// where it sat in the text.
type Slot struct {
	// Text is the operand exactly as rendered: "r12", "-1249", "0x30".
	Text string
	// Kind distinguishes a register from a plain number, since they encode
	// and render differently.
	Kind SlotKind
	// Num is the numeric value: the register number for a register, the
	// immediate's value for a number, the bitmap for a register list.
	Num int64
	// Rets is set on a [SlotList] whose rendering lists the return-address
	// register ahead of the bitmap. See [RenderRegList].
	Rets bool
	// Start and End bound the operand within the rendered text.
	Start, End int
}

// SlotKind says how an operand renders.
type SlotKind int

const (
	// SlotReg is a general register, rendered `r<n>`.
	SlotReg SlotKind = iota
	// SlotNum is a plain integer, decimal or hex.
	SlotNum
	// SlotList is a 16-bit register bitmap rendered as a brace-delimited
	// list. Unlike the other two it does not render as a single fixed-shape
	// token: see [RenderRegList].
	SlotList
)

func (k SlotKind) String() string {
	switch k {
	case SlotReg:
		return "reg"
	case SlotList:
		return "list"
	default:
		return "imm"
	}
}

// scanOperand finds the next operand at or after i, returning its bounds and
// kind. ok is false when none remains.
//
// This is hand-written rather than a regexp because `\b` is the wrong
// boundary here. Go's regexp has no lookbehind, and `_` counts as a word
// character, so `\br\d+\b` does not match either register in `r11_r10` — a
// register pair, which this instruction set uses for every 64-bit result.
// Silently failing to parse those would have merged genuinely different
// instructions into one form.
func scanOperand(s string, i int) (lo, hi int, kind SlotKind, ok bool) {
	for ; i < len(s); i++ {
		c := s[i]

		// A register: `r` or `R`, digits, not glued to an identifier. `rete`
		// and `rets` are register *names*, not `r` plus a number, and must
		// not match; `_` on either side is a pair separator and is fine.
		if (c == 'r' || c == 'R') && !alnum(prev(s, i)) {
			j := i + 1
			for j < len(s) && digit(s[j]) {
				j++
			}
			if j > i+1 && !identChar(at(s, j)) {
				return i, j, SlotReg, true
			}
		}

		// A hex literal, checked before decimal so `0x30` is one token.
		if c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') && !alnum(prev(s, i)) {
			j := i + 2
			for j < len(s) && hexDigit(s[j]) {
				j++
			}
			if j > i+2 && !identChar(at(s, j)) {
				return i, j, SlotNum, true
			}
		}

		// A decimal literal, taking a leading `-` with it: this syntax writes
		// a negative displacement as `[r3+-28]`, where the sign belongs to
		// the operand and not to the expression.
		start := i
		j := i
		if c == '-' && i+1 < len(s) && digit(s[i+1]) && !alnum(prev(s, i)) {
			j = i + 1
		}
		if digit(at(s, j)) && (j > start || !alnum(prev(s, start))) {
			for j < len(s) && digit(s[j]) {
				j++
			}
			if !identChar(at(s, j)) {
				return start, j, SlotNum, true
			}
		}
	}
	return 0, 0, 0, false
}

func at(s string, i int) byte {
	if i < 0 || i >= len(s) {
		return 0
	}
	return s[i]
}

func prev(s string, i int) byte {
	if i == 0 {
		return 0
	}
	return s[i-1]
}

func digit(c byte) bool    { return c >= '0' && c <= '9' }
func hexDigit(c byte) bool { return digit(c) || (c|0x20) >= 'a' && (c|0x20) <= 'f' }
func letter(c byte) bool   { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
func alnum(c byte) bool    { return digit(c) || letter(c) }

// identChar is what may not immediately follow an operand: another digit or a
// letter would mean the token was part of a longer name. `_` may follow,
// because that is the register-pair separator.
func identChar(c byte) bool { return alnum(c) }

// Rendering is one disassembly split into a template and its operands.
//
// The template is the text with each operand replaced by `{n}`, so two
// encodings of the same instruction produce the same template and differ only
// in their slots. That is what makes "same form" decidable.
type Rendering struct {
	// Template is the text with operands replaced by `{0}`, `{1}`, ...
	Template string
	// Slots are the operands, in the order they appear.
	Slots []Slot
}

// Parse splits a rendered disassembly into a template and its operands.
func Parse(text string) Rendering {
	var (
		out   strings.Builder
		slots []Slot
		last  int
	)
	for i := 0; i < len(text); {
		lo, hi, kind, ok := scanOperand(text, i)
		if !ok {
			break
		}
		writeLiteral(&out, text[last:lo])
		tok := text[lo:hi]

		s := Slot{Text: tok, Kind: kind, Start: lo, End: hi}
		switch {
		case kind == SlotReg:
			n, _ := strconv.ParseInt(tok[1:], 10, 64)
			s.Num = n
		case strings.HasPrefix(tok, "0x"), strings.HasPrefix(tok, "0X"):
			n, _ := strconv.ParseUint(tok[2:], 16, 64)
			s.Num = int64(n)
		default:
			n, _ := strconv.ParseInt(tok, 10, 64)
			s.Num = n
		}
		out.WriteString("{" + strconv.Itoa(len(slots)) + "}")
		slots = append(slots, s)
		last, i = hi, hi
	}
	writeLiteral(&out, text[last:])
	return Rendering{Template: out.String(), Slots: slots}
}

// writeLiteral copies text into a template, doubling any brace.
//
// This disassembly syntax prints register lists in braces — `[--sp] = {rets}`,
// `[--r0] = {}` — in 1642 of the 65536 leading halfwords. An undoubled brace
// would be indistinguishable from an operand placeholder, and `{0}` appearing
// literally would be substituted with an operand that does not exist.
func writeLiteral(out *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '{' || s[i] == '}' {
			out.WriteByte(s[i])
		}
		out.WriteByte(s[i])
	}
}

// SameForm reports whether two renderings are the same instruction differing
// only in operand values. Slot *kinds* must match too: a position that is a
// register in one and a number in the other is not the same operand.
func (r Rendering) SameForm(o Rendering) bool {
	if r.Template != o.Template || len(r.Slots) != len(o.Slots) {
		return false
	}
	for i := range r.Slots {
		if r.Slots[i].Kind != o.Slots[i].Kind {
			return false
		}
	}
	return true
}

// Render substitutes values back into a template, in the spelling llvm-mc
// used for each slot. A slot originally printed as hex is printed as hex, and
// one printed in decimal in decimal, because the comparison in [Verify] is
// against llvm-mc's own text.
// Substitution is a single left-to-right scan rather than a sequence of
// string replacements: a literal `{{0}}` in the template contains `{0}` as a
// substring, so replacing placeholders by search would corrupt it.
func (r Rendering) Render(vals []int64) string {
	var out strings.Builder
	t := r.Template
	for i := 0; i < len(t); {
		switch {
		case t[i] == '{' && i+1 < len(t) && t[i+1] == '{':
			out.WriteByte('{')
			i += 2
		case t[i] == '}' && i+1 < len(t) && t[i+1] == '}':
			out.WriteByte('}')
			i += 2
		case t[i] == '{':
			j := i + 1
			for j < len(t) && digit(t[j]) {
				j++
			}
			if j > i+1 && j < len(t) && t[j] == '}' {
				n, _ := strconv.Atoi(t[i+1 : j])
				if n < len(vals) && n < len(r.Slots) {
					out.WriteString(r.Slots[n].spell(vals[n]))
				}
				i = j + 1
				continue
			}
			out.WriteByte(t[i])
			i++
		default:
			out.WriteByte(t[i])
			i++
		}
	}
	return out.String()
}

// spell formats a value the way this slot was originally printed.
//
// Hex gets a lowercase `0x` and uppercase digits, which is not a guess: over
// all 65536 halfword-0 values against four fillers, llvm-mc printed 2124 hex
// literals with a letter digit, every one of them uppercase, and never a `0X`
// prefix or a negative hex literal. Getting this backwards silently rejected
// correct forms — a form whose immediate happened to render `0x1ee000` was
// thrown out for disagreeing with `0x1EE000`, which is the same number.
//
// The negative branch cannot be reached by anything the oracle has been seen
// to print, but a signed field spelled in hex would otherwise come out as
// `0x-5`, so it is handled rather than left to produce nonsense.
func (s Slot) spell(v int64) string {
	switch {
	case s.Kind == SlotList:
		return RenderRegList(uint16(v), s.Rets)
	case s.Kind == SlotReg:
		return "r" + strconv.FormatInt(v, 10)
	case strings.HasPrefix(s.Text, "0x"), strings.HasPrefix(s.Text, "0X"):
		if v < 0 {
			return "-0x" + strings.ToUpper(strconv.FormatInt(-v, 16))
		}
		return "0x" + strings.ToUpper(strconv.FormatInt(v, 16))
	default:
		return strconv.FormatInt(v, 10)
	}
}
