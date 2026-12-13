// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
)

// Not every operand is the sum of its bits' weights, and the linear model in
// fields.go cannot express the ones that are not. Nineteen derived forms
// failed verification for exactly that reason, all of them reading a twelve
// bit field in halfword 1 that encodes a 32-bit constant.
//
// That encoding is not a mystery. It is ARM's ThumbExpandImm, bit for bit: a
// byte, and four bits saying where to put it. The specification knows it too,
// as `packedimm12` in pi32v2.slaspec — but not quite correctly, which is how
// the shape of the thing became clear. See the divergence note below.
//
// The rule is implemented here from the vendor assembler's behaviour, which
// was measured, and cross-read against both the specification's text and
// ThumbExpandImm. Forms using it are then verified like every other form: they
// must reproduce the oracle's output on random encodings or they are dropped,
// so a misreading cannot slip through.

// PackedRule names a non-linear operand decoding.
type PackedRule string

const (
	// PackedNone means the operand uses the linear weight model.
	PackedNone PackedRule = ""
	// Packed12 is the twelve-bit expanded immediate: a 32-bit constant built
	// from a byte and a 4-bit selector.
	Packed12 PackedRule = "packed12"
	// NotPacked12 is the same encoding complemented, used by the bit-clear
	// instructions.
	NotPacked12 PackedRule = "notpacked12"
)

// Divergence from pi32v2.slaspec, found while deriving these forms and
// confirmed against the vendor assembler.
//
// The specification writes five productions for packedimm12, keyed on the
// selector. Two of them are wrong, in a way that reads as a single mislabelled
// case:
//
//	selector 1  spec: (b<<24)|(b<<8)   vendor: (b<<16)|b
//	selector 2  spec: no production    vendor: (b<<24)|(b<<8)
//
// The value the specification gives for selector 1 is the one that belongs to
// selector 2, and selector 2 has no production at all. Measured directly, with
// b = 0xAB at halfword 0 = 0xef80:
//
//	sel 0  ->  0xAB        sel 1  ->  0xAB00AB
//	sel 2  ->  0xAB00AB00  sel 3  ->  0xABABABAB
//
// which is ThumbExpandImm's progression exactly — one byte, two bytes sixteen
// apart, the same pair shifted up eight, then all four. The specification's
// selector-1 value breaks that progression and duplicates selector 2's.
//
// So an encoding with selector 1 disassembles to the wrong constant, and one
// with selector 2 does not disassemble at all. notpackedimm12 repeats both
// mistakes.
//
// Separately, notpackedimm12's p-code disagrees with its own disassembly text
// for five of its six productions: they complement in the disassembly action
// and complement again in the p-code, so the text shows the complement while
// the semantics use the original. The sixth, selector 0, complements once. At
// most one of those two behaviours can be intended.
//
// Neither of these is worked around here. This file implements what the
// hardware's assembler does; the specification's text is quoted above so the
// difference is on the record rather than silently smoothed over.

// EvalPacked decodes a twelve-bit expanded immediate from a halfword.
//
// Bits 0..7 are the byte and bits 8..11 the selector. When bits 10..11 are
// zero, bits 8..9 choose a replication pattern. Otherwise the byte gets its
// top bit set and is placed by a shift, with bits 10..11 choosing the byte
// position and bits 7..9 the fine adjustment — the specification names these
// fields imm1623, imm2427, imm1622, imm2325 and imm2627, after their positions
// in the 32-bit instruction word.
//
// The rule is total: every one of the 4096 values decodes.
func EvalPacked(rule PackedRule, hw uint16) int64 {
	b := uint32(hw & 0x00ff)          // imm1623
	sel := (hw >> 8) & 0x0f           // imm2427
	low7 := uint32(hw & 0x007f)       // imm1622
	adj := uint32((hw >> 7) & 0x7)    // imm2325
	place := uint32((hw >> 10) & 0x3) // imm2627

	var res uint32
	if place == 0 {
		switch sel {
		case 0:
			res = b
		case 1:
			res = b<<16 | b
		case 2:
			res = b<<24 | b<<8
		default: // 3
			res = b<<24 | b<<16 | b<<8 | b
		}
	} else {
		// place 1 puts the byte in byte 3, 2 in byte 2, 3 in byte 1, and adj
		// then shifts it down. The left shift happens first and cannot
		// overflow, since 0x80|low7 is at most 0xff.
		res = ((0x80 | low7) << (8 * (4 - place))) >> adj
	}
	if rule == NotPacked12 {
		res = ^res
	}
	return int64(res)
}

// packedRules is what a failed linear derivation will try, in order.
var packedRules = []PackedRule{Packed12, NotPacked12}

// PackedWidth is how many bits of its halfword an expanded immediate reads:
// bits 0..11, the twelve the name refers to. Bits 12..15 belong to other
// operands.
const PackedWidth = 12

// packedHalfword is where the field lives. Every instruction that uses it is
// at least four bytes long and reads it from the second halfword.
const packedHalfword = 1

// packedTarget finds the operand that might be an expanded immediate.
//
// It returns the index of the field over the twelve bits, and any bits outside
// them that feed the same operand. Those extra bits are not part of the
// immediate — the field is twelve bits wide by definition — so they are mode
// bits, selecting how those twelve are read. The caller splits the form on
// them rather than trying to fold them in.
//
// target is -1 when the form's shape rules the rule out, with why saying so.
func packedTarget(f *Form) (target int, modeBits []int, why string) {
	if f.Len < 4 {
		return -1, nil, "too short to hold an expanded immediate"
	}
	target = -1
	for i, fl := range f.Fields {
		var in bool
		var outside []int
		for b := range fl.Weights {
			if b/16 == packedHalfword && b%16 < PackedWidth {
				in = true
			} else {
				outside = append(outside, b)
			}
		}
		if !in {
			continue
		}
		if target >= 0 {
			return -1, nil, "two operands draw from the expanded immediate's bits"
		}
		if fl.Kind != SlotNum {
			return -1, nil, "the operand over the expanded immediate's bits is not a number"
		}
		target, modeBits = i, outside
	}
	if target < 0 {
		return -1, nil, "no operand draws from the expanded immediate's bits"
	}
	sort.Ints(modeBits)
	return target, modeBits, ""
}

// TryPacked retries a form whose linear derivation failed verification,
// modelling one immediate operand as an expanded immediate instead.
//
// proto is the rejected form, with the fields the linear derivation produced.
// The retry applies only when the shape fits: the instruction reaches
// halfword 1, exactly one numeric operand draws from that halfword's low
// twelve bits, and no other operand draws from them. Anything else is left
// rejected rather than guessed at.
//
// The twelve bits are released from the form's mask, since the rule accounts
// for all of them. That matters: the linear derivation will have pinned some
// of them as opcode bits — a bit that on its own produced a different
// instruction, or none — and those are exactly the bits the rule explains. If
// releasing them is wrong, [Verify] rejects the form for having too wide a
// mask, so the widening is checked rather than assumed.
func TryPacked(o Oracle, proto *Form, samples int, rng *rand.Rand) (*Form, string) {
	target, modeBits, why := packedTarget(proto)
	if target < 0 {
		return nil, why
	}
	if len(modeBits) > 0 {
		// Left to the caller to split on, since each side may read the twelve
		// bits a different way — and one side may not be an expanded immediate
		// at all.
		return nil, fmt.Sprintf("%d bits outside the twelve feed the same operand",
			len(modeBits))
	}
	const hw = packedHalfword
	const lowBits = 1<<PackedWidth - 1

	var reasons []string
	for _, rule := range packedRules {
		f := &Form{
			Mask:        proto.Mask,
			Value:       proto.Value,
			Len:         proto.Len,
			Render:      proto.Render,
			Example:     proto.Example,
			ExampleText: proto.ExampleText,
			Constants:   proto.Constants,
		}
		f.Mask[hw] &^= lowBits
		f.Value[hw] &^= lowBits

		f.Fields = make([]Field, len(proto.Fields))
		copy(f.Fields, proto.Fields)
		f.Fields[target] = Field{
			Slot:     proto.Fields[target].Slot,
			Kind:     SlotNum,
			Packed:   rule,
			PackedHW: hw,
		}

		if _, err := Verify(o, f, samples, rng); err != nil {
			// Every rule's reason is kept. Which rule failed, and how far off
			// it was, is the only thing that tells a near miss from a wrong
			// model, and that distinction is the whole value of this path.
			reasons = append(reasons, fmt.Sprintf("as %s: %v", rule, err))
			continue
		}
		return f, ""
	}
	return nil, strings.Join(reasons, "; ")
}
