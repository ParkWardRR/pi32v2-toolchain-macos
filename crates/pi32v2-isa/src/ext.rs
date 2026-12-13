// SPDX-License-Identifier: BlueOak-1.0.0

//! Rendering for the derived extension forms.
//!
//! These forms are not in the SLEIGH specification. They were reconstructed
//! from the vendor assembler's behaviour by `pi32v2ctl derive` and verified
//! against it; `extensions/derived.ext` carries the evidence for each one.
//!
//! A specification form renders through code generated from its own display
//! and p-code sections. A derived form has neither, only a template and a
//! measured field layout, so it renders by interpretation here.

use crate::{EXT_FORMS, ExtField, ExtForm, ExtKind, ExtSlotKind, Sink};

/// Compute one derived operand from an encoding.
pub fn eval(f: &ExtField, hw: &[u16; 3]) -> i64 {
    match f.kind {
        ExtKind::Packed => expand_imm12(hw[f.packed_hw as usize], false),
        ExtKind::NotPacked => expand_imm12(hw[f.packed_hw as usize], true),
        ExtKind::Count => {
            let v = weighted_sum(f, hw);
            if v == 0 { f.base } else { v }
        }
        ExtKind::Linear => f.base + weighted_sum(f, hw),
    }
}

fn weighted_sum(f: &ExtField, hw: &[u16; 3]) -> i64 {
    let mut v = 0i64;
    for &(bit, weight) in f.bits {
        if hw[(bit / 16) as usize] & (1 << (bit % 16)) != 0 {
            v += weight;
        }
    }
    v
}

/// The twelve-bit expanded immediate: a byte, and four bits saying where to
/// put it.
///
/// This is ARM's ThumbExpandImm. The SLEIGH specification has it as
/// `packedimm12` but gets two of the four replication selectors wrong — it
/// gives selector 1 the value belonging to selector 2, and has no production
/// for selector 2 at all. What the hardware does, measured with the byte 0xAB:
///
/// ```text
/// sel 0 -> 0xAB        sel 1 -> 0x00AB00AB
/// sel 2 -> 0xAB00AB00  sel 3 -> 0xABABABAB
/// ```
///
/// Above selector 3, the byte gets its top bit set and is placed by a shift.
/// Every one of the 4096 values decodes; there is no hole.
pub fn expand_imm12(hw: u16, complement: bool) -> i64 {
    let byte = (hw & 0x00ff) as u32;
    let place = (hw >> 10) & 0x3;
    let res = if place == 0 {
        match (hw >> 8) & 0x3 {
            0 => byte,
            1 => byte << 16 | byte,
            2 => byte << 24 | byte << 8,
            _ => byte << 24 | byte << 16 | byte << 8 | byte,
        }
    } else {
        // The byte's low seven bits with an implicit top bit, landing in byte
        // 3, 2 or 1, then shifted down. The shift left happens first and
        // cannot overflow, since the value is at most 0xff.
        let v = (0x80 | (hw & 0x007f) as u32) << (8 * (4 - place as u32));
        v >> ((hw >> 7) & 0x7)
    };
    let res = if complement { !res } else { res };
    res as i64
}

/// Render a derived form's text for one encoding.
///
/// The template is walked once, left to right. `{{` and `}}` are literal
/// braces — which the vendor assembler really does print, in `[--sp] =
/// {rets}` and `{} = [--r0]` — and `{n}` is operand n. A single scan is
/// necessary rather than tidy: substituting `{0}` by search-and-replace would
/// corrupt a literal `{{0}}`.
pub fn render(id: usize, hw: &[u16; 3], out: &mut dyn Sink) {
    let f = &EXT_FORMS[id];
    let bytes = f.template.as_bytes();
    let mut i = 0;
    let mut lit_start = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'{' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                out.lit(&f.template[lit_start..i + 1]); // includes one brace
                i += 2;
                lit_start = i;
            }
            b'}' if i + 1 < bytes.len() && bytes[i + 1] == b'}' => {
                out.lit(&f.template[lit_start..i + 1]);
                i += 2;
                lit_start = i;
            }
            b'{' => {
                out.lit(&f.template[lit_start..i]);
                let close = match f.template[i..].find('}') {
                    Some(k) => i + k,
                    // Cannot happen for a generated template, and rendering a
                    // dangling brace verbatim is better than panicking in a
                    // disassembler.
                    None => {
                        lit_start = i;
                        break;
                    }
                };
                let n: usize = f.template[i + 1..close].parse().unwrap_or(usize::MAX);
                emit_slot(f, n, hw, out);
                i = close + 1;
                lit_start = i;
            }
            _ => i += 1,
        }
    }
    if lit_start < bytes.len() {
        out.lit(&f.template[lit_start..]);
    }
}

fn emit_slot(f: &ExtForm, n: usize, hw: &[u16; 3], out: &mut dyn Sink) {
    let Some(slot) = f.slots.get(n) else {
        return;
    };
    let mut value = None;
    for fl in f.fields {
        if fl.slot as usize == n {
            value = Some(eval(fl, hw));
            break;
        }
    }
    if value.is_none() {
        for &(s, v) in f.consts {
            if s as usize == n {
                value = Some(v);
                break;
            }
        }
    }
    // The build script rejects a file where any slot lacks a source, so this
    // is unreachable; rendering nothing beats panicking if it ever is not.
    let Some(v) = value else { return };

    match slot.kind {
        ExtSlotKind::Reg => match REG_NAMES.get(v as usize) {
            Some(name) if v >= 0 => out.reg(name),
            // A register number outside the architectural file. No derived
            // form produces one -- every register field measured is four bits
            // or fewer -- but printing the number beats printing nothing.
            _ => out.imm(v),
        },
        ExtSlotKind::Imm => out.imm(v),
        ExtSlotKind::List => emit_reg_list(v as u16, false, out),
        ExtSlotKind::ListRets => emit_reg_list(v as u16, true, out),
    }
}

/// Render a 16-bit register bitmap the way the vendor's disassembler does.
///
/// Registers descend; a run of **three or more** consecutive registers
/// collapses to `rHigh-rLow`, while runs of one or two are listed
/// individually; items are joined with ", " inside braces. Two is the tempting
/// place to put that threshold and it is wrong -- `0xc000` renders
/// `{r15, r14}` and `0xe000` renders `{r15-r13}`.
///
/// `rets` is the stack forms' return-address register, listed ahead of the
/// bitmap. It has to be part of this rather than a literal in the template
/// because the separator after it disappears when the bitmap is empty:
/// `{rets}`, never `{rets, }`.
///
/// This mirrors `RenderRegList` in `go/internal/derive/reglist.go`, and the
/// two are pinned to the same measured cases by tests on both sides. They have
/// to agree exactly: the Go side is what the derivation verified these forms
/// against, so a divergence here renders text that was never checked.
fn emit_reg_list(bitmap: u16, rets: bool, out: &mut dyn Sink) {
    out.lit("{");
    let mut first = true;
    let sep = |out: &mut dyn Sink, first: &mut bool| {
        if *first {
            *first = false;
        } else {
            out.lit(", ");
        }
    };
    if rets {
        sep(out, &mut first);
        out.reg("rets");
    }
    let mut i: i32 = 15;
    while i >= 0 {
        if bitmap & (1 << i) == 0 {
            i -= 1;
            continue;
        }
        let mut j = i;
        while j > 0 && bitmap & (1 << (j - 1)) != 0 {
            j -= 1;
        }
        if i - j + 1 >= 3 {
            sep(out, &mut first);
            out.reg(REG_NAMES[i as usize]);
            out.lit("-");
            out.reg(REG_NAMES[j as usize]);
        } else {
            for k in (j..=i).rev() {
                sep(out, &mut first);
                out.reg(REG_NAMES[k as usize]);
            }
        }
        i = j - 1;
    }
    out.lit("}");
}

/// Register names for derived operands.
///
/// Sixteen entries because every register field recovered by the derivation is
/// four bits wide or narrower. A `Sink` takes a `&str` so that rendering never
/// allocates, which rules out formatting the number on the fly.
static REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TextSink;

    /// The same measured values the Go derivation is pinned against, so the
    /// two implementations of the rule cannot drift apart silently. Taken from
    /// the vendor assembler at halfword 0 = 0xef80.
    #[test]
    fn expanded_immediate_matches_the_probed_values() {
        for (hw, want) in [
            (0x0000u16, 0x0u32),
            (0x0001, 0x1),
            (0x0010, 0x10),
            (0x0046, 0x46),
            (0x00ab, 0xAB),
            (0x01ab, 0xAB00AB),
            (0x02ab, 0xAB00AB00),
            (0x03ab, 0xABABABAB),
            // Selector 1 with a zero byte replicates nothing.
            (0x0100, 0x0),
            (0x0800, 0x800000),
            (0x9a0f, 0x8F000),
            (0x21cf, 0xCF00CF),
        ] {
            assert_eq!(
                expand_imm12(hw, false) as u32,
                want,
                "hw1={hw:#06x} should expand to {want:#X}"
            );
            assert_eq!(
                expand_imm12(hw, true) as u32,
                !want,
                "complement of {hw:#06x}"
            );
        }
    }

    #[test]
    fn every_expanded_immediate_decodes() {
        // There is no hole: the specification lacks a production for selector
        // 2, the hardware does not.
        let mut seen = std::collections::HashSet::new();
        for hw in 0u16..1 << 12 {
            seen.insert(expand_imm12(hw, false));
        }
        assert!(seen.len() > 1000, "only {} distinct values", seen.len());
        assert!(seen.contains(&0xAB00AB00), "selector 2 produced nothing");
    }

    #[test]
    fn a_count_field_reads_its_zero_as_the_full_width() {
        let f = ExtField {
            slot: 0,
            kind: ExtKind::Count,
            base: 16,
            bits: &[(16, 1), (17, 2), (18, 4), (19, 8)],
            packed_hw: 0,
        };
        assert_eq!(eval(&f, &[0, 0x0000, 0]), 16);
        assert_eq!(eval(&f, &[0, 0x0001, 0]), 1);
        assert_eq!(eval(&f, &[0, 0x000f, 0]), 15);
        // Bits outside the field must not leak in.
        assert_eq!(eval(&f, &[0xffff, 0x0005, 0xffff]), 5);
    }

    #[test]
    fn a_linear_field_sums_its_weights_over_the_right_halfwords() {
        let f = ExtField {
            slot: 0,
            kind: ExtKind::Linear,
            base: -3,
            // One bit in each halfword, to check the 48-bit indexing.
            bits: &[(0, 1), (16, 2), (32, 4)],
            packed_hw: 0,
        };
        assert_eq!(eval(&f, &[0, 0, 0]), -3);
        // -3 + 1 + 2 + 4, written out because clippy folds the sum away.
        assert_eq!(eval(&f, &[1, 1, 1]), 4);
        assert_eq!(eval(&f, &[0, 1, 0]), -1);
    }

    /// Literal braces have to survive rendering. The vendor assembler prints
    /// them — `[--sp] = {rets}` and `{} = [--r0]` — so a template distinguishes
    /// `{{` from an operand placeholder, and a renderer that confused the two
    /// would corrupt 1642 of the 65536 encodings.
    #[test]
    fn literal_braces_render_as_braces() {
        let mut sink = TextSink::new();
        let form = EXT_FORMS
            .iter()
            .position(|f| f.template.contains("{{"))
            .expect("no form with a literal brace");
        render(form, &[EXT_FORMS[form].values[0], 0, 0], &mut sink);
        let text = sink.as_str().to_string();
        assert!(
            text.contains('{') && !text.contains("{{"),
            "braces not unescaped: {text:?}"
        );
    }

    /// Every form in the table must render without panicking, for its own
    /// evidence encoding and for a few arbitrary ones. This is the cheap
    /// backstop against a template and a slot list that disagree.
    ///
    /// A brace in the output is only legitimate from two sources: a `{{`
    /// escape in the template, or a list slot, which prints its own braces
    /// around the register names. Anything else is a placeholder that the
    /// renderer failed to substitute.
    #[test]
    fn every_form_renders() {
        for (id, f) in EXT_FORMS.iter().enumerate() {
            let braces_expected = f.template.contains("}}")
                || f.slots
                    .iter()
                    .any(|s| matches!(s.kind, ExtSlotKind::List | ExtSlotKind::ListRets));
            for fill in [0x0000u16, 0xffff, 0x5a5a] {
                let hw = [
                    f.values[0] | (0x0f0f & !f.masks[0]),
                    (fill & !f.masks[1]) | f.values[1],
                    (fill & !f.masks[2]) | f.values[2],
                ];
                let mut sink = TextSink::new();
                render(id, &hw, &mut sink);
                assert!(
                    !sink.as_str().contains('}') || braces_expected,
                    "form {id} left a placeholder: {:?}",
                    sink.as_str()
                );
            }
        }
    }
}
