// SPDX-License-Identifier: BlueOak-1.0.0
//! The pi32v2 instruction set, as data.
//!
//! Most of this crate is generated at build time from the committed IR in
//! `isa/pi32v2.isa.json`, which `sleigh-mini` extracted from Quarkslab's
//! SLEIGH specification. The generated part is the form table, the dispatch
//! index and the operand renderer.
//!
//! The hand-written part is [`sub`]: the subtables SLEIGH expresses through
//! its context register and recursive productions. Those are not generated
//! because the generation would be a transliteration of a loop written as
//! recursion — see `ROADMAP.md` §3.
//!
//! Nothing here allocates, and there are no dependencies.

#![forbid(unsafe_code)]

// Generated code: the field-extraction expressions are emitted uniformly
// rather than minimally, so redundant parentheses and shifts by zero are
// expected and are not worth special-casing in the generator.
#[allow(
    unused_parens,
    unused_variables,
    non_snake_case,
    clippy::identity_op,
    clippy::erasing_op,
    clippy::unusual_byte_groupings,
    clippy::double_parens,
    // A p-code body whose last statement is a transfer ends with an explicit
    // `return`, and so does the arm that falls off the end of one. Which of
    // the two a given form gets depends on the specification, not on the
    // generator, so one of them is always redundant somewhere.
    clippy::needless_return
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/decode_tables.rs"));
}

pub use generated::{
    ATTACH, ATTACH_LOC, BUCKET_BITS, BUCKET_COUNT, BUCKET_LO, BUCKETS, CAND_IDS, CAND_M0,
    CAND_SPANS, CAND_V0, EXT_CAND_IDS, EXT_CAND_SPANS, EXT_FORMS, ExtField, ExtForm, ExtKind,
    ExtSlot, ExtSlotKind, Extra, ExtraCmp, FORMS, FormDef, Guard, LEN_BY_HIGH_BYTE,
    LEN_RESOLVED_UNSOUND, LEN_SOUND, REGISTERS, SPEC_COMMIT, SPEC_SOURCES, SpecSource, render,
};

/// Execute a decoded form's semantics against a [`exec::Machine`].
///
/// Named `exec_form` here because `exec` is the module holding the runtime it
/// calls into; `pi32v2_isa::exec_form(id, …)` and `pi32v2_isa::render(id, …)`
/// are the two generated halves of the same table.
pub use generated::exec as exec_form;

/// The carry a decoded form's arithmetic leaves in `psr[1,1]`, read from the
/// operands as they stand *before* its body runs.
///
/// `None` means the form has no carry to produce, which is not the same as
/// producing a zero: a caller must leave the flag alone rather than clear it.
pub use generated::{CARRY_FORMS, carry_out};

pub mod ext;

/// Where a rendered instruction's text is written.
///
/// Rendering is pushed through a trait rather than returning a `String` so
/// the decoder stays allocation-free and a caller can render straight into a
/// reusable buffer — which matters when sweeping a megabyte of firmware.
pub trait Sink {
    /// Verbatim text from the display section: mnemonic, punctuation, and
    /// fixed register names.
    fn lit(&mut self, s: &str);
    /// A register name resolved through an `attach variables` table.
    fn reg(&mut self, s: &str);
    /// An immediate or computed operand.
    fn imm(&mut self, v: i64);
    /// A resolved pc-relative branch target.
    fn addr(&mut self, a: u32);
}

/// A `Sink` that appends canonical text to a `String`.
///
/// The format follows Ghidra's conventions — hex immediates, `0x`-prefixed,
/// addresses zero-padded to eight digits — because that is what a reader
/// comparing listings will have alongside. It is deliberately *not* an
/// attempt to match either tool byte-for-byte: the cross-check compares
/// instruction boundaries and operand values, never mnemonic spelling, for
/// the reasons in `README.md`.
#[derive(Default, Debug)]
pub struct TextSink {
    pub out: String,
}

impl TextSink {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn clear(&mut self) {
        self.out.clear();
    }
    pub fn as_str(&self) -> &str {
        self.out.trim_end()
    }
}

impl Sink for TextSink {
    fn lit(&mut self, s: &str) {
        self.out.push_str(s);
    }
    fn reg(&mut self, s: &str) {
        self.out.push_str(s);
    }
    fn imm(&mut self, v: i64) {
        if v < 0 {
            // `-0x2`, matching how both reference tools print a negative
            // displacement, rather than a 64-bit two's-complement blob.
            self.out.push('-');
            push_hex(&mut self.out, v.unsigned_abs());
        } else {
            push_hex(&mut self.out, v as u64);
        }
    }
    fn addr(&mut self, a: u32) {
        self.out.push_str("0x");
        for shift in (0..8).rev() {
            let nib = (a >> (shift * 4)) & 0xF;
            self.out.push(char::from_digit(nib, 16).unwrap_or('0'));
        }
    }
}

fn push_hex(out: &mut String, v: u64) {
    out.push_str("0x");
    if v == 0 {
        out.push('0');
        return;
    }
    let mut started = false;
    for shift in (0..16).rev() {
        let nib = ((v >> (shift * 4)) & 0xF) as u32;
        if nib != 0 {
            started = true;
        }
        if started {
            out.push(char::from_digit(nib, 16).unwrap_or('0'));
        }
    }
}

/// Register names, indexed as the ISA indexes them.
pub const GPR: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

/// The special-function registers, in `attach variables` order.
pub const SREG: [&str; 16] = [
    "reti", "rete", "retx", "rets", "sr4", "psr", "cnum", "sr7", "sr8", "sr9", "sr10", "icfg",
    "usp", "ssp", "sp", "pc",
];

pub mod exec;
pub mod export;
pub mod semexec;
pub mod sub;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_commit_is_recorded() {
        assert_eq!(SPEC_COMMIT.len(), 40, "provenance should pin a full sha");
    }

    #[test]
    fn form_table_covers_the_whole_spec() {
        // 326 forms in the spec, less the four context-only dispatch roots
        // (`:^parainst`, `:^cdtinst`) which are the hand-written state
        // machine rather than decodable instructions.
        assert_eq!(FORMS.len(), 322);
    }

    #[test]
    fn every_form_has_a_sane_length() {
        for (i, f) in FORMS.iter().enumerate() {
            assert!(
                matches!(f.len, 2 | 4 | 6),
                "form {i} ({}) has length {}",
                f.src,
                f.len
            );
        }
    }

    #[test]
    fn form_values_lie_within_their_masks() {
        // A value bit outside the mask could never match and would mean the
        // generator mis-assembled a constraint.
        for (i, f) in FORMS.iter().enumerate() {
            for hw in 0..3 {
                assert_eq!(
                    f.values[hw] & !f.masks[hw],
                    0,
                    "form {i} ({}) halfword {hw}: value outside mask",
                    f.src
                );
            }
        }
    }

    /// Within a bucket, a form must never follow one it specializes.
    ///
    /// This is the ordering the decoder depends on, and it is *not* ordering
    /// by how many bits a form constrains: SLEIGH ranks patterns by
    /// specialization, which is a partial order, and leaves unrelated
    /// patterns in source order. `build.rs` reproduces that with a stable
    /// topological sort; this checks the result, which is the only part the
    /// decoder can see.
    ///
    /// A form specializes another when it constrains every bit the other
    /// does, to the same values, and at least one more. Everything in one
    /// bucket is in one group, so the group needs no separate test here.
    #[test]
    fn no_bucket_puts_a_form_after_one_it_specializes() {
        let specializes = |a: &FormDef, b: &FormDef| {
            if a.masks == b.masks && a.values == b.values {
                return false;
            }
            (0..3).all(|t| {
                a.masks[t] & b.masks[t] == b.masks[t] && a.values[t] & b.masks[t] == b.values[t]
            })
        };
        for (g, group) in BUCKETS.iter().enumerate() {
            for bucket in group.iter() {
                for (k, &later) in bucket.iter().enumerate() {
                    for &earlier in &bucket[..k] {
                        assert!(
                            !specializes(&FORMS[later as usize], &FORMS[earlier as usize]),
                            "group {g}: {} specializes {} but comes after it",
                            FORMS[later as usize].src,
                            FORMS[earlier as usize].src
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_form_is_reachable_through_its_bucket() {
        // The index is built by construction, but if it ever stopped being
        // exhaustive the decoder would silently fail to match instructions.
        let bucket_mask = ((1u16 << BUCKET_BITS) - 1) << BUCKET_LO;
        for (id, f) in FORMS.iter().enumerate() {
            let bv = (f.values[0] & bucket_mask) >> BUCKET_LO;
            let found = BUCKETS
                .iter()
                .any(|g| g[bv as usize].contains(&(id as u16)));
            assert!(found, "form {id} ({}) is not in any bucket", f.src);
        }
    }

    #[test]
    fn text_sink_formats_immediates_like_the_reference_tools() {
        let mut s = TextSink::new();
        s.imm(0);
        assert_eq!(s.as_str(), "0x0");
        s.clear();
        s.imm(0x1c08000);
        assert_eq!(s.as_str(), "0x1c08000");
        s.clear();
        s.imm(-2);
        assert_eq!(s.as_str(), "-0x2");
        s.clear();
        s.addr(0x52);
        assert_eq!(s.as_str(), "0x00000052");
    }
}
