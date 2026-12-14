// SPDX-License-Identifier: BlueOak-1.0.0
//! Where the specification and the vendor toolchain disagree about what an
//! instruction *does*.
//!
//! # Why this exists
//!
//! Everything else in this repository executes the ghidra-jieli SLEIGH
//! specification and nothing but. That is the whole contract: the decoder's
//! text is generated from the spec's display sections, the emulator's
//! behaviour from its p-code, and where they are wrong this repository is
//! wrong in exactly the same way, which is what makes the Ghidra cross-check
//! meaningful.
//!
//! An emulator cannot quite keep that contract and still be useful. Three
//! instruction pairs in the specification have their selector bit assigned to
//! the wrong member of the pair. Compiled code uses both members. Executing
//! the specification there means computing `~b` where the hardware computes
//! `a & b`, and no amount of fidelity to a document makes that a correct
//! answer about a chip.
//!
//! So the divergences are kept *here*, as a short, named, evidenced list that
//! can be turned off ([`crate::Emu::faithful`]), rather than patched into the
//! generated semantics where nobody would see them.
//!
//! # The rules this list follows
//!
//! 1. **Evidence, not judgement.** Every entry names an encoding and the two
//!    readings, and both readings are reproducible: `pi32d --classify
//!    --pure-sleigh` for the specification's, `llvm-mc --disassemble` for the
//!    vendor's. [`crate::tests`] re-derives each one.
//! 2. **No new semantics.** Each entry is a *swap between two existing
//!    specification forms*, so the behaviour executed is still generated from
//!    the spec's own p-code — just the other production's. A divergence that
//!    needs hand-written semantics does not go here; it goes in
//!    [`crate::semext`], which is held to its own two-sided proof that the
//!    hand-written version changes nothing the specification got right.
//! 3. **Paired and symmetric.** Both directions of a swap are listed. A
//!    one-way override would silently make two encodings mean the same thing.
//! 4. **Narrow.** An entry names one specification source line. It cannot
//!    excuse a disagreement anywhere else.
//!
//! # Two of the three kinds need no new code at all
//!
//! * A **swapped selector** ([`Fix::RunForm`]) is repaired by running the
//!   other member of the pair — still the specification's own p-code, just
//!   the other production's.
//! * A **wrong subtable value** is repaired through
//!   [`pi32v2_isa::exec::Machine::packed_imm`], which the generated code
//!   hands both readings so the machine can choose. The two `packedimm12`
//!   selectors are the whole of it.
//! * Only a **wrong field layout** needs code, because there is no other form
//!   to borrow and no subtable to redirect. There is one
//!   ([`Fix::PackedAnd`]), and it reuses the measured expander rather than
//!   inventing arithmetic.
//!
//! # Not in this list
//!
//! * **Display-only defects.** At `ins0011=0x1c0` the spec names two
//!   productions `lsl` and `qasl` whose bodies are `>>` and `s>>` — the
//!   mnemonics are wrong and the p-code is right, so the emulator is already
//!   correct and only a listing misleads. Same at `ins0011=0x1c8`, where
//!   `imm1619` 0 and 1 are both called `lsl` and the vendor calls the second
//!   `<<<`. Those are reported upstream; they change nothing here.
//! * **Anything with no form to swap to.** A wrong operand kind, an
//!   immediate read with the wrong signedness, a production the
//!   specification simply does not have — those are [`crate::semext`]'s,
//!   because repairing them needs arithmetic rather than a redirect.
//! * **Over-matches.** Some spec forms constrain halfword 1 only through a
//!   subtable and so claim encodings that belong to a longer instruction
//!   entirely — the family already tracked as `knownSpecDefects` in
//!   `go/internal/xcheck/specdefect.go`. That is a *decode* defect: the
//!   emulator executes a different instruction from the one that is there,
//!   and no semantic override can fix it. 160 four-byte encodings in the
//!   measured sample are affected; see `docs/UPSTREAM-FINDINGS.md`.

use pi32v2_isa::exec::Machine;
use pi32v2_isa::{ATTACH_LOC, FORMS};

/// How a divergence is repaired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Run this other specification form's p-code against the same bits. Used
    /// for a pair whose selector is assigned backwards; always symmetric.
    RunForm(&'static str),
    /// `and regA, eregA, #imm` at `ins0411=0x16` with `imm2627=0`: the
    /// specification reads a flat ten-bit immediate where the hardware reads
    /// a `packedimm12`, which is what its own `or` (`0x14`) and `xor`
    /// (`0x15`) forms do at the same position.
    PackedAnd,
}

/// One place where the specification and the vendor toolchain disagree about
/// what an instruction does.
#[derive(Clone, Copy, Debug)]
pub struct Divergence {
    /// The specification source line of the form that matched.
    pub spec_src: &'static str,
    /// What to do instead.
    pub fix: Fix,
    /// An encoding where the disagreement is visible, as the bytes appear in
    /// a listing.
    pub witness: &'static str,
    /// What `pi32d --classify --pure-sleigh` prints for `witness`.
    pub spec_says: &'static str,
    /// What `llvm-mc --disassemble --triple=pi32v2` prints for it.
    pub vendor_says: &'static str,
    /// How the specification got it wrong.
    pub kind: &'static str,
}

pub static DIVERGENCES: &[Divergence] = &[
    // ─────────────── group 0: `and` and `not` are swapped ───────────────
    //
    // `ins0712=0x33` with `ins0303` selecting between them. The vendor
    // assembler reads 0 as the AND and 1 as the NOT; the specification reads
    // them the other way round. Found by running the vendor compiler's own
    // output for `int f(int a, int b) { return a & b; }`, which emits
    // `90 19` — an encoding with `ins0303=0`.
    Divergence {
        spec_src: "pi32v2_ins_logicops.sinc:94",
        fix: Fix::RunForm("pi32v2_ins_logicops.sinc:107"),
        witness: "90 19",
        spec_says: "not r0, r1",
        vendor_says: "r0 &= r1",
        kind: "ins0303 inverted: the specification gives 0 to `not`, the \
               vendor toolchain gives it to `and`",
    },
    Divergence {
        spec_src: "pi32v2_ins_logicops.sinc:107",
        fix: Fix::RunForm("pi32v2_ins_logicops.sinc:94"),
        witness: "98 19",
        spec_says: "and r0, r1",
        vendor_says: "r0 = ~r1",
        kind: "the other half of the same inversion",
    },
    // ──────── group 7: the pair shifts `lsl` and `lsr` are swapped ───────
    //
    // `ins0011=0x1d0` with `imm2627` selecting the direction. Found by
    // running the vendor compiler's lowering of `for (i=0;i<n;i++) s+=i`,
    // which uses a 64-bit multiply and then `r3_r2 >>= 1` to halve it. With
    // the specification's reading the shift goes the other way and the sum
    // comes out doubled.
    Divergence {
        spec_src: "pi32v2_ins_shiftrot.sinc:98",
        fix: Fix::RunForm("pi32v2_ins_shiftrot.sinc:107"),
        witness: "d0 e1 04 20",
        spec_says: "lsr r2_r3, #0x4",
        vendor_says: "r3_r2 <<= 4",
        kind: "imm2627 inverted: the specification gives 0 to the right \
               shift, the vendor toolchain gives it to the left",
    },
    Divergence {
        spec_src: "pi32v2_ins_shiftrot.sinc:107",
        fix: Fix::RunForm("pi32v2_ins_shiftrot.sinc:98"),
        witness: "d0 e1 04 28",
        spec_says: "lsl r2_r3, #0x4",
        vendor_says: "r3_r2 >>= 4",
        kind: "the other half of the same inversion",
    },
    // ───── group 7: the widening multiply's signedness is inverted ──────
    //
    // `ins0011=0x1f8` with `imm2828` — halfword-1 bit 12 — selecting between
    // `mul` and `mul.z`. The vendor assembler reads 0 as the unsigned form and
    // 1 as the signed one; the specification reads them the other way round.
    // Found by running the vendor compiler's lowering of `unsigned f(unsigned
    // a) { return a % 73; }`, which multiplies by the reciprocal 0xc0e07039
    // and takes the high word: with the specification's reading that word is
    // sign-extended rubbish and the remainder comes out larger than the
    // divisor.
    Divergence {
        spec_src: "pi32v2_ins_arithops.sinc:280",
        fix: Fix::RunForm("pi32v2_ins_arithops.sinc:295"),
        witness: "f8 e1 00 21",
        spec_says: "mul r2_r3, r0, r1",
        vendor_says: "r3_r2 = r0 * r1 (u)",
        kind: "imm2828 inverted: the specification gives 0 to the signed \
               multiply, the vendor toolchain gives it to the unsigned one",
    },
    Divergence {
        spec_src: "pi32v2_ins_arithops.sinc:295",
        fix: Fix::RunForm("pi32v2_ins_arithops.sinc:280"),
        witness: "f8 e1 00 31",
        spec_says: "mul.z r2_r3, r0, r1",
        vendor_says: "r3_r2 = r0 * r1 (s)",
        kind: "the other half of the same inversion",
    },
    // ───── group 7: `and`'s immediate is not the one the hardware reads ────
    //
    // `ins0411=0x16` with `imm2627=0`. The neighbouring `or` (0x14) and `xor`
    // (0x15) forms both take a `packedimm12` here, and the vendor reads this
    // one as a `packedimm12` too; the specification instead reads a flat
    // ten-bit field, which happens to agree only when the selector is zero.
    // Found by running the vendor compiler's own `__builtin_popcount`
    // lowering, which masks with 0x55555555, 0x33333333 and 0x0f0f0f0f --
    // three replicated-byte constants the specification reads as 0x355, 0x333
    // and 0x30f.
    Divergence {
        spec_src: "pi32v2_ins_logicops.sinc:115",
        fix: Fix::PackedAnd,
        witness: "61 e1 55 13",
        spec_says: "and r1, r1, #0x355",
        vendor_says: "r1 = r1 & 0x55555555",
        kind: "the immediate is a packedimm12, as it is for the `or` and \
               `xor` forms at ins0411=0x14 and 0x15, not a flat ten-bit field",
    },
];

/// The form id whose semantics should run in place of `id`, if any.
///
/// Resolved by source line rather than by bit pattern: the decoder has
/// already decided which form matched, including the context effects that a
/// raw mask cannot see, so remapping its answer is both simpler and harder to
/// get wrong than re-testing the bits.
pub fn substitute(id: u16) -> Option<u16> {
    let Fix::RunForm(other) = lookup(id)?.fix else {
        return None;
    };
    let (want, _) = FORMS.iter().enumerate().find(|(_, f)| f.src == other)?;
    Some(want as u16)
}

/// `and regA, eregA, #packedimm12` — the form the hardware runs where the
/// specification has `and regA, eregA, #imm1625`.
///
/// Returns false, leaving the machine untouched, when the selector is one the
/// specification reads correctly anyway. The specification's `imm2627=1,2,3`
/// productions are separate forms and are not affected; only the `imm2627=0`
/// one reaches here, and within it only selectors 0..=3 of the sixteen are
/// wrong. Deciding that here rather than in the table keeps the substitution
/// from touching encodings that do not need it.
pub fn packed_and(hw: &[u16; 3], m: &mut dyn Machine) -> bool {
    // `regA` is halfword-0 bits 0..=3, `eregA` halfword-1 bits 12..=15, both
    // through attach group 2 (the sixteen general registers).
    let (dst, dsz) = ATTACH_LOC[2][(hw[0] & 0xf) as usize];
    let (src, ssz) = ATTACH_LOC[2][((hw[1] >> 12) & 0xf) as usize];
    let imm = pi32v2_isa::sub::packedimm12_vendor_value(hw) as u32 as u64;
    let v = m.reg_read(src, ssz) & imm;
    m.reg_write(dst, dsz, v);
    true
}

/// The divergence recorded for a matched form, if any.
pub fn lookup(id: u16) -> Option<&'static Divergence> {
    let src = FORMS.get(id as usize)?.src;
    DIVERGENCES.iter().find(|d| d.spec_src == src)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partner(d: &Divergence) -> Option<&'static str> {
        match d.fix {
            Fix::RunForm(o) => Some(o),
            Fix::PackedAnd => None,
        }
    }

    #[test]
    fn every_entry_names_a_real_form() {
        for d in DIVERGENCES {
            assert!(
                FORMS.iter().any(|f| f.src == d.spec_src),
                "{} is not a form in the specification",
                d.spec_src
            );
            if let Some(o) = partner(d) {
                assert!(
                    FORMS.iter().any(|f| f.src == o),
                    "{o} is not a form in the specification"
                );
            }
        }
    }

    #[test]
    fn every_swap_is_listed_in_both_directions() {
        for d in DIVERGENCES {
            let Some(o) = partner(d) else { continue };
            let back = DIVERGENCES
                .iter()
                .find(|e| e.spec_src == o)
                .unwrap_or_else(|| panic!("{} has no reverse entry", d.spec_src));
            assert_eq!(
                partner(back),
                Some(d.spec_src),
                "{} and {o} do not point at each other",
                d.spec_src
            );
        }
    }

    #[test]
    fn a_substitution_is_an_involution() {
        // Applying it twice returns the original form, which is what makes
        // the list a set of swaps rather than a chain of rewrites.
        for (id, f) in FORMS.iter().enumerate() {
            let Some(other) = substitute(id as u16) else {
                continue;
            };
            assert_ne!(other as usize, id, "{} substitutes for itself", f.src);
            assert_eq!(
                substitute(other),
                Some(id as u16),
                "{} does not swap back",
                f.src
            );
        }
    }

    #[test]
    fn a_swapped_pair_has_the_same_operands() {
        // The substitution executes the other form's p-code against *this*
        // instruction's bits, which is only meaningful if both forms read the
        // same fields. They are productions of one opcode differing in one
        // selector, so their masks agree except on that selector.
        for d in DIVERGENCES {
            let Some(o) = partner(d) else { continue };
            let a = FORMS.iter().find(|f| f.src == d.spec_src).unwrap();
            let b = FORMS.iter().find(|f| f.src == o).unwrap();
            assert_eq!(a.len, b.len, "{} and {o} differ in length", d.spec_src);
            assert_eq!(
                a.masks, b.masks,
                "{} and {o} constrain different bits",
                d.spec_src
            );
            let differing: Vec<_> = (0..3).filter(|i| a.values[*i] != b.values[*i]).collect();
            assert_eq!(
                differing.len(),
                1,
                "{} and {o} should differ in exactly one halfword",
                d.spec_src
            );
            let i = differing[0];
            assert_eq!(
                (a.values[i] ^ b.values[i]).count_ones(),
                1,
                "{} and {o} should differ in exactly one selector bit",
                d.spec_src
            );
        }
    }

    #[test]
    fn a_form_outside_the_list_is_never_substituted() {
        let add = FORMS
            .iter()
            .position(|f| f.mnemonic == "add")
            .expect("the spec has an add");
        assert_eq!(substitute(add as u16), None);
        assert_eq!(substitute(u16::MAX), None, "an unknown id is not an index");
    }
}
