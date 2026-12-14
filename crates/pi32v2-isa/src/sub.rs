// SPDX-License-Identifier: BlueOak-1.0.0
//! The SLEIGH subtables that are implemented by hand rather than generated.
//!
//! These are the constructs SLEIGH expresses through its context register and
//! recursive productions. Generating them would mean transliterating a loop
//! that happens to be written as recursion, so they are written here as
//! loops, each against the spec text it implements.
//!
//! Three families:
//!
//! 1. **Packed immediates** (`packedimm12`, `notpackedimm12`) — a 12-bit
//!    field that encodes a 32-bit constant six different ways depending on
//!    two selector bits.
//! 2. **pc-relative targets** (`jaddr*`) — seven widths, all relative to
//!    `inst_next`.
//! 3. **Register lists** (`pshmap`, `popmap`, `ReadRegs`, …) — a bitmap or a
//!    boundary register expanded to a comma-separated list.
//!
//! Every function takes the three decoded halfwords and the address of the
//! following instruction, matching the signature the generated renderer
//! calls.

use crate::{GPR, SREG, Sink};

// ───────────────────────── field accessors ────────────────────────────
//
// Named after the SLEIGH fields so each use site reads like the spec.

#[inline]
fn bits(hw: u16, lo: u32, hi: u32) -> u32 {
    let width = hi - lo + 1;
    ((hw as u32) >> lo) & ((1u32 << width) - 1)
}

#[inline]
fn sbits(hw: u16, lo: u32, hi: u32) -> i32 {
    let width = hi - lo + 1;
    let sh = 32 - width;
    ((bits(hw, lo, hi) as i32) << sh) >> sh
}

// ─────────────────────── packed 12-bit immediates ─────────────────────

/// `packedimm12` — pi32v2.slaspec:302.
///
/// Six productions selected by `imm2427` (halfword-1 bits 8..=11) and, for
/// the shifted forms, `imm2627` (bits 10..=11):
///
/// ```text
/// imm2427 = 0   imm                         (8-bit literal)
/// imm2427 = 1   imm<<24 | imm<<8            (two bytes)
/// imm2427 = 3   imm replicated to 4 bytes
/// imm2627 = 1   ((0x80|imm7) << 24) >> sh
/// imm2627 = 2   ((0x80|imm7) << 16) >> sh
/// imm2627 = 3   ((0x80|imm7) <<  8) >> sh
/// ```
///
/// The shifted forms reconstruct a single set bit plus a 7-bit mantissa,
/// which is how the chip encodes bit masks compactly.
pub fn packedimm12_value(hw: &[u16; 3]) -> i64 {
    let imm1623 = bits(hw[1], 0, 7) as u64;
    let imm2427 = bits(hw[1], 8, 11);
    match imm2427 {
        0 => imm1623 as i64,
        3 => ((imm1623 << 24) | (imm1623 << 16) | (imm1623 << 8) | imm1623) as i64,
        1 => ((imm1623 << 24) | (imm1623 << 8)) as i64,
        _ => {
            // The three shifted forms share a mantissa and a shift count.
            let imm1622 = bits(hw[1], 0, 6) as u64;
            let imm2325 = bits(hw[1], 7, 9);
            let imm2627 = bits(hw[1], 10, 11);
            let base = 0x80u64 | imm1622;
            let shifted = match imm2627 {
                1 => base << 24,
                2 => base << 16,
                3 => base << 8,
                // imm2627 = 0 with imm2427 = 2 is not a production in the
                // spec; fall back to the literal rather than invent one.
                _ => return imm1623 as i64,
            };
            ((shifted & 0xFFFF_FFFF) >> imm2325) as i64
        }
    }
}

/// `notpackedimm12` — pi32v2.slaspec:329. The complement of the above.
pub fn notpackedimm12_value(hw: &[u16; 3]) -> i64 {
    (!(packedimm12_value(hw) as u32)) as i64
}

/// `packedimm12` as the **vendor toolchain** reads it.
///
/// The specification and `llvm-mc --disassemble` agree on fourteen of the
/// sixteen selector values and disagree on two:
///
/// ```text
/// imm2427   vendor                             specification
///   0       imm                                imm                    agree
///   1       imm<<16 | imm                       imm<<24 | imm<<8       DIFFER
///   2       imm<<24 | imm<<8                    -- no production --    MISSING
///   3       imm replicated to four bytes        the same               agree
///   4..15   ((0x80|imm7) << 24) >> shift        the same               agree
/// ```
///
/// So the specification gives selector 1 the value that belongs to selector
/// 2, and has no form for selector 2 at all — `pi32d --classify
/// --pure-sleigh` reports a hole there, and `pi32v2-dis` has to widen that
/// one subtable guard to get the instruction's *length* back.
///
/// Measured exhaustively: `oracle/packedimm12.txt` holds what `llvm-mc`
/// expands all 4096 (payload, selector) pairs to, and
/// `the_two_readings_differ_exactly_where_measured` below checks this function
/// against every one of them — and that the specification's reading differs at
/// selectors 1 and 2 and nowhere else.
///
/// This is here rather than folded into [`packedimm12_value`] because that
/// one is what the *specification* says, and pi32d's agreement with Ghidra
/// rests on it staying that way. Only `pi32v2-emu` uses this, and only when
/// not in faithful mode.
pub fn packedimm12_vendor_value(hw: &[u16; 3]) -> i64 {
    let imm1623 = bits(hw[1], 0, 7) as u64;
    match bits(hw[1], 8, 11) {
        0 => imm1623 as i64,
        1 => ((imm1623 << 16) | imm1623) as i64,
        2 => ((imm1623 << 24) | (imm1623 << 8)) as i64,
        3 => ((imm1623 << 24) | (imm1623 << 16) | (imm1623 << 8) | imm1623) as i64,
        // The shifted forms are the specification's, unchanged.
        _ => packedimm12_value(hw),
    }
}

/// `notpackedimm12` as the vendor toolchain reads it.
pub fn notpackedimm12_vendor_value(hw: &[u16; 3]) -> i64 {
    (!(packedimm12_vendor_value(hw) as u32)) as i64
}

pub fn packedimm12(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    out.imm(packedimm12_value(hw));
}

pub fn notpackedimm12(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    out.imm(notpackedimm12_value(hw));
}

// ─────────────────────── pc-relative jump targets ─────────────────────
//
// All seven are relative to `inst_next`, and all shift the encoded value
// left by one because instructions are 2-byte aligned.

/// `jaddr9` — pi32v2.slaspec:356.
/// `res = ((imm0406s << 6) | (imm0812 << 1)) + inst_next`
pub fn jaddr9_value(hw: &[u16; 3], next: u32) -> u32 {
    let imm0406s = sbits(hw[0], 4, 6) as i64;
    let imm0812 = bits(hw[0], 8, 12) as i64;
    (((imm0406s << 6) | (imm0812 << 1)) + next as i64) as u32
}

/// `jaddr9e` — pi32v2.slaspec:364. `res = imm1624s * 2 + inst_next`
pub fn jaddr9e_value(hw: &[u16; 3], next: u32) -> u32 {
    (sbits(hw[1], 0, 8) as i64 * 2 + next as i64) as u32
}

/// `jaddr12` — pi32v2.slaspec:369.
/// `res = ((imm0001s << 10) | (imm0407 << 6) | (imm0812 << 1)) + inst_next`
pub fn jaddr12_value(hw: &[u16; 3], next: u32) -> u32 {
    let imm0001s = sbits(hw[0], 0, 1) as i64;
    let imm0407 = bits(hw[0], 4, 7) as i64;
    let imm0812 = bits(hw[0], 8, 12) as i64;
    (((imm0001s << 10) | (imm0407 << 6) | (imm0812 << 1)) + next as i64) as u32
}

/// `jaddr16` — pi32v2.slaspec:376. `res = imm1631s * 2 + inst_next`
pub fn jaddr16_value(hw: &[u16; 3], next: u32) -> u32 {
    (sbits(hw[1], 0, 15) as i64 * 2 + next as i64) as u32
}

/// `jaddr16e` — pi32v2.slaspec:383. `res = imm3247s * 2 + inst_next`
/// The target lives in the *third* halfword, so this is a 6-byte branch.
pub fn jaddr16e_value(hw: &[u16; 3], next: u32) -> u32 {
    (sbits(hw[2], 0, 15) as i64 * 2 + next as i64) as u32
}

/// `jaddr23` — pi32v2.slaspec:390.
/// `res = ((imm0005s << 17) | (imm1631 << 1)) + inst_next`
pub fn jaddr23_value(hw: &[u16; 3], next: u32) -> u32 {
    let imm0005s = sbits(hw[0], 0, 5) as i64;
    let imm1631 = bits(hw[1], 0, 15) as i64;
    (((imm0005s << 17) | (imm1631 << 1)) + next as i64) as u32
}

/// `jaddr32` — pi32v2.slaspec:397.
/// `res = ((imm3247s << 16) | imm1631) + inst_next`
///
/// Note this one is *not* shifted left by one: the low halfword supplies the
/// whole byte offset.
pub fn jaddr32_value(hw: &[u16; 3], next: u32) -> u32 {
    let imm1631 = bits(hw[1], 0, 15) as i64;
    let imm3247s = sbits(hw[2], 0, 15) as i64;
    (((imm3247s << 16) | imm1631) + next as i64) as u32
}

macro_rules! jaddr_sink {
    ($($name:ident => $val:ident),* $(,)?) => {
        $(
            pub fn $name(hw: &[u16; 3], next: u32, out: &mut dyn Sink) {
                out.addr($val(hw, next));
            }
        )*
    };
}

jaddr_sink! {
    jaddr9 => jaddr9_value,
    jaddr9e => jaddr9e_value,
    jaddr12 => jaddr12_value,
    jaddr16 => jaddr16_value,
    jaddr16e => jaddr16e_value,
    jaddr23 => jaddr23_value,
    jaddr32 => jaddr32_value,
}

// ───────────────────────── split register field ───────────────────────

/// `regCxl` — pi32v2.slaspec:295.
///
/// A register selected by `regCxle`/`regCxlo` (halfword-0 bits 7..=8) with
/// `regCxs` (bit 3) choosing the even or odd bank:
/// `regCxs=0 -> [r0 r2 r4 r6]`, `regCxs=1 -> [r1 r3 r5 r7]`.
#[allow(non_snake_case)]
pub fn regCxl_name(hw: &[u16; 3]) -> &'static str {
    let idx = bits(hw[0], 7, 8) as usize;
    let odd = bits(hw[0], 3, 3) == 1;
    GPR[(idx * 2 + usize::from(odd)) & 0xF]
}

#[allow(non_snake_case)]
pub fn regCxl(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    out.reg(regCxl_name(hw));
}

// ───────────────────────────── register lists ─────────────────────────

/// Expand a 16-bit register bitmap, most significant register first.
///
/// The SLEIGH builds this with a recursive subtable whose display is
/// `WriteRegsMap^WriteCurrentReg^RegSep`: the recursive instance is printed
/// *before* the current register, so the printed order is descending, while
/// the `sep` context bit is set in ascending order. The net effect is a
/// descending list with a separator between every pair — which is what this
/// loop produces directly.
///
/// `pi32v2_ins_stack.sinc:75`, `pi32v2_ins_loadstore.sinc:66`.
fn reglist_bitmap(map: u16, names: &[&str], out: &mut dyn Sink) {
    let mut first = true;
    for i in (0..names.len().min(16)).rev() {
        if map & (1 << i) != 0 {
            if !first {
                out.lit(",");
            }
            out.reg(names[i]);
            first = false;
        }
    }
}

/// `pshmap` / `popmap` — a 16-bit GPR bitmap in halfword 1.
pub fn pshmap(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_bitmap(hw[1], &GPR, out);
}

pub fn popmap(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_bitmap(hw[1], &GPR, out);
}

/// `WriteRegs` / `ReadRegs` — the same bitmap, for the multi-register
/// store/load forms.
#[allow(non_snake_case)]
pub fn WriteRegs(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_bitmap(hw[1], &GPR, out);
}

#[allow(non_snake_case)]
pub fn ReadRegs(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_bitmap(hw[1], &GPR, out);
}

/// `popsrmap` — a 4-bit special-register bitmap in halfword-0 bits 0..=3,
/// covering `reti rete retx rets`.
///
/// The spec carries an explicit caveat on the instruction that uses this
/// (`pi32v2_ins_stack.sinc:214`: "Not sure that it only concerns
/// psr/rets/reti"), so this is as uncertain as its source. It is a display
/// concern only — the instruction is two bytes either way.
pub fn popsrmap(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_bitmap(bits(hw[0], 0, 3) as u16, &SREG[..4], out);
}

/// Registers from `rX` down to `r4`, where `X = ins0003`.
///
/// `pshrl4`/`poprl4` recurse with `prev` (counter − 1) and print
/// `msep^reg^inner`, giving a descending run. `pi32v2_ins_stack.sinc:120`.
fn reglist_down_to_4(hw: &[u16; 3], out: &mut dyn Sink) {
    let x = bits(hw[0], 0, 3) as usize;
    let mut first = true;
    for i in (4..=x.max(4)).rev() {
        if !first {
            out.lit(",");
        }
        out.reg(GPR[i & 0xF]);
        first = false;
    }
}

/// Registers from `r3` down to `rX`, where `X = ins0003` and `X <= 3`.
///
/// `pshrl3`/`poprl3` recurse with `next` (counter + 1) and print
/// `inner^reg^msep`, which also yields a descending run — from r3 down to
/// the boundary. `pi32v2_ins_stack.sinc:134`.
fn reglist_three_down_to(hw: &[u16; 3], out: &mut dyn Sink) {
    let x = bits(hw[0], 0, 3) as usize;
    let mut first = true;
    for i in (x.min(3)..=3).rev() {
        if !first {
            out.lit(",");
        }
        out.reg(GPR[i & 0xF]);
        first = false;
    }
}

pub fn pushreglist4(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_down_to_4(hw, out);
}

pub fn popreglist4(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_down_to_4(hw, out);
}

pub fn pushreglist3(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_three_down_to(hw, out);
}

pub fn popreglist3(hw: &[u16; 3], _next: u32, out: &mut dyn Sink) {
    reglist_three_down_to(hw, out);
}

/// `pshretsregs` — `{rets, pushreglist4}`. `pi32v2_ins_stack.sinc:150`.
pub fn pshretsregs(hw: &[u16; 3], next: u32, out: &mut dyn Sink) {
    out.lit("{");
    out.reg("rets");
    out.lit(",");
    pushreglist4(hw, next, out);
    out.lit("}");
}

/// `poppcregs` — `{pc, popreglist4}`. `pi32v2_ins_stack.sinc:160`.
pub fn poppcregs(hw: &[u16; 3], next: u32, out: &mut dyn Sink) {
    out.lit("{");
    out.reg("pc");
    out.lit(",");
    popreglist4(hw, next, out);
    out.lit("}");
}

// ───────────────────── dispatch roots (not operands) ──────────────────
//
// `parainst` and `cdtinst` are SLEIGH's instruction-stream state machine,
// not operands. They are implemented in `pi32v2-dis` over the decoded
// stream. These stubs exist only so the generated renderer links if a
// display section ever references them.

pub fn parainst(_hw: &[u16; 3], _next: u32, _out: &mut dyn Sink) {}
pub fn cdtinst(_hw: &[u16; 3], _next: u32, _out: &mut dyn Sink) {}
pub fn repstart(_hw: &[u16; 3], _next: u32, _out: &mut dyn Sink) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TextSink;

    fn render<F: Fn(&[u16; 3], u32, &mut dyn Sink)>(f: F, hw: [u16; 3], next: u32) -> String {
        let mut s = TextSink::new();
        f(&hw, next, &mut s);
        s.as_str().to_string()
    }

    // ── packed immediates ──────────────────────────────────────────────

    /// The vendor assembler's answer for all 4096 (payload, selector) pairs,
    /// one per line, captured once and committed. See the file's own header
    /// for the command that produced it.
    fn packed_oracle() -> Vec<u32> {
        let text = include_str!("../oracle/packedimm12.txt");
        let v: Vec<u32> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| u32::from_str_radix(l.trim(), 16).expect("eight hex digits per line"))
            .collect();
        assert_eq!(
            v.len(),
            4096,
            "the fixture covers every pair or it is stale"
        );
        v
    }

    /// [`packedimm12_vendor_value`] reproduces `llvm-mc` exactly, and the
    /// specification's own [`packedimm12_value`] disagrees with it at
    /// selectors 1 and 2 and nowhere else.
    ///
    /// Both halves matter. The first is why `pi32v2-emu` can run compiled code
    /// at all: a wrong constant here is a wrong answer with no trap to notice
    /// it. The second is what keeps finding 1 in `docs/UPSTREAM-FINDINGS.md`
    /// honest — if the specification were wrong somewhere else as well the
    /// filed patch would be incomplete, and if it stopped being wrong at 1 and
    /// 2 the finding would be fixed and this test obsolete. Either way the
    /// claim is pinned rather than remembered.
    #[test]
    fn the_two_readings_differ_exactly_where_measured() {
        let oracle = packed_oracle();
        let mut spec_disagrees = std::collections::BTreeSet::new();
        for payload in 0..256u16 {
            for selector in 0..16u16 {
                let hw = [0, (selector << 8) | payload, 0];
                let want = oracle[(payload as usize) * 16 + selector as usize];
                assert_eq!(
                    packedimm12_vendor_value(&hw) as u32,
                    want,
                    "payload {payload:#04x} selector {selector}"
                );
                // The complement form has to track it, or `notpackedimm12`
                // would be right about the bits and wrong about the value.
                assert_eq!(
                    notpackedimm12_vendor_value(&hw) as u32,
                    !want,
                    "payload {payload:#04x} selector {selector}, complemented"
                );
                if packedimm12_value(&hw) as u32 != want {
                    spec_disagrees.insert(selector);
                }
            }
        }
        assert_eq!(
            spec_disagrees.into_iter().collect::<Vec<_>>(),
            vec![1, 2],
            "the specification is supposed to be wrong at selectors 1 and 2, \
             and right everywhere else"
        );
    }

    #[test]
    fn packedimm12_literal_form() {
        // imm2427 = 0 -> the 8-bit literal passes through.
        let hw = [0, 0x00AB, 0];
        assert_eq!(packedimm12_value(&hw), 0xAB);
    }

    #[test]
    fn packedimm12_replicates_to_four_bytes() {
        // imm2427 = 3 -> 0xAB becomes 0xABABABAB.
        let hw = [0, 0x03AB, 0];
        assert_eq!(packedimm12_value(&hw), 0xABAB_ABAB_u32 as i64);
    }

    #[test]
    fn packedimm12_two_byte_form() {
        // imm2427 = 1 -> imm<<24 | imm<<8.
        let hw = [0, 0x01AB, 0];
        assert_eq!(packedimm12_value(&hw), 0xAB00_AB00_u32 as i64);
    }

    #[test]
    fn packedimm12_shifted_bitmask_form() {
        // imm2627 = 1, mantissa 0, shift 0 -> (0x80 << 24) = 0x80000000.
        // bits: imm1622 = 0 (0..6), imm2325 = 0 (7..9), imm2627 = 1 (10..11)
        let hw = [0, 1 << 10, 0];
        assert_eq!(packedimm12_value(&hw), 0x8000_0000_u32 as i64);
        // Same, shifted right by 4.
        let hw = [0, (1 << 10) | (4 << 7), 0];
        assert_eq!(packedimm12_value(&hw), 0x0800_0000);
    }

    #[test]
    fn notpackedimm12_is_the_complement() {
        let hw = [0, 0x00AB, 0];
        assert_eq!(notpackedimm12_value(&hw), 0xFFFF_FF54_u32 as i64);
    }

    // ── jump targets ───────────────────────────────────────────────────

    #[test]
    fn jaddr9_matches_the_observed_sample() {
        // From the committed cross-check output:
        //   00000032  00 4f   jz r0,0x00000052
        // Halfword is 0x4f00: imm0812 = (0x4f00 >> 8) & 0x1f = 0x0f,
        // imm0406s = 0. next = 0x34. 0x0f << 1 = 30 -> 0x34 + 0x1e = 0x52.
        assert_eq!(jaddr9_value(&[0x4f00, 0, 0], 0x34), 0x52);
    }

    #[test]
    fn jaddr9_handles_a_backward_branch() {
        // imm0406s = -1 contributes -64; imm0812 = 0.
        let hw = [0b0111_0000u16, 0, 0];
        assert_eq!(jaddr9_value(&hw, 0x100), 0x100 - 64);
    }

    #[test]
    fn jaddr9e_doubles_a_signed_nine_bit_offset() {
        assert_eq!(jaddr9e_value(&[0, 0x0004, 0], 0x20), 0x28);
        // 0x1FF is -1 in nine bits.
        assert_eq!(jaddr9e_value(&[0, 0x01FF, 0], 0x20), 0x1E);
    }

    #[test]
    fn jaddr16_doubles_a_signed_halfword() {
        assert_eq!(jaddr16_value(&[0, 0x0010, 0], 0x100), 0x120);
        assert_eq!(jaddr16_value(&[0, 0xFFFF, 0], 0x100), 0xFE);
    }

    #[test]
    fn jaddr16e_reads_the_third_halfword() {
        assert_eq!(jaddr16e_value(&[0, 0, 0x0010], 0x100), 0x120);
    }

    #[test]
    fn jaddr23_combines_a_signed_high_field_with_a_shifted_low_one() {
        // imm0005s = 0, imm1631 = 8 -> +16.
        assert_eq!(jaddr23_value(&[0, 8, 0], 0x1000), 0x1010);
        // imm0005s = -1 -> -(1<<17).
        assert_eq!(jaddr23_value(&[0x3F, 0, 0], 0x40000), 0x40000 - (1 << 17));
    }

    #[test]
    fn jaddr32_is_not_shifted() {
        // The low halfword is a byte offset, unlike every other jaddr.
        assert_eq!(jaddr32_value(&[0, 0x0010, 0x0000], 0x100), 0x110);
        assert_eq!(jaddr32_value(&[0, 0x0000, 0x0001], 0x0), 0x1_0000);
    }

    // ── split register field ───────────────────────────────────────────

    #[test]
    fn regcxl_selects_even_and_odd_banks() {
        // regCxle index 0..3 at bits 7..8, bank select at bit 3.
        assert_eq!(regCxl_name(&[0x0000, 0, 0]), "r0");
        assert_eq!(regCxl_name(&[0x0008, 0, 0]), "r1");
        assert_eq!(regCxl_name(&[0x0080, 0, 0]), "r2");
        assert_eq!(regCxl_name(&[0x0088, 0, 0]), "r3");
        assert_eq!(regCxl_name(&[0x0180, 0, 0]), "r6");
        assert_eq!(regCxl_name(&[0x0188, 0, 0]), "r7");
    }

    // ── register lists ─────────────────────────────────────────────────

    #[test]
    fn reglist_bitmap_is_descending_and_comma_separated() {
        assert_eq!(render(pshmap, [0, 0b0000_0011, 0], 0), "r1,r0");
        assert_eq!(render(pshmap, [0, 0b0000_0111, 0], 0), "r2,r1,r0");
        assert_eq!(render(popmap, [0, 0b1000_0000_0000_0001, 0], 0), "r15,r0");
    }

    #[test]
    fn empty_bitmap_renders_nothing() {
        assert_eq!(render(pshmap, [0, 0, 0], 0), "");
    }

    #[test]
    fn single_bit_bitmap_has_no_separator() {
        assert_eq!(render(pshmap, [0, 1 << 5, 0], 0), "r5");
    }

    #[test]
    fn reglist_down_to_r4_runs_descending() {
        // ins0003 = 7 -> r7,r6,r5,r4
        assert_eq!(render(pushreglist4, [7, 0, 0], 0), "r7,r6,r5,r4");
        // The boundary case: ins0003 = 4 -> just r4.
        assert_eq!(render(pushreglist4, [4, 0, 0], 0), "r4");
    }

    #[test]
    fn reglist_from_r3_runs_down_to_the_boundary() {
        // ins0003 = 0 -> r3,r2,r1,r0
        assert_eq!(render(pushreglist3, [0, 0, 0], 0), "r3,r2,r1,r0");
        assert_eq!(render(pushreglist3, [3, 0, 0], 0), "r3");
    }

    #[test]
    fn pshretsregs_brackets_rets_and_the_run() {
        assert_eq!(render(pshretsregs, [5, 0, 0], 0), "{rets,r5,r4}");
    }

    #[test]
    fn poppcregs_brackets_pc_and_the_run() {
        assert_eq!(render(poppcregs, [6, 0, 0], 0), "{pc,r6,r5,r4}");
    }

    #[test]
    fn popsrmap_covers_only_the_first_four_special_registers() {
        assert_eq!(render(popsrmap, [0b1001, 0, 0], 0), "rets,reti");
    }
}
