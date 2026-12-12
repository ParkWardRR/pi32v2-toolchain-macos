// SPDX-License-Identifier: BlueOak-1.0.0
//! A native pi32v2 disassembler.
//!
//! Decoding one instruction is three steps:
//!
//! 1. **Group** — the top three bits of the first halfword (`prefix`) select
//!    an instruction group. Groups 0–5 are direct; 6 and 7 are special, see
//!    [`Group::from_prefix`].
//! 2. **Match** — an 8-bit index on halfword-0 bits 4..=11 narrows 322 forms
//!    to at most thirteen candidates, which are tried most-specific-first.
//! 3. **Render** — the generated renderer prints operands, delegating packed
//!    immediates, branch targets and register lists to hand-written helpers.
//!
//! Instructions are 2, 4 or 6 bytes, and the length comes from the matched
//! form. That makes length a *consequence* of matching rather than something
//! read off a header, which is why boundary agreement with an independent
//! decoder is the property worth testing — a tool that mis-matches one form
//! does not print one bad line, it desynchronises everything after it.
//!
//! ```
//! use pi32v2_dis::Disassembler;
//! // `add r0, r1, r0` — two bytes, group 0.
//! let mut d = Disassembler::new(&[0x10, 0x1c], 0);
//! let insn = d.next().unwrap();
//! assert_eq!(insn.len, 2);
//! assert_eq!(insn.mnemonic(), "add");
//! ```

#![forbid(unsafe_op_in_unsafe_fn)]

use pi32v2_isa::{
    BUCKET_BITS, BUCKET_COUNT, BUCKET_LO, CAND_IDS, CAND_M0, CAND_SPANS, CAND_V0, ExtraCmp,
    FORMS, FormDef, Sink, TextSink,
};

pub mod bulk;
pub mod sweep;
pub mod stream;

pub use pi32v2_isa::SPEC_COMMIT;

/// pi32v2 instructions are two-byte aligned (`define alignment = 2`).
pub const ALIGNMENT: u32 = 2;

/// Whether this build decodes through the NEON paths or the scalar ones.
///
/// Both produce identical output — that is asserted by the equivalence tests
/// in [`bulk`] — so this is for reporting, not for behaviour.
pub const NEON: bool = cfg!(all(target_arch = "aarch64", feature = "simd"));

/// The instruction group, decoded from the `prefix` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// The group a form must declare to match: 0..=7.
    pub index: u8,
    /// This instruction executes in parallel with its successor.
    ///
    /// `prefix=6` is a group-0 instruction marked parallel; `prefix=7` with
    /// halfword-0 bits 11..=12 equal to `0b10` is the extended-set
    /// equivalent. Both introduce a delay slot: the *next* instruction
    /// executes first. See pi32v2.slaspec:404.
    pub parallel: bool,
}

impl Group {
    /// Derive the group from a first halfword.
    ///
    /// SLEIGH computes this in its `parainst` table, which sets the `group`
    /// context field before any instruction pattern is matched:
    ///
    /// ```text
    /// prefix < 6   group = prefix                  not parallel
    /// prefix = 6   group = 0                       parallel
    /// prefix = 7   group = 7, parallel iff bits 11..=12 == 0b10
    /// ```
    ///
    /// The `prefix=6` remap is the only context effect that can change an
    /// instruction's *length*, since it sends decoding into a different
    /// group's form table.
    #[inline]
    pub fn from_prefix(hw0: u16) -> Group {
        let prefix = (hw0 >> 13) as u8;
        match prefix {
            0..=5 => Group {
                index: prefix,
                parallel: false,
            },
            6 => Group {
                index: 0,
                parallel: true,
            },
            _ => Group {
                index: 7,
                parallel: ((hw0 >> 11) & 0b11) == 0b10,
            },
        }
    }
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub addr: u32,
    /// 2, 4 or 6.
    pub len: u8,
    /// Index into [`pi32v2_isa::FORMS`], or `None` when nothing matched.
    pub form: Option<u16>,
    pub group: Group,
    /// The instruction's bytes, `len` of them valid.
    pub bytes: [u8; 6],
}

impl Insn {
    /// The halfwords, little-endian, zero beyond `len`.
    #[inline]
    pub fn halfwords(&self) -> [u16; 3] {
        [
            u16::from_le_bytes([self.bytes[0], self.bytes[1]]),
            u16::from_le_bytes([self.bytes[2], self.bytes[3]]),
            u16::from_le_bytes([self.bytes[4], self.bytes[5]]),
        ]
    }

    /// The valid bytes.
    #[inline]
    pub fn byte_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// The address of the following instruction — what pc-relative branch
    /// targets are computed against.
    #[inline]
    pub fn next_addr(&self) -> u32 {
        self.addr.wrapping_add(self.len as u32)
    }

    pub fn def(&self) -> Option<&'static FormDef> {
        self.form.map(|i| &FORMS[i as usize])
    }

    pub fn mnemonic(&self) -> &'static str {
        self.def().map(|d| d.mnemonic).unwrap_or("<unknown>")
    }

    /// The SLEIGH file and line this form came from.
    pub fn spec_src(&self) -> &'static str {
        self.def().map(|d| d.src).unwrap_or("")
    }

    pub fn is_known(&self) -> bool {
        self.form.is_some()
    }

    /// Render the operands into a sink.
    pub fn render(&self, out: &mut dyn Sink) {
        match self.form {
            Some(id) => pi32v2_isa::render(id, &self.halfwords(), self.next_addr(), out),
            None => out.lit("<unknown>"),
        }
    }

    /// Render to a `String`. Allocates; prefer [`Insn::render`] with a
    /// reusable sink on a hot path.
    pub fn text(&self) -> String {
        let mut s = TextSink::new();
        self.render(&mut s);
        s.as_str().to_string()
    }
}

/// Decode the instruction at the start of `code`.
///
/// Returns `None` only when fewer than two bytes remain. An unrecognised
/// encoding still yields an `Insn`, with `form: None` and `len: 2`, so a
/// sweep can resynchronise at the next aligned halfword rather than stopping.
pub fn decode(code: &[u8], addr: u32) -> Option<Insn> {
    if code.len() < 2 {
        return None;
    }
    let hw0 = u16::from_le_bytes([code[0], code[1]]);
    let group = Group::from_prefix(hw0);

    let hw = [
        hw0,
        if code.len() >= 4 {
            u16::from_le_bytes([code[2], code[3]])
        } else {
            0
        },
        if code.len() >= 6 {
            u16::from_le_bytes([code[4], code[5]])
        } else {
            0
        },
    ];

    let bucket = ((hw0 >> BUCKET_LO) & ((1 << BUCKET_BITS) - 1)) as usize;
    let (start, count) = CAND_SPANS[group.index as usize * BUCKET_COUNT + bucket];
    let (start, count) = (start as usize, count as usize);

    let mut i = 0usize;
    while i < count {
        // The halfword-0 filter rejects most candidates, and is the part
        // worth vectorising: eight forms tested per iteration.
        let hit = match_hw0(start + i, count - i, hw0);
        let Some(k) = hit else { break };
        i += k;
        let id = CAND_IDS[start + i];
        i += 1;

        let f = &FORMS[id as usize];
        // A form cannot match if its halfwords are not all present: the
        // trailing bytes would be read as zero and could match spuriously.
        if (f.len as usize) > code.len() {
            continue;
        }
        if hw[1] & f.masks[1] != f.values[1] || hw[2] & f.masks[2] != f.values[2] {
            continue;
        }
        if !extras_hold(f, &hw) || !guards_hold(f, &hw) {
            continue;
        }
        let mut bytes = [0u8; 6];
        bytes[..f.len as usize].copy_from_slice(&code[..f.len as usize]);
        return Some(Insn {
            addr,
            len: f.len,
            form: Some(id),
            group,
            bytes,
        });
    }

    // Nothing matched. Report two bytes so the caller realigns.
    let mut bytes = [0u8; 6];
    bytes[..2].copy_from_slice(&code[..2]);
    Some(Insn {
        addr,
        len: 2,
        form: None,
        group,
        bytes,
    })
}

/// Index of the first candidate in `[from, from + len)` whose halfword-0
/// mask/value pair accepts `hw0`, relative to `from`.
///
/// This is the decoder's inner loop. Candidates are ordered
/// most-specific-first, so it must return the *first* hit, not any hit.
#[inline]
fn match_hw0(from: usize, len: usize, hw0: u16) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", feature = "simd"))]
    {
        // SAFETY: NEON is architecturally guaranteed on aarch64, and the
        // routine reads only CAND_M0/CAND_V0 within `from .. from + len`,
        // which the caller derived from CAND_SPANS.
        return unsafe { match_hw0_neon(from, len, hw0) };
    }
    #[cfg(not(all(target_arch = "aarch64", feature = "simd")))]
    match_hw0_scalar(from, len, hw0)
}

/// The reference implementation, and the oracle the NEON path is tested
/// against.
#[inline]
#[allow(dead_code)] // the oracle for the NEON path's equivalence test
fn match_hw0_scalar(from: usize, len: usize, hw0: u16) -> Option<usize> {
    (0..len).find(|&k| hw0 & CAND_M0[from + k] == CAND_V0[from + k])
}

/// NEON: test eight candidate forms per iteration.
///
/// `(hw0 & mask) == value` for eight `(mask, value)` pairs is two loads, an
/// AND, and a compare. The first matching lane is found by turning the
/// comparison result into a bitmask via `vshrn_n_u16` — the standard trick
/// for narrowing a 128-bit compare to a 64-bit lane map — and counting
/// trailing zeros.
///
/// # Safety
///
/// `from + len` must be within `CAND_M0` and `CAND_V0`.
#[cfg(all(target_arch = "aarch64", feature = "simd"))]
#[inline]
unsafe fn match_hw0_neon(from: usize, len: usize, hw0: u16) -> Option<usize> {
    use std::arch::aarch64::*;

    debug_assert!(from + len <= CAND_M0.len());

    let broadcast = unsafe { vdupq_n_u16(hw0) };
    let mut k = 0usize;
    while k + 8 <= len {
        // SAFETY: k + 8 <= len and from + len is in bounds.
        let m = unsafe { vld1q_u16(CAND_M0.as_ptr().add(from + k)) };
        let v = unsafe { vld1q_u16(CAND_V0.as_ptr().add(from + k)) };
        let eq = unsafe { vceqq_u16(vandq_u16(broadcast, m), v) };
        // Narrow each 16-bit all-ones/all-zeros lane to 8 bits, giving a
        // u64 with one byte per lane.
        let lanes = unsafe { vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(eq, 4)), 0) };
        if lanes != 0 {
            return Some(k + (lanes.trailing_zeros() / 8) as usize);
        }
        k += 8;
    }
    // Tail: at most seven candidates.
    while k < len {
        if hw0 & CAND_M0[from + k] == CAND_V0[from + k] {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// Do every invoked subtable's constraints admit at least one production?
///
/// SLEIGH will not select a form whose subtable has no applicable
/// production, and some forms describe a whole halfword only through a
/// subtable. Skipping this check makes those forms match encodings nothing
/// should match: `0c ff 3f 02` decoded as a four-byte `or` whose
/// `packedimm12` operand has no valid production, where Ghidra correctly
/// decodes nothing — and a spurious match does not produce one wrong line,
/// it moves every boundary after it.
#[inline]
pub(crate) fn guards_hold(f: &FormDef, hw: &[u16; 3]) -> bool {
    for g in f.guards {
        let mut ok = false;
        for (m, v) in g.alternatives {
            if hw[0] & m[0] == v[0] && hw[1] & m[1] == v[1] && hw[2] & m[2] == v[2] {
                ok = true;
                break;
            }
        }
        if !ok {
            return false;
        }
    }
    true
}

/// The six non-equality constraints in the spec, all range checks on token
/// fields in the stack and move categories.
#[inline]
pub(crate) fn extras_hold(f: &FormDef, hw: &[u16; 3]) -> bool {
    for e in f.extra {
        let width = (e.hi - e.lo + 1) as u32;
        let raw = ((hw[e.token as usize] as u32) >> e.lo) & ((1u32 << width) - 1);
        let v = if e.signed {
            let sh = 32 - width;
            (((raw as i32) << sh) >> sh) as i64
        } else {
            raw as i64
        };
        let ok = match e.cmp {
            ExtraCmp::Ne => v != e.value,
            ExtraCmp::Lt => v < e.value,
            ExtraCmp::Le => v <= e.value,
            ExtraCmp::Gt => v > e.value,
            ExtraCmp::Ge => v >= e.value,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// A linear sweep over a block of code.
///
/// Yields instructions from `base` until the buffer is exhausted. This is a
/// *linear* sweep, not a recursive descent: it assumes the whole buffer is
/// code, which is exactly the assumption the cross-check wants, since
/// llvm-objdump's `-d` of a `.text` section does the same thing.
pub struct Disassembler<'a> {
    code: &'a [u8],
    base: u32,
    offset: usize,
}

impl<'a> Disassembler<'a> {
    pub fn new(code: &'a [u8], base: u32) -> Self {
        Self {
            code,
            base,
            offset: 0,
        }
    }

    /// Bytes consumed so far.
    pub fn offset(&self) -> usize {
        self.offset
    }
}

impl Iterator for Disassembler<'_> {
    type Item = Insn;

    fn next(&mut self) -> Option<Insn> {
        let rest = self.code.get(self.offset..)?;
        let insn = decode(rest, self.base.wrapping_add(self.offset as u32))?;
        self.offset += insn.len as usize;
        Some(insn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_comes_from_the_top_three_bits() {
        assert_eq!(Group::from_prefix(0x1c10).index, 0); // add r0,r1,r0
        assert_eq!(Group::from_prefix(0xa581).index, 5); // lsr r1,r0,0x5
        assert_eq!(Group::from_prefix(0x4f00).index, 2); // jz r0,...
        assert_eq!(Group::from_prefix(0x6090).index, 3); // sw r0,[r1+0]
        assert_eq!(Group::from_prefix(0xe435).index, 7); // smin
    }

    #[test]
    fn prefix_six_is_group_zero_and_parallel() {
        // This is the one context effect that changes instruction length,
        // because it decodes against a different group's forms.
        let g = Group::from_prefix(0xC000);
        assert_eq!(g.index, 0);
        assert!(g.parallel);
    }

    #[test]
    fn prefix_seven_is_parallel_only_for_bits_eleven_twelve_equal_two() {
        // 0b10 at bits 11..=12 -> parallel.
        assert!(Group::from_prefix(0xE000 | (0b10 << 11)).parallel);
        // 0b00, 0b01, 0b11 -> not parallel.
        assert!(!Group::from_prefix(0xE000).parallel);
        assert!(!Group::from_prefix(0xE000 | (0b01 << 11)).parallel);
        assert!(!Group::from_prefix(0xE000 | (0b11 << 11)).parallel);
    }

    // ── the committed cross-check sample, instruction by instruction ───
    //
    // These bytes and the expected lengths come from the 36/36 run recorded
    // in README.md, so they pin the decoder against output that both
    // llvm-objdump and Ghidra already agreed on.

    #[test]
    fn decodes_two_byte_add() {
        let i = decode(&[0x10, 0x1c], 0).unwrap();
        assert_eq!(i.len, 2);
        assert_eq!(i.mnemonic(), "add");
        assert!(i.text().starts_with("add"));
    }

    #[test]
    fn decodes_two_byte_shift() {
        let i = decode(&[0x81, 0xa5], 0x8).unwrap();
        assert_eq!(i.len, 2);
        assert_eq!(i.mnemonic(), "lsr");
    }

    #[test]
    fn decodes_four_byte_smin() {
        let i = decode(&[0x35, 0xe4, 0x01, 0x01], 0x10).unwrap();
        assert_eq!(i.len, 4);
        assert_eq!(i.mnemonic(), "smin");
    }

    #[test]
    fn decodes_six_byte_mov_imm32() {
        // c1 ff 00 80 c0 01  ->  mov r1,#0x1c08000
        let i = decode(&[0xc1, 0xff, 0x00, 0x80, 0xc0, 0x01], 0x16).unwrap();
        assert_eq!(i.len, 6, "this is the 6-byte form");
        assert_eq!(i.mnemonic(), "mov");
        assert!(
            i.text().contains("0x1c08000"),
            "expected the assembled 32-bit immediate, got {:?}",
            i.text()
        );
    }

    #[test]
    fn decodes_branch_target_relative_to_next() {
        // 00 4f at 0x32 -> jz r0, 0x52
        let i = decode(&[0x00, 0x4f], 0x32).unwrap();
        assert_eq!(i.len, 2);
        assert_eq!(i.mnemonic(), "jz");
        assert!(
            i.text().contains("0x00000052"),
            "expected target 0x52, got {:?}",
            i.text()
        );
    }

    #[test]
    fn decodes_negative_immediate() {
        // 31 e1 fe 0f -> add r1,r0,#-0x2
        let i = decode(&[0x31, 0xe1, 0xfe, 0x0f], 0x34).unwrap();
        assert_eq!(i.len, 4);
        assert_eq!(i.mnemonic(), "add");
        assert!(
            i.text().contains("-0x2"),
            "expected -0x2, got {:?}",
            i.text()
        );
    }

    #[test]
    fn decodes_rts() {
        let i = decode(&[0x80, 0x00], 0xe).unwrap();
        assert_eq!(i.len, 2);
        assert_eq!(i.mnemonic(), "rts");
    }

    // ── sweep behaviour ────────────────────────────────────────────────

    #[test]
    fn sweep_walks_mixed_widths() {
        // 2 + 2 + 4 + 2 + 6 bytes = 16, five instructions.
        let code = [
            0x10, 0x1c, // add    (2)
            0x81, 0xa5, // lsr    (2)
            0x35, 0xe4, 0x01, 0x01, // smin (4)
            0x80, 0x00, // rts    (2)
            0xc1, 0xff, 0x00, 0x80, 0xc0, 0x01, // mov imm32 (6)
        ];
        let got: Vec<_> = Disassembler::new(&code, 0).collect();
        assert_eq!(got.len(), 5);
        assert_eq!(
            got.iter().map(|i| i.len).collect::<Vec<_>>(),
            vec![2, 2, 4, 2, 6]
        );
        assert_eq!(
            got.iter().map(|i| i.addr).collect::<Vec<_>>(),
            vec![0, 2, 4, 8, 10]
        );
        assert!(got.iter().all(|i| i.is_known()));
    }

    #[test]
    fn sweep_consumes_every_byte_exactly_once() {
        let code: Vec<u8> = (0u16..512).flat_map(|w| w.to_le_bytes()).collect();
        let mut total = 0usize;
        for i in Disassembler::new(&code, 0) {
            assert_eq!(i.addr as usize, total);
            total += i.len as usize;
        }
        assert_eq!(total, code.len());
    }

    #[test]
    fn truncated_input_never_over_reads() {
        // A 6-byte form's leading halfword with only 4 bytes available must
        // not match the 6-byte form and claim bytes that are not there.
        let full = [0xc1, 0xff, 0x00, 0x80, 0xc0, 0x01];
        for n in 2..6 {
            let i = decode(&full[..n], 0).unwrap();
            assert!(
                (i.len as usize) <= n,
                "with {n} bytes available the decoder claimed {}",
                i.len
            );
        }
    }

    #[test]
    fn single_byte_input_decodes_nothing() {
        assert!(decode(&[0x10], 0).is_none());
        assert!(decode(&[], 0).is_none());
    }

    #[test]
    fn unknown_encoding_advances_by_alignment() {
        // Whatever this is, the sweep must keep making progress.
        let mut d = Disassembler::new(&[0xff, 0xff, 0xff, 0xff], 0);
        let first = d.next().unwrap();
        assert!(first.len >= 2);
    }

    #[test]
    fn decode_never_claims_a_length_outside_two_four_six() {
        for w in 0u32..=0xFFFF {
            let b = (w as u16).to_le_bytes();
            let code = [b[0], b[1], 0, 0, 0, 0];
            let i = decode(&code, 0).unwrap();
            assert!(
                matches!(i.len, 2 | 4 | 6),
                "halfword {w:#06x} decoded length {}",
                i.len
            );
        }
    }

    #[test]
    fn form_lengths_are_consistent_with_their_masks() {
        // A form constraining a halfword it does not claim to cover would be
        // a generator bug that silently matches uninspected bytes.
        for (i, f) in FORMS.iter().enumerate() {
            let covered = f.len as usize / 2;
            for hw in covered..3 {
                assert_eq!(
                    f.masks[hw], 0,
                    "form {i} ({}) is {} bytes but constrains halfword {hw}",
                    f.src, f.len
                );
            }
        }
    }
}
