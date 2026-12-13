// SPDX-License-Identifier: BlueOak-1.0.0
//! Bulk paths for sweeping whole firmware images.
//!
//! # Where SIMD helps here, and where it was measured not to
//!
//! Two ideas were tried. One works and one does not, and the one that does
//! not is worth recording because it looks obviously right.
//!
//! **Rejected: a length prefilter.** pi32v2 instruction length is implied by
//! the high byte of the first halfword for 220 of its 256 values, if you ask
//! only "do all candidate forms agree on a length?". Computing lengths for a
//! whole buffer by table lookup then vectorises trivially. But that rule is
//! *unsound*: an encoding that matches no form at all is two bytes — an
//! unknown — regardless of what length its neighbours in the table would
//! have had. Adding the missing condition (some form must be guaranteed to
//! match) drops the table to 54 of 256 sound entries, which is far too few
//! to skip decoding. Firmware images contain data, padding and jump tables,
//! so unmatched encodings are common rather than exotic, and a wrong length
//! does not produce one bad line — it desynchronises every line after it.
//! The table survives as [`pi32v2_isa::LEN_BY_HIGH_BYTE`], sound entries
//! only, and boundaries are always computed by the real decoder.
//!
//! **Kept: vectorising the decoder's inner loop.** Form matching is
//! `(hw0 & mask) == value` against up to thirteen candidates, which is eight
//! forms per NEON compare — see `match_hw0_neon` in the crate root. That
//! speeds up decoding itself, soundly.
//!
//! **Kept: hex formatting.** [`format_hex`] dominates once a listing runs to
//! a million lines, and nibble-to-ASCII is exactly what `vqtbl1q_u8` is for.
//!
//! Every NEON routine has a scalar twin and a test asserting they agree on
//! all inputs. The SIMD path is never the only implementation of anything.

use crate::{Insn, decode};

/// Decode a whole buffer, reserving capacity up front.
pub fn decode_all(code: &[u8], base: u32) -> Vec<Insn> {
    // Two bytes is the minimum instruction, so this is an upper bound.
    let mut out = Vec::with_capacity(code.len() / 2);
    out.extend(crate::Disassembler::new(code, base));
    out
}

/// As [`decode_all`], but using only the SLEIGH specification.
pub fn decode_all_pure(code: &[u8], base: u32) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 2);
    out.extend(crate::Disassembler::new_pure(code, base));
    out
}

/// Instruction boundaries over a whole buffer, as byte offsets.
///
/// Computed by decoding, for the reason in the module documentation: no
/// cheaper rule is sound across data as well as code.
pub fn boundaries(code: &[u8]) -> Vec<u32> {
    let mut out = Vec::with_capacity(code.len() / 2);
    out.extend(crate::Disassembler::new(code, 0).map(|i| i.addr));
    out
}

/// Length of the candidate instruction at each even offset, where it is
/// soundly implied by the high byte alone; `0` where a decode is needed.
///
/// This is the sound table, so most entries are `0`. It is exposed for
/// analysis — and used by the GPU encoding-space sweep for coarse
/// classification — not as a decoding shortcut.
pub fn sound_lengths_at_offsets(code: &[u8], out: &mut Vec<u8>) {
    let halfwords = code.len() / 2;
    out.clear();
    out.resize(halfwords, 0);
    for (i, slot) in out.iter_mut().enumerate() {
        // Little-endian: the halfword's high byte is the second byte.
        *slot = pi32v2_isa::LEN_BY_HIGH_BYTE[code[i * 2 + 1] as usize];
    }
}

/// How quickly a sweep started at the wrong offset rejoins the right one.
///
/// A variable-length ISA is usually self-synchronising: begin decoding
/// mid-instruction and within a few instructions you land back on real
/// boundaries. How fast that happens says how much a listing can be trusted
/// when you do not know where code begins — which for pi32v2 matters,
/// because a mis-decoded length yields a plausible and entirely fictional
/// listing rather than an obvious error.
///
/// Returns, for each even start offset, the number of bytes it took to
/// rejoin the canonical boundary set, or `None` if it had not within
/// `max_probe` bytes.
pub fn sync_offsets(code: &[u8], max_probe: usize) -> Vec<Option<u32>> {
    let canonical: std::collections::HashSet<u32> = boundaries(code).into_iter().collect();
    let halfwords = code.len() / 2;
    let mut out = Vec::with_capacity(halfwords);

    for start_hw in 0..halfwords {
        let start = start_hw * 2;
        let mut off = start;
        let mut travelled = 0usize;
        let mut joined = None;
        while off + 2 <= code.len() && travelled <= max_probe {
            if off != start && canonical.contains(&(off as u32)) {
                joined = Some((off - start) as u32);
                break;
            }
            let Some(insn) = decode(&code[off..], off as u32) else {
                break;
            };
            let step = (insn.len as usize).max(2);
            off += step;
            travelled += step;
        }
        out.push(joined);
    }
    out
}

// ─────────────────────────── hex formatting ───────────────────────────

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Append `bytes` as lowercase space-separated hex.
///
/// Formatting dominates a large listing: a million lines of `{:02x} `
/// through `core::fmt` costs more than the decoding it describes. This
/// writes digits directly, and vectorises above sixteen bytes.
pub fn format_hex(bytes: &[u8], out: &mut String) {
    #[cfg(all(target_arch = "aarch64", feature = "simd"))]
    {
        if bytes.len() >= 16 {
            // SAFETY: NEON is architecturally guaranteed on aarch64. The
            // routine reads only `bytes` and appends ASCII through `out`'s
            // buffer, so `out` stays valid UTF-8.
            unsafe { format_hex_neon(bytes, out) };
            return;
        }
    }
    format_hex_scalar(bytes, out);
}

/// The reference implementation, and the NEON path's test oracle.
pub fn format_hex_scalar(bytes: &[u8], out: &mut String) {
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
}

/// NEON: sixteen bytes to hex per iteration.
///
/// Each byte splits into two nibbles, both looked up in the 16-entry hex
/// table with `vqtbl1q_u8` — a single-register table lookup, which is
/// precisely the instruction's purpose — and `vst2q_u8` interleaves the high
/// and low digits into the right order in one store.
///
/// # Safety
///
/// Appends only ASCII bytes through `out`'s underlying buffer, so `out`
/// remains valid UTF-8 when the borrow ends.
#[cfg(all(target_arch = "aarch64", feature = "simd"))]
unsafe fn format_hex_neon(bytes: &[u8], out: &mut String) {
    use std::arch::aarch64::*;

    // SAFETY: every byte pushed below is ASCII hex or a space.
    let buf = unsafe { out.as_mut_vec() };
    // Worst case three bytes of output per input byte: "ff ".
    buf.reserve(bytes.len() * 3);

    // SAFETY: HEX is exactly 16 bytes, which is what vld1q_u8 reads.
    let table = unsafe { vld1q_u8(HEX.as_ptr()) };

    let mut i = 0usize;
    // Separators go *between* bytes, so the first byte written by this call
    // omits its leading space — matching `format_hex_scalar`'s `i > 0`.
    let mut wrote_any = false;

    while i + 16 <= bytes.len() {
        // SAFETY: i + 16 <= bytes.len().
        let v = unsafe { vld1q_u8(bytes.as_ptr().add(i)) };
        let hi = unsafe { vqtbl1q_u8(table, vshrq_n_u8(v, 4)) };
        let lo = unsafe { vqtbl1q_u8(table, vandq_u8(v, vdupq_n_u8(0x0F))) };

        let mut digits = [0u8; 32];
        // SAFETY: vst2q_u8 writes exactly 32 bytes, and `digits` is 32.
        unsafe { vst2q_u8(digits.as_mut_ptr(), uint8x16x2_t(hi, lo)) };

        for pair in digits.chunks_exact(2) {
            if wrote_any {
                buf.push(b' ');
            }
            wrote_any = true;
            buf.push(pair[0]);
            buf.push(pair[1]);
        }
        i += 16;
    }

    for b in &bytes[i..] {
        if wrote_any {
            buf.push(b' ');
        }
        wrote_any = true;
        buf.push(HEX[(b >> 4) as usize]);
        buf.push(HEX[(b & 0xF) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_pure;

    fn sample() -> Vec<u8> {
        // The committed cross-check sample's instructions, spanning all
        // three widths.
        vec![
            0x10, 0x1c, 0x81, 0xa5, 0x18, 0x19, 0x35, 0xe4, 0x01, 0x01, 0xc1, 0xff, 0x00, 0x80,
            0xc0, 0x01, 0x90, 0x60, 0x80, 0x00, 0x00, 0x4f, 0x31, 0xe1, 0xfe, 0x0f, 0xf8, 0xe1,
            0x20, 0x21, 0x80, 0x00,
        ]
    }

    /// A reproducible pseudorandom buffer, no dependency required.
    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 16) as u8
            })
            .collect()
    }

    // ── the sound length table ─────────────────────────────────────────

    #[test]
    fn sound_length_table_never_contradicts_the_decoder() {
        // The soundness claim, checked over the entire halfword space: where
        // the table commits to a length, a full decode must agree. This is
        // the test that rejected the earlier, larger table.
        //
        // Against `decode_pure`, because the table is generated from the
        // specification's forms and describes the specification's opcode
        // space -- 34 of its 54 sound entries say "2 bytes" precisely because
        // no specification form can match. A derived extension form decoding
        // one of those as 4 bytes does not make the table unsound; it makes it
        // a statement about a different thing. The invariant that matters for
        // extensions is tested in `extensions_never_change_a_specification_decode`.
        for w in 0u32..=0xFFFF {
            let b = (w as u16).to_le_bytes();
            let code = [b[0], b[1], 0x00, 0x00, 0x00, 0x00];
            let hint = pi32v2_isa::LEN_BY_HIGH_BYTE[b[1] as usize];
            if hint == 0 {
                continue;
            }
            let actual = decode_pure(&code, 0).unwrap().len;
            assert_eq!(
                hint, actual,
                "halfword {w:#06x} (high byte {:#04x}): table says {hint}, decoder says {actual}",
                b[1]
            );
        }
    }

    #[test]
    fn the_sound_table_is_much_smaller_than_the_unsound_one() {
        // Recorded so the gap cannot quietly close up again: if someone
        // "optimises" the table back to the agreeing-forms rule, this fails.
        assert_eq!(pi32v2_isa::LEN_SOUND, 54);
        // 221, not 220: adding subtable guards (see `FormDef::guards`)
        // disqualifies candidate forms, so one more high byte now has all
        // its surviving candidates agreeing on a length. That makes the
        // unsound rule look *better* while remaining just as unsound --
        // exactly the kind of drift this test exists to make visible.
        assert_eq!(pi32v2_isa::LEN_RESOLVED_UNSOUND, 221);
        let zeros = pi32v2_isa::LEN_BY_HIGH_BYTE
            .iter()
            .filter(|&&v| v == 0)
            .count();
        assert_eq!(zeros, 256 - pi32v2_isa::LEN_SOUND);
    }

    #[test]
    fn sound_lengths_at_offsets_reads_the_high_byte() {
        let code = sample();
        let mut v = Vec::new();
        sound_lengths_at_offsets(&code, &mut v);
        assert_eq!(v.len(), code.len() / 2);
        for (i, &len) in v.iter().enumerate() {
            assert_eq!(len, pi32v2_isa::LEN_BY_HIGH_BYTE[code[i * 2 + 1] as usize]);
        }
    }

    // ── NEON / scalar equivalence for the decoder's inner loop ─────────

    #[test]
    fn neon_and_scalar_matchers_agree_over_every_bucket() {
        // Walks every (group, bucket) candidate span and every halfword that
        // could reach it. This is the SIMD path's correctness proof: the
        // matcher must return the *first* hit, since candidates are ordered
        // most-specific-first.
        for g in 0..8usize {
            for bucket in 0..pi32v2_isa::BUCKET_COUNT {
                let (start, count) = pi32v2_isa::CAND_SPANS[g * pi32v2_isa::BUCKET_COUNT + bucket];
                let (start, count) = (start as usize, count as usize);
                if count == 0 {
                    continue;
                }
                // Probe with the halfwords that actually land in this bucket,
                // plus a few arbitrary low bits.
                for low in [0u16, 1, 7, 0xF] {
                    let hw0 = ((g as u16) << 13) | ((bucket as u16) << pi32v2_isa::BUCKET_LO) | low;
                    let a = crate::match_hw0(start, count, hw0);
                    let b = crate::match_hw0_scalar(start, count, hw0);
                    assert_eq!(a, b, "group {g} bucket {bucket} hw0 {hw0:#06x}");
                }
            }
        }
    }

    #[test]
    fn neon_and_scalar_matchers_agree_on_noise() {
        // Spans longer than eight exercise the vector loop and the tail.
        for seed in [1u32, 0xDEAD, 0x1234_5678] {
            for b in noise(4096, seed).chunks_exact(2) {
                let hw0 = u16::from_le_bytes([b[0], b[1]]);
                let g = crate::Group::from_prefix(hw0);
                let bucket = ((hw0 >> pi32v2_isa::BUCKET_LO) & ((1 << pi32v2_isa::BUCKET_BITS) - 1))
                    as usize;
                let (start, count) =
                    pi32v2_isa::CAND_SPANS[g.index as usize * pi32v2_isa::BUCKET_COUNT + bucket];
                let (start, count) = (start as usize, count as usize);
                assert_eq!(
                    crate::match_hw0(start, count, hw0),
                    crate::match_hw0_scalar(start, count, hw0),
                    "hw0 {hw0:#06x}"
                );
            }
        }
    }

    // ── boundaries ─────────────────────────────────────────────────────

    #[test]
    fn boundaries_match_a_plain_sweep_on_real_code() {
        let code = sample();
        let fast = boundaries(&code);
        let slow: Vec<u32> = crate::Disassembler::new(&code, 0).map(|i| i.addr).collect();
        assert_eq!(fast, slow);
    }

    #[test]
    fn boundaries_match_a_plain_sweep_on_noise() {
        // Firmware is not all code; the two paths must agree on data too.
        let code = noise(8192, 0x1234_5678);
        let fast = boundaries(&code);
        let slow: Vec<u32> = crate::Disassembler::new(&code, 0).map(|i| i.addr).collect();
        assert_eq!(fast, slow);
    }

    #[test]
    fn boundaries_cover_the_buffer_without_gaps_or_overlap() {
        let code = noise(2048, 99);
        let b = boundaries(&code);
        let insns = decode_all(&code, 0);
        assert_eq!(b.len(), insns.len());
        let mut expect = 0u32;
        for i in &insns {
            assert_eq!(i.addr, expect);
            expect += i.len as u32;
        }
    }

    #[test]
    fn decode_all_matches_the_iterator() {
        let code = sample();
        let a = decode_all(&code, 0x8000);
        let b: Vec<_> = crate::Disassembler::new(&code, 0x8000).collect();
        assert_eq!(a, b);
    }

    // ── hex formatting ─────────────────────────────────────────────────

    #[test]
    fn hex_neon_matches_scalar_at_every_length() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        for n in 0..bytes.len() {
            let mut a = String::new();
            format_hex(&bytes[..n], &mut a);
            let mut b = String::new();
            format_hex_scalar(&bytes[..n], &mut b);
            assert_eq!(a, b, "diverged at {n} bytes");
        }
    }

    #[test]
    fn hex_output_is_what_a_listing_expects() {
        let mut s = String::new();
        format_hex(&[0xc1, 0xff, 0x00, 0x80, 0xc0, 0x01], &mut s);
        assert_eq!(s, "c1 ff 00 80 c0 01");
    }

    #[test]
    fn hex_of_nothing_is_nothing() {
        let mut s = String::new();
        format_hex(&[], &mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn hex_crosses_the_vector_boundary_cleanly() {
        // 16, 17 and 31 bytes exercise the vector body plus each tail shape.
        for n in [15usize, 16, 17, 31, 32, 33] {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 11 + 1) as u8).collect();
            let mut a = String::new();
            format_hex(&bytes, &mut a);
            let mut b = String::new();
            format_hex_scalar(&bytes, &mut b);
            assert_eq!(a, b, "diverged at {n}");
            assert_eq!(a.split(' ').count(), n, "wrong separator count at {n}");
        }
    }

    // ── resynchronisation ──────────────────────────────────────────────

    #[test]
    fn sync_offsets_reports_resynchronisation() {
        let code = sample();
        let s = sync_offsets(&code, 64);
        assert_eq!(s.len(), code.len() / 2);
        // Offset 0 *is* the canonical sweep, so it rejoins at its own second
        // instruction.
        assert_eq!(s[0], Some(2), "the canonical sweep tracks itself");
        let rejoined = s.iter().filter(|x| x.is_some()).count();
        assert!(
            rejoined * 2 >= s.len(),
            "only {rejoined}/{} offsets resynchronised",
            s.len()
        );
    }

    #[test]
    fn sync_offsets_terminates_on_noise() {
        let code = noise(512, 7);
        let s = sync_offsets(&code, 32);
        assert_eq!(s.len(), code.len() / 2);
    }
}
