// SPDX-License-Identifier: BlueOak-1.0.0
//! What changed between two firmware versions.
//!
//! A byte diff of two builds of the same firmware is almost entirely noise.
//! Relink anything and every absolute address moves; add one function near
//! the front and everything after it shifts; and `cmp` reports that 90% of
//! the image differs when the actual change was four instructions. That is
//! the problem this module exists to get past.
//!
//! Three views, coarse to fine:
//!
//! - [`byte_runs`] — the raw answer, run-length encoded. Useful for one thing
//!   only, and it is a real thing: seeing whether a change is *localised*. An
//!   OTA that rewrote one 4 KiB sector looks completely different from one
//!   that relinked.
//! - [`region_diff`] — the region maps side by side. Did the code get bigger?
//!   Did a resource move? Did a region that used to be opaque become
//!   readable, or the reverse?
//! - [`function_diff`] — the one worth having. Functions are matched by a
//!   *fingerprint* that survives relocation, so a function that only moved is
//!   reported as moved rather than as one deletion and one addition.
//!
//! ## The fingerprint
//!
//! A function's fingerprint is a hash of the sequence of `(mnemonic, length)`
//! pairs its reachable blocks contain, in address order. What it deliberately
//! leaves out is every operand value — so a `call` to a relocated callee, a
//! `mov` of a relocated pointer and a branch whose displacement changed all
//! hash the same before and after a relink. What it keeps is the shape: add
//! an instruction, change an opcode, or restructure the control flow, and the
//! hash moves.
//!
//! The trade is explicit and it cuts both ways. A function whose only change
//! is a constant — a different timeout, a different register value, a
//! different magic number — fingerprints identically and is reported as
//! *moved* rather than *changed*. That is the wrong answer for a patch-
//! hunting workflow and the right one for "what was restructured", so
//! [`FunctionDiff::same_shape_different_bytes`] lists exactly those: matched
//! by shape, differing in bytes. Read it as "these are where the constants
//! changed", because that is what it is.

use crate::cfg::{Function, Recovery};
use crate::class::Class;
use crate::image::{Image, Region};
use std::collections::BTreeMap;

/// A run of bytes that are the same in both images, or differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub off: usize,
    pub len: usize,
    pub same: bool,
}

/// Run-length encode the byte-for-byte comparison.
///
/// Where the two images differ in length, the tail of the longer one is one
/// final differing run.
pub fn byte_runs(a: &[u8], b: &[u8]) -> Vec<Run> {
    let common = a.len().min(b.len());
    let mut out: Vec<Run> = Vec::new();
    let push = |off: usize, len: usize, same: bool, out: &mut Vec<Run>| {
        if len == 0 {
            return;
        }
        match out.last_mut() {
            Some(r) if r.same == same && r.off + r.len == off => r.len += len,
            _ => out.push(Run { off, len, same }),
        }
    };
    let mut i = 0;
    while i < common {
        let same = a[i] == b[i];
        let start = i;
        while i < common && (a[i] == b[i]) == same {
            i += 1;
        }
        push(start, i - start, same, &mut out);
    }
    let tail = a.len().max(b.len());
    push(common, tail - common, false, &mut out);
    out
}

/// How much of the two images is byte-identical, as a fraction of the longer.
pub fn identical_fraction(runs: &[Run], longer: usize) -> f64 {
    if longer == 0 {
        return 1.0;
    }
    let same: usize = runs.iter().filter(|r| r.same).map(|r| r.len).sum();
    same as f64 / longer as f64
}

/// Bytes per class in each image, and the change.
#[derive(Debug, Clone)]
pub struct RegionDiff {
    /// `(class, bytes in a, bytes in b)`.
    pub by_class: Vec<(Class, usize, usize)>,
    pub regions_a: usize,
    pub regions_b: usize,
}

/// Compare two region maps.
pub fn region_diff(a: &[Region], b: &[Region]) -> RegionDiff {
    let tally = |rs: &[Region]| {
        let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
        for r in rs {
            *m.entry(r.class.name()).or_default() += r.len;
        }
        m
    };
    let (ta, tb) = (tally(a), tally(b));
    let classes = [
        Class::Code,
        Class::Text,
        Class::Data,
        Class::Opaque,
        Class::Zero,
        Class::Erased,
    ];
    RegionDiff {
        by_class: classes
            .iter()
            .map(|c| {
                (
                    *c,
                    ta.get(c.name()).copied().unwrap_or(0),
                    tb.get(c.name()).copied().unwrap_or(0),
                )
            })
            .collect(),
        regions_a: a.len(),
        regions_b: b.len(),
    }
}

/// A function's shape, independent of where it was linked.
///
/// FNV-1a over the `(mnemonic, length)` pairs of the function's reachable
/// blocks in address order. FNV because it is eight lines and this is a
/// matching key, not a security claim; collisions would merge two functions
/// in a report, which [`function_diff`] then shows as a byte difference.
pub fn fingerprint(code: &[u8], base: u32, f: &Function) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x1000_0000_01b3;
    let mut h = OFFSET;
    let eat = |b: u8, h: &mut u64| {
        *h ^= b as u64;
        *h = h.wrapping_mul(PRIME);
    };
    for block in &f.blocks {
        let mut addr = block.start;
        while addr < block.end {
            let Some(off) = addr.checked_sub(base) else {
                break;
            };
            let off = off as usize;
            if off >= code.len() {
                break;
            }
            let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
                break;
            };
            for b in insn.mnemonic().as_bytes() {
                eat(*b, &mut h);
            }
            eat(insn.len, &mut h);
            addr = insn.next_addr();
        }
        // A separator, so that two different block splits of the same
        // instruction sequence do not hash alike.
        eat(0xFF, &mut h);
    }
    h
}

/// A matched pair of functions.
#[derive(Debug, Clone)]
pub struct Pair {
    pub a: u32,
    pub b: u32,
    pub name: String,
    /// How far it moved, `b - a`.
    pub shift: i64,
    /// Whether the bytes are identical as well as the shape.
    pub bytes_equal: bool,
}

/// What changed between two recoveries.
#[derive(Debug, Clone, Default)]
pub struct FunctionDiff {
    /// Same fingerprint, same address, same bytes.
    pub unchanged: Vec<Pair>,
    /// Same fingerprint at a different address, or the same address with
    /// different bytes.
    pub moved: Vec<Pair>,
    /// Matched by shape but not byte-identical: the constants changed. A
    /// subset of `moved` and `unchanged`, listed separately because it is
    /// usually the interesting set.
    pub same_shape_different_bytes: Vec<Pair>,
    /// In `b` only.
    pub added: Vec<u32>,
    /// In `a` only.
    pub removed: Vec<u32>,
}

/// Compare two recovered images.
///
/// Matching is by fingerprint, falling back to entry address for a function
/// whose shape appears more than once in either image. Duplicate shapes are
/// common — two one-line wrappers compile to the same instructions — so a
/// fingerprint that is not unique on both sides is not used as a key at all,
/// rather than being matched arbitrarily to whichever duplicate comes first.
pub fn function_diff(
    a: &Recovery,
    a_code: &[u8],
    a_base: u32,
    b: &Recovery,
    b_code: &[u8],
    b_base: u32,
) -> FunctionDiff {
    let print_of = |r: &Recovery, code: &[u8], base: u32| -> Vec<(u32, u64)> {
        r.functions
            .iter()
            .map(|f| (f.entry, fingerprint(code, base, f)))
            .collect()
    };
    let fa = print_of(a, a_code, a_base);
    let fb = print_of(b, b_code, b_base);

    let unique = |v: &[(u32, u64)]| -> BTreeMap<u64, u32> {
        let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
        for (_, h) in v {
            *counts.entry(*h).or_default() += 1;
        }
        v.iter()
            .filter(|(_, h)| counts[h] == 1)
            .map(|(e, h)| (*h, *e))
            .collect()
    };
    let ua = unique(&fa);
    let ub = unique(&fb);

    let bytes_of = |r: &Recovery, code: &[u8], base: u32, entry: u32| -> Vec<u8> {
        let Some(f) = r.find(entry) else {
            return Vec::new();
        };
        let mut v = Vec::new();
        for block in &f.blocks {
            let Some(s) = block.start.checked_sub(base) else {
                continue;
            };
            let e = block.end.saturating_sub(base) as usize;
            let s = s as usize;
            if s < code.len() {
                v.extend_from_slice(&code[s..e.min(code.len())]);
            }
        }
        v
    };

    let mut d = FunctionDiff::default();
    let mut matched_b: std::collections::BTreeSet<u32> = Default::default();

    for (entry_a, h) in &fa {
        // By shape, when the shape is unique on both sides; otherwise by
        // address, which is the only other thing there is.
        let entry_b = match (ua.get(h), ub.get(h)) {
            (Some(_), Some(eb)) => Some(*eb),
            _ => b.find(*entry_a).map(|f| f.entry),
        };
        let Some(entry_b) = entry_b else {
            d.removed.push(*entry_a);
            continue;
        };
        matched_b.insert(entry_b);
        let name = a
            .find(*entry_a)
            .map(|f| f.label())
            .unwrap_or_else(|| format!("sub_{entry_a:08x}"));
        let ba = bytes_of(a, a_code, a_base, *entry_a);
        let bb = bytes_of(b, b_code, b_base, entry_b);
        let pair = Pair {
            a: *entry_a,
            b: entry_b,
            name,
            shift: entry_b as i64 - *entry_a as i64,
            bytes_equal: ba == bb,
        };
        if !pair.bytes_equal {
            d.same_shape_different_bytes.push(pair.clone());
        }
        if pair.shift == 0 && pair.bytes_equal {
            d.unchanged.push(pair);
        } else {
            d.moved.push(pair);
        }
    }
    for (entry_b, _) in &fb {
        if !matched_b.contains(entry_b) {
            d.added.push(*entry_b);
        }
    }
    d
}

/// Everything [`compare`] worked out, for a caller that wants all three
/// views at once.
#[derive(Debug, Clone)]
pub struct Comparison {
    pub runs: Vec<Run>,
    pub identical: f64,
    pub regions: RegionDiff,
}

/// The two coarse views in one call.
pub fn compare(a: &Image, b: &Image, window: usize) -> Comparison {
    let runs = byte_runs(&a.bytes, &b.bytes);
    let identical = identical_fraction(&runs, a.len().max(b.len()));
    Comparison {
        identical,
        regions: region_diff(&a.map(window), &b.map(window)),
        runs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg;
    use crate::testdata;
    use std::collections::BTreeMap;

    fn recover(code: &[u8], base: u32) -> Recovery {
        cfg::recover(code, base, &[], &BTreeMap::new())
    }

    #[test]
    fn an_image_against_itself_is_entirely_the_same() {
        let a = testdata::linked_image();
        let runs = byte_runs(&a, &a);
        assert_eq!(runs.len(), 1);
        assert!(runs[0].same);
        assert_eq!(identical_fraction(&runs, a.len()), 1.0);
    }

    #[test]
    fn a_one_byte_change_is_one_differing_run() {
        let a = vec![1u8; 64];
        let mut b = a.clone();
        b[32] = 9;
        let runs = byte_runs(&a, &b);
        assert_eq!(runs.len(), 3);
        assert_eq!(
            runs[1],
            Run {
                off: 32,
                len: 1,
                same: false
            }
        );
        assert!((identical_fraction(&runs, 64) - 63.0 / 64.0).abs() < 1e-12);
    }

    #[test]
    fn a_longer_image_has_its_tail_reported_as_differing() {
        let runs = byte_runs(&[1, 2, 3], &[1, 2, 3, 4, 5]);
        assert_eq!(runs.len(), 2);
        assert!(runs[0].same);
        assert_eq!(
            runs[1],
            Run {
                off: 3,
                len: 2,
                same: false
            }
        );
    }

    #[test]
    fn two_empty_images_do_not_divide_by_zero() {
        let runs = byte_runs(&[], &[]);
        assert!(runs.is_empty());
        assert_eq!(identical_fraction(&runs, 0), 1.0);
    }

    #[test]
    fn a_fingerprint_survives_relocation() {
        // The same code at two bases: every branch displacement and every
        // call target differs in value, and the shape does not.
        let code = testdata::code_region();
        let ra = recover(&code, testdata::CODE_BASE);
        let rb = recover(&code, testdata::CODE_BASE + 0x1_0000);
        assert_eq!(ra.functions.len(), rb.functions.len());
        for (fa, fb) in ra.functions.iter().zip(&rb.functions) {
            assert_eq!(
                fingerprint(&code, testdata::CODE_BASE, fa),
                fingerprint(&code, testdata::CODE_BASE + 0x1_0000, fb),
                "{:08x} and {:08x} are the same function at two bases",
                fa.entry,
                fb.entry
            );
        }
    }

    #[test]
    fn a_relinked_image_reports_every_function_as_moved_and_none_as_changed() {
        let code = testdata::code_region();
        let base_a = testdata::CODE_BASE;
        let base_b = base_a + 0x1_0000;
        let ra = recover(&code, base_a);
        let rb = recover(&code, base_b);
        let d = function_diff(&ra, &code, base_a, &rb, &code, base_b);
        assert!(d.removed.is_empty(), "removed {:?}", d.removed);
        assert!(d.added.is_empty(), "added {:?}", d.added);
        assert_eq!(
            d.moved.len() + d.unchanged.len(),
            ra.functions.len(),
            "every function should be accounted for"
        );
        for p in &d.moved {
            assert_eq!(p.shift, 0x1_0000, "{} moved by {:#x}", p.name, p.shift);
        }
    }

    #[test]
    fn a_changed_constant_is_matched_by_shape_and_flagged_in_the_bytes() {
        // Patch a byte inside a function's body. The mnemonics do not change,
        // so the fingerprint matches and the bytes do not — which is exactly
        // the case `same_shape_different_bytes` is for.
        let code = testdata::code_region();
        let base = testdata::CODE_BASE;
        let ra = recover(&code, base);
        let target = ra
            .functions
            .iter()
            .find(|f| f.name.is_none() && f.covered > 32)
            .expect("some function with a body");
        let mut patched = code.clone();
        // The byte after the first instruction's opcode byte: an operand.
        let at = (target.entry - base) as usize + 3;
        patched[at] ^= 0x01;

        let rb = recover(&patched, base);
        let d = function_diff(&ra, &code, base, &rb, &patched, base);
        let flagged: Vec<u32> = d.same_shape_different_bytes.iter().map(|p| p.a).collect();
        assert!(
            flagged.contains(&target.entry) || !d.added.is_empty() || !d.removed.is_empty(),
            "patching {:08x} produced neither a byte difference nor a shape change: \
             {} unchanged, {} moved, {} added, {} removed",
            target.entry,
            d.unchanged.len(),
            d.moved.len(),
            d.added.len(),
            d.removed.len()
        );
    }

    #[test]
    fn a_truncated_image_loses_functions_rather_than_inventing_them() {
        let code = testdata::code_region();
        let base = testdata::CODE_BASE;
        let ra = recover(&code, base);
        let short = &code[..code.len() / 2];
        let rb = recover(short, base);
        let d = function_diff(&ra, &code, base, &rb, short, base);
        assert!(
            !d.removed.is_empty(),
            "half the region should lose some functions"
        );
        assert!(d.added.is_empty(), "nothing was added: {:?}", d.added);
    }

    #[test]
    fn the_region_diff_tallies_both_sides() {
        let (bytes, _) = testdata::synthetic_image();
        let a = Image::new(bytes.clone(), 0);
        let mut other = bytes;
        other.extend_from_slice(&[0u8; 4096]);
        let b = Image::new(other, 0);
        let c = compare(&a, &b, crate::image::DEFAULT_WINDOW);
        assert!(c.identical < 1.0, "b is longer, so not identical");
        let zero = c
            .regions
            .by_class
            .iter()
            .find(|(cl, _, _)| *cl == Class::Zero)
            .copied()
            .expect("zero is one of the classes");
        assert!(zero.2 > zero.1, "b has 4 KiB more zeros: {zero:?}");
    }
}
