// SPDX-License-Identifier: BlueOak-1.0.0
//! What address was this image linked at?
//!
//! It is the question that blocks everything else. A flash dump is bytes at
//! file offsets; a disassembly is instructions at addresses; and until you
//! know the mapping between them, a listing's pointer constants resolve to
//! nothing. The vendor's own manifest records an entry point, and when you
//! have that manifest you should use it. This module is for when you do not.
//!
//! ## Why the branches are no help
//!
//! The obvious idea — find the base at which the branch targets land inside
//! the image — does not work on this ISA, and it is worth knowing why before
//! trying it. Every one of the specification's eight `jaddr` operands
//! computes its target by adding `inst_next`: the targets are *pc-relative*,
//! so they move with the base and constrain it not at all. A region of
//! pi32v2 code has exactly the same internally-consistent control flow at
//! every possible load address. [`branch_targets_are_no_help`] asserts it.
//!
//! ## Why counting pointer constants is not enough either
//!
//! The next idea is better and still wrong, and this module was written the
//! wrong way first. Pointer constants *are* absolute: a 32-bit address of a
//! string or a table arrives in a register through a six-byte `mov` with the
//! whole value in the immediate. So pick the base at which the most of them
//! land inside the image.
//!
//! Firmware points at RAM. The fixture's own `.text` materialises the
//! addresses of `ticks`, `ring`, `scratch_in` and `kvbuf` — all in `.bss`,
//! none of them in the flash image at all — and there are more of those than
//! there are pointers into `.rodata`. Maximising "pointers inside the image"
//! picks the window that contains the RAM pointers and excludes the real
//! ones, and reports an interval that does not contain the true base. It did
//! exactly that, which is how the problem was found.
//!
//! Counting cannot separate the two. Something has to check *what the pointer
//! points at*.
//!
//! ## What does work: pointer tables
//!
//! A table of string pointers is self-verifying. At the true base, and only
//! at the true base, the words of `messages[]` equal the addresses of the
//! string starts in `.rodata` — and string starts are a property of the bytes
//! alone, findable without knowing any base. So:
//!
//! 1. find every offset in the image that begins a NUL-terminated printable
//!    string,
//! 2. find runs of 32-bit words whose *differences* match a difference
//!    between two string starts,
//! 3. each match proposes a base; score it by how many words in the whole
//!    image then point at a string start.
//!
//! Step 2 is what makes this cheap. Proposing a base from every (word,
//! string) pair is quadratic and hopeless on a sixteen-megabyte dump;
//! matching *gaps* is one pass over the words with a lookup per adjacent
//! pair, because a pointer table and the strings it points at have the same
//! shape whatever the base is.
//!
//! Two gaps, not one: the index runs in both directions and over pairs that
//! are not adjacent. The linker does not lay strings out in the order a table
//! lists them — the fixture's six messages come out in a different order
//! entirely, so the table's first gap is negative and spans two strings with
//! another between them. An index of forward-adjacent pairs finds nothing,
//! which is what the first version of this did.
//!
//! On the fixture the method does not merely narrow the base, it names it:
//! `0x02000120`, exactly, from a six-entry table, with no rival reading
//! scoring within a factor of the winner.
//!
//! When it fires it is close to proof: [`PointerTable::score`] counting a
//! dozen words that all land on string starts is not a coincidence a wrong
//! base produces. When it does not fire — an image with no pointer table, or
//! one whose strings it cannot see — [`infer_from_immediates`] is still
//! there, with the caveat above attached to every answer it gives.

use crate::xref::Capture;
use std::collections::BTreeMap;

/// The lowest candidate base these functions will consider unless told
/// otherwise.
///
/// A candidate at or near zero collects every small constant in the region —
/// loop bounds, masks, field widths — and on a short region that crowd can
/// outnumber the real pointers. An image genuinely linked low needs
/// `min_base = 0`, and then the counts mean much less.
pub const MIN_BASE: u32 = 0x1000;

/// The shortest printable run that counts as a string for the purposes of
/// recognising a pointer to one.
///
/// Longer than [`crate::strings::DEFAULT_MIN`] on purpose: a four-character
/// run turns up by chance often enough to blunt the signal, and a message
/// table points at messages.
pub const MIN_STRING: usize = 6;

/// How many following string starts each one is paired with when building the
/// gap index.
///
/// Keeps [`infer_from_pointer_tables`] linear in the number of strings. A
/// table whose targets are more than this many strings apart in layout order
/// will be missed; 64 covers every message table observed, and a table of
/// more than 64 entries still matches on its nearer pairs.
pub const PAIR_LOOKAHEAD: usize = 64;

/// Offsets in `bytes` that begin a NUL-terminated printable string.
///
/// "Begin" means preceded by a NUL or at offset zero, which is what a C
/// string table looks like and what a pointer into the middle of a string
/// does not. No base is needed to compute this, which is the whole point.
pub fn string_starts(bytes: &[u8], min: usize) -> Vec<u32> {
    let printable = |b: u8| matches!(b, 0x20..=0x7E | b'\t');
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !printable(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && printable(bytes[i]) {
            i += 1;
        }
        let long_enough = i - start >= min;
        let terminated = bytes.get(i) == Some(&0);
        let at_a_start = start == 0 || bytes[start - 1] == 0;
        if long_enough && terminated && at_a_start {
            out.push(start as u32);
        }
    }
    out
}

/// A base proposed by a run of words that look like a pointer table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerTable {
    /// The image base this reading implies.
    pub base: u32,
    /// Where the table is in the image.
    pub at: u32,
    /// How many consecutive words matched the string-start gaps.
    pub run: usize,
    /// How many 4-aligned words anywhere in the image point at a string
    /// start under this base. The verification, and the number to rank by.
    pub score: usize,
}

/// Infer the image base from pointer tables.
///
/// Returns readings best first, deduplicated by base. An empty result means
/// no run of at least `min_run` words matched the string layout, which is not
/// evidence against any base — only the absence of this kind of evidence.
pub fn infer_from_pointer_tables(bytes: &[u8], min_run: usize, min_base: u32) -> Vec<PointerTable> {
    let starts = string_starts(bytes, MIN_STRING);
    if starts.len() < 2 || bytes.len() < 8 {
        return Vec::new();
    }
    let start_set: std::collections::BTreeSet<u32> = starts.iter().copied().collect();

    // gap -> the string starts from which that gap reaches another one.
    //
    // Pairs, not just adjacent pairs, and in both directions, because the
    // linker does not emit strings in the order the table lists them. The
    // fixture's `messages[]` points at its six strings in source order and
    // the linker laid them out in a different one entirely, so the table's
    // first gap is *negative* and spans two non-adjacent strings. Indexing
    // only forward-adjacent pairs found nothing at all.
    //
    // Bounded by [`PAIR_LOOKAHEAD`] so this stays linear in the number of
    // strings: a pointer table and the strings it points at live near each
    // other, and pairing every string with every other one in a sixteen-
    // megabyte dump is quadratic for no benefit.
    let mut by_gap: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (i, &a) in starts.iter().enumerate() {
        for &b in starts.iter().skip(i + 1).take(PAIR_LOOKAHEAD) {
            by_gap.entry(b.wrapping_sub(a)).or_default().push(a);
            by_gap.entry(a.wrapping_sub(b)).or_default().push(b);
        }
    }

    let word = |o: usize| -> Option<u32> {
        bytes
            .get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };

    // One pass over adjacent word pairs. A matching gap proposes a base; the
    // run is then extended word by word for as long as the gaps keep
    // matching, so a six-entry table is found once rather than five times.
    let mut found: BTreeMap<u32, PointerTable> = BTreeMap::new();
    let mut o = 0usize;
    while o + 8 <= bytes.len() {
        let (Some(w0), Some(w1)) = (word(o), word(o + 4)) else {
            break;
        };
        let gap = w1.wrapping_sub(w0);
        if let Some(firsts) = by_gap.get(&gap) {
            for &s in firsts {
                let Some(base) = w0.checked_sub(s) else {
                    continue;
                };
                if base < min_base {
                    continue;
                }
                // Extend: how many consecutive words keep pointing at
                // string starts from here. Counts from zero — the gap match
                // that proposed this base contributes its two words through
                // the loop like any others, and seeding the count at one
                // made a two-entry table clear a three-entry floor.
                let mut run = 0usize;
                let mut k = o;
                while let Some(w) = word(k) {
                    match w.checked_sub(base) {
                        Some(t) if start_set.contains(&t) => {
                            run += 1;
                            k += 4;
                        }
                        _ => break,
                    }
                }
                if run < min_run {
                    continue;
                }
                let e = found.entry(base).or_insert(PointerTable {
                    base,
                    at: o as u32,
                    run,
                    score: 0,
                });
                if run > e.run {
                    e.run = run;
                    e.at = o as u32;
                }
            }
        }
        o += 4;
    }

    // Verify each surviving base over the whole image.
    let mut out: Vec<PointerTable> = found.into_values().collect();
    for c in &mut out {
        c.score = (0..bytes.len().saturating_sub(3))
            .step_by(4)
            .filter(|&o| {
                word(o)
                    .and_then(|w| w.checked_sub(c.base))
                    .is_some_and(|t| start_set.contains(&t))
            })
            .count();
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(b.run.cmp(&a.run)));
    out
}

/// The shortest run of matching words [`infer_from_pointer_tables`] accepts.
///
/// Three, because two words with a matching gap is a coincidence that a
/// sixteen-megabyte image will produce thousands of, and three already is
/// not. The run is extended past the minimum, and the reported [`PointerTable::run`]
/// is what it reached.
pub const MIN_RUN: usize = 3;

/// One reading of the base from pointer constants, with the interval the
/// constants allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    /// Lowest base consistent with this cluster, inclusive.
    pub low: u32,
    /// Highest, inclusive.
    pub high: u32,
    /// How many constants are in the cluster.
    pub hits: usize,
    /// The lowest and highest of them.
    pub span: (u32, u32),
}

impl Interval {
    /// How many addresses the interval allows. 1 means the base is pinned.
    pub fn width(&self) -> u32 {
        self.high.wrapping_sub(self.low).wrapping_add(1)
    }
    /// Candidate bases inside the interval aligned to `align`.
    ///
    /// When the interval contains exactly one aligned value this turns an
    /// interval into an answer; when it contains none it says so rather than
    /// rounding to a number nothing supports.
    pub fn aligned(&self, align: u32) -> Vec<u32> {
        if align == 0 {
            return Vec::new();
        }
        let mut v = Vec::new();
        let mut a = self.low.div_ceil(align).wrapping_mul(align);
        while a <= self.high {
            v.push(a);
            match a.checked_add(align) {
                Some(n) => a = n,
                None => break,
            }
        }
        v
    }
}

/// Every immediate in a region that could be an address.
pub fn immediates(code: &[u8], base: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cap = Capture::default();
    let mut off = 0usize;
    while off + 2 <= code.len() {
        let addr = base.wrapping_add(off as u32);
        let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
            break;
        };
        cap.clear();
        insn.render(&mut cap);
        for v in &cap.imms {
            if *v >= 0 && *v <= u32::MAX as i64 {
                out.push(*v as u32);
            }
        }
        off += insn.len as usize;
    }
    out
}

/// Intervals consistent with some cluster of the region's pointer constants.
///
/// Read the module documentation before using this. The highest-scoring
/// interval is **not** reliably the right one, because a cluster of RAM
/// pointers outscores a cluster of flash pointers in ordinary firmware. What
/// this is good for is narrowing: the right answer is usually one of the
/// first few, and a base from [`infer_from_pointer_tables`] that also falls
/// inside one of these intervals is corroborated by two independent methods.
pub fn infer_from_immediates(imms: &[u32], image_len: usize, min_base: u32) -> Vec<Interval> {
    if image_len == 0 {
        return Vec::new();
    }
    let n = image_len as u64;
    let mut v: Vec<u32> = imms.to_vec();
    v.sort_unstable();
    v.dedup();

    // Every pair (lo, hi) with hi - lo < n is a cluster that could all be
    // pointers into the image. Keep, for each lo, only the widest such hi
    // and the ones that are maximal in hits — the whole point is to offer the
    // operator a short list, not an exhaustive one.
    let mut out: Vec<Interval> = Vec::new();
    for (i, &lo) in v.iter().enumerate() {
        if lo < min_base {
            continue;
        }
        for (j, &hi) in v.iter().enumerate().skip(i + 1) {
            if (hi as u64) >= lo as u64 + n {
                break;
            }
            let hits = j - i + 1;
            let low = ((hi as u64 + 1).saturating_sub(n)).max(min_base as u64) as u32;
            if low > lo {
                continue;
            }
            out.push(Interval {
                low,
                high: lo,
                hits,
                span: (lo, hi),
            });
        }
    }
    // Most pointers first, then tightest.
    out.sort_by(|a, b| b.hits.cmp(&a.hits).then(a.width().cmp(&b.width())));
    out.dedup_by(|a, b| a.low == b.low && a.high == b.high);
    out
}

/// Both methods, with the corroboration between them worked out.
#[derive(Debug, Clone)]
pub struct Inference {
    pub tables: Vec<PointerTable>,
    pub intervals: Vec<Interval>,
    /// A base both methods support: the best pointer-table reading that also
    /// falls inside one of the pointer-constant intervals. This is the one
    /// to print as an answer; the rest are evidence.
    pub corroborated: Option<u32>,
}

/// Run both methods over an image, with `code` the region whose immediates
/// the second one reads.
pub fn infer(bytes: &[u8], code: &[u8], min_base: u32) -> Inference {
    let tables = infer_from_pointer_tables(bytes, MIN_RUN, min_base);
    let intervals = infer_from_immediates(&immediates(code, 0), bytes.len(), min_base);
    let corroborated = tables
        .iter()
        .find(|t| {
            intervals
                .iter()
                .any(|iv| iv.low <= t.base && t.base <= iv.high)
        })
        .map(|t| t.base);
    Inference {
        tables,
        intervals,
        corroborated,
    }
}

/// The address a code region at `code_off` has, if the image base is `base`.
pub fn region_addr(base: u32, code_off: usize) -> u32 {
    base.wrapping_add(code_off as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    /// The fixture's image as the linker laid it out, and how much of it is
    /// `.text`. Deliberately not the two section fixtures concatenated: see
    /// [`crate::testdata::linked_image`] for why that is a different image.
    fn fixture_image() -> (Vec<u8>, usize) {
        (testdata::linked_image(), testdata::code_region().len())
    }

    #[test]
    fn string_starts_are_starts_and_not_interiors() {
        let b = b"\0battery low\0charging\0\x01junk\0".to_vec();
        let s = string_starts(&b, 6);
        assert_eq!(s, vec![1, 13], "{s:?}");
        // "harging" is printable and terminated but is not a start.
        assert!(!s.contains(&14));
    }

    #[test]
    fn the_message_table_pins_the_base_exactly() {
        let (img, _) = fixture_image();
        let t = infer_from_pointer_tables(&img, MIN_RUN, MIN_BASE);
        assert!(!t.is_empty(), "no pointer table found in the fixture");
        assert_eq!(
            t[0].base,
            testdata::CODE_BASE,
            "best reading was {:#010x} (run {}, score {}); all: {:?}",
            t[0].base,
            t[0].run,
            t[0].score,
            t.iter()
                .map(|c| format!("{:#010x}/{}", c.base, c.score))
                .collect::<Vec<_>>()
        );
        assert!(
            t[0].run >= 5,
            "the sample declares six messages; run was {}",
            t[0].run
        );
    }

    #[test]
    fn a_wrong_base_does_not_score_like_the_right_one() {
        let (img, _) = fixture_image();
        let t = infer_from_pointer_tables(&img, MIN_RUN, MIN_BASE);
        assert!(!t.is_empty(), "no pointer table found");
        let best = t[0].score;
        for c in t.iter().skip(1) {
            assert!(
                c.score < best,
                "a rival base {:#010x} scored {} against the winner's {best}",
                c.base,
                c.score
            );
        }
    }

    #[test]
    fn both_methods_together_corroborate_the_true_base() {
        let (img, code_len) = fixture_image();
        let inf = infer(&img, &img[..code_len], MIN_BASE);
        assert_eq!(
            inf.corroborated,
            Some(testdata::CODE_BASE),
            "tables: {:?}",
            inf.tables
                .iter()
                .map(|t| format!("{:#010x}/{}", t.base, t.score))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_immediate_method_alone_is_not_trusted_and_the_test_says_why() {
        // Documented failure, pinned so it stays documented: the top interval
        // from pointer constants alone does not contain the true base,
        // because the RAM pointers outnumber the flash ones. If a future
        // change makes this pass, the module docs need rewriting.
        let (img, code_len) = fixture_image();
        let iv = infer_from_immediates(&immediates(&img[..code_len], 0), img.len(), MIN_BASE);
        assert!(!iv.is_empty());
        let top_contains = iv[0].low <= testdata::CODE_BASE && testdata::CODE_BASE <= iv[0].high;
        assert!(
            !top_contains,
            "the immediate method's top interval now contains the true base; \
             the documentation in this module says it does not"
        );
        // It is still useful: the answer is in the list, just not first.
        assert!(
            iv.iter()
                .any(|i| i.low <= testdata::CODE_BASE && testdata::CODE_BASE <= i.high),
            "the true base is in none of the {} intervals",
            iv.len()
        );
    }

    #[test]
    fn branch_targets_are_no_help() {
        // The premise of the module, asserted rather than assumed: decoding
        // the same code at two bases shifts every call target by exactly the
        // base difference, so the targets carry no information about it.
        let code = testdata::code_region();
        let a = crate::cfg::call_targets(&code, 0x0200_0000).0;
        let b = crate::cfg::call_targets(&code, 0x0300_0000).0;
        assert_eq!(a.len(), b.len());
        assert!(!a.is_empty());
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(y.wrapping_sub(*x), 0x0100_0000);
        }
    }

    #[test]
    fn alignment_narrows_an_interval_or_admits_it_cannot() {
        let iv = Interval {
            low: 0x0200_0102,
            high: 0x0200_02ac,
            hits: 9,
            span: (0x0200_02ac, 0x0200_05f0),
        };
        assert_eq!(iv.aligned(0x100), vec![0x0200_0200]);
        assert!(iv.aligned(0x1000).is_empty());
        assert_eq!(iv.width(), 0x1ab);
    }

    #[test]
    fn nothing_is_inferred_from_nothing() {
        assert!(infer_from_pointer_tables(&[], MIN_RUN, MIN_BASE).is_empty());
        assert!(infer_from_pointer_tables(&[0xFF; 4096], MIN_RUN, MIN_BASE).is_empty());
        assert!(infer_from_immediates(&[1, 2, 3], 0, MIN_BASE).is_empty());
        let inf = infer(&[], &[], MIN_BASE);
        assert_eq!(inf.corroborated, None);
    }

    #[test]
    fn a_table_of_two_is_below_the_run_floor() {
        // Two strings and a two-word table: a gap match, but not a run.
        let mut img = vec![0u8; 16];
        img.extend_from_slice(b"\0battery low\0charging\0");
        let starts = string_starts(&img, MIN_STRING);
        assert_eq!(starts.len(), 2, "{starts:?}");
        let base = 0x0200_0000u32;
        img[0..4].copy_from_slice(&(base + starts[0]).to_le_bytes());
        img[4..8].copy_from_slice(&(base + starts[1]).to_le_bytes());
        let t = infer_from_pointer_tables(&img, MIN_RUN, MIN_BASE);
        assert!(
            t.iter().all(|c| c.base != base),
            "a two-entry table should not clear MIN_RUN"
        );
    }

    #[test]
    fn region_addresses_follow_the_base() {
        assert_eq!(region_addr(0x0200_0000, 0x120), 0x0200_0120);
    }
}
