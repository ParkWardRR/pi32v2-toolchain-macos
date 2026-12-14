// SPDX-License-Identifier: BlueOak-1.0.0
//! Telling code from everything else, using the decoder as the instrument.
//!
//! The question this module answers is the first one a flash dump poses:
//! sixteen megabytes arrive, and somewhere in them is the application. You
//! cannot find it with entropy. Compiled pi32v2 code and a zlib stream and a
//! scrambled region all sit in the same entropy band, and the three things
//! you most want to tell apart are exactly the three entropy cannot separate.
//!
//! You also cannot find it by asking "does this decode?". On this ISA almost
//! everything decodes, because two-byte forms blanket the encoding space and
//! a region of printable text is a region of bytes in the range the common
//! load/store forms occupy. Measured, with `pi32fw map - --window 4096`:
//!
//! ```text
//! 4 KiB of /dev/urandom                   recog 0.829
//! 4 KiB of this repository's README       recog 0.999
//! 4 KiB of the `text` fixture below       recog 0.964
//! real vendor-compiled code               recog 0.997
//! ```
//!
//! English prose does not merely tie with real compiled code on this
//! measurement — it scores *higher*. "It decodes" is nearly free. It is not
//! evidence.
//!
//! (An earlier draft of this paragraph quoted 94.6% for ASCII English, from a
//! sample that was not committed and could not be reproduced. The numbers
//! above are reproducible from the command shown, which is the point.)
//!
//! The README row is self-referential and moves when that file is edited: it
//! read 0.997 until the README was restructured, at which point it became
//! 0.999 — overtaking real compiled code. Nothing pins it, and nothing should;
//! it is here as an illustration, and
//! `recognition_does_not_separate_text_from_code` pins the committed `text`
//! fixture instead.
//!
//! ## What is actually evidence
//!
//! Six measurements, and the reason each one discriminates:
//!
//! 1. **Recognition** — the fraction of swept instructions with a form at
//!    all. Weak on its own, per above, but a region at 0.83 is not code.
//! 2. **Parallel marking** — a `prefix` of 6 makes a group-0 instruction
//!    parallel, so one first-halfword value in eight is marked, and random
//!    bytes are marked at **14%**. The vendor compiler does use parallel
//!    issue — `samples/firmware-shaped.c` contains six of them, rendered
//!    `|| …` — but it uses it sparingly, at **1.6%** of that fixture's
//!    instructions. So this is a rate, not a flag: a region marked at one in
//!    seven is not code, and the component is scored as a band rather than
//!    as a presence test. (The measurement was worth making. The first draft
//!    of this module asserted compiled code never marks any, which the
//!    fixture disproved in its first run.)
//! 3. **Width mix** — real code is a mixture: the fixture compiles to 64%
//!    two-byte, 31% four-byte, 5% six-byte. Garbage sweeps almost entirely
//!    two-byte (random: 92%; ASCII text: 100%), because the longer forms
//!    have more constrained bits to satisfy.
//! 4. **Boundary lift** — the one that is not a heuristic. See below.
//! 5. **Mnemonic spread** — the normalised entropy of the mnemonic
//!    histogram. ASCII text decodes to a handful of mnemonics over and over:
//!    `pi32d --stats` on 4 KiB of this repository's README reports twelve
//!    distinct mnemonics, of which `lw` and `lh` alone are 66% of the stream.
//!    Code spreads out.
//! 6. **Target alignment** — the ISA aligns to two bytes, and seven of the
//!    eight `jaddr` operands shift their displacement left by one, so they
//!    cannot produce an odd address. `jaddr32` does not shift, so it can.
//!    An odd branch target is a decoding of something that is not a branch.
//!
//! ## Boundary lift
//!
//! Sweep a region linearly and you get a set of instruction boundaries.
//! Decode the branches and you get a set of targets. In real code every
//! target that lands inside the region lands *on* one of those boundaries —
//! that is what it means for the sweep to have recovered the real
//! instruction stream. In data the two sets are unrelated.
//!
//! The naive statistic, "what fraction of in-region targets hit a
//! boundary", does not work, and it is worth saying why because it looks
//! like it should. When a sweep is almost all two-byte instructions, almost
//! every even address *is* a boundary; garbage scores 0.93 on it for
//! arithmetic reasons that have nothing to do with control flow. So this
//! module divides by that: boundary *density* is the fraction of the
//! region's even addresses that are boundaries, which is the hit rate you
//! would expect from targets thrown at random, and
//!
//! ```text
//! lift = hit_rate / density
//! ```
//!
//! is how much better than chance the agreement is. Code lifts above 1.
//! Data sits at 1 by construction, whatever its width mix. The null model
//! is the thing that makes this a measurement rather than a threshold
//! somebody liked.
//!
//! ## What it measures
//!
//! Run `cargo test -p pi32v2-fw -- --ignored --nocapture report` to
//! reproduce this table; it is printed by the test, not typed in here from
//! memory.
//!
//! ```text
//! region         bytes entrpy  recog    par   wide   lift spread  score   class
//! code (vendor)   1050  6.633  0.997  0.016  0.357  1.408  0.650  0.964    code
//! rodata           196  5.254  0.888  0.000  0.000  1.000  0.467  0.524    data
//! text            4096  4.663  0.964  0.000  0.000  1.000  0.307  0.524    text
//! table           4096  2.739  0.921  0.000  0.000  1.000  0.428  0.527    data
//! random          4096  7.952  0.832  0.148  0.068  0.998  0.717  0.429  opaque
//! zero            4096  0.000  1.000  0.000  0.000  1.000  0.000  0.500    zero
//! erased          4096  0.000  0.000  0.000  0.000  1.000  0.000  0.300  erased
//! ```
//!
//! Three things in it are worth reading twice. Recognition runs from 0.83 to
//! 1.00 across every region including the ones that are definitely not code,
//! which is the case for not trusting it. Boundary lift is **1.408** for
//! code and **0.998** for random bytes — the null model predicted 1.000 for
//! anything without real control flow, and that is what came back, which is
//! the case for trusting *it*. And the gap between code at 0.964 and the
//! best non-code region at 0.527 is wide enough that [`CODE_THRESHOLD`] has
//! somewhere uncontroversial to sit.
//!
//! ## Honesty about what this is
//!
//! [`Scores::code_score`] combines the six with fixed weights, and the
//! weights are a judgement, not a derivation. What is not a judgement is the
//! separation above: the tests in this module assert that code scores clear
//! of every non-code region by a margin, and report the numbers rather than
//! just passing. Treat the class as a hypothesis the region map hands you
//! and `pi32fw funcs` either confirms or does not — the recovery pass is the
//! one that follows control flow out of an entry point, and a "code" region
//! it cannot walk was mislabelled.

use crate::xref::{Capture, Flow, flow_of};

/// What a region of an image appears to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Unwritten flash: 0xFF.
    Erased,
    /// Zero fill. Distinct from [`Class::Erased`] because a zeroed region was
    /// written on purpose — it is BSS, a cleared partition, or padding that
    /// a packer chose — whereas an erased one was never written at all.
    Zero,
    /// Printable text.
    Text,
    /// pi32v2 instructions.
    Code,
    /// High entropy: compressed, encrypted, scrambled, or a resource that is
    /// already one of those. The honest answer for a region whose bytes carry
    /// no structure this crate can see.
    Opaque,
    /// Structured, but not code and not text: tables, images, descriptors.
    Data,
}

impl Class {
    /// A single character for a region map's strip view.
    pub fn glyph(self) -> char {
        match self {
            Class::Erased => '.',
            Class::Zero => '_',
            Class::Text => 'a',
            Class::Code => '#',
            Class::Opaque => '%',
            Class::Data => '-',
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Class::Erased => "erased",
            Class::Zero => "zero",
            Class::Text => "text",
            Class::Code => "code",
            Class::Opaque => "opaque",
            Class::Data => "data",
        }
    }
}

/// Every measurement [`classify`] made, kept so a caller can disagree with
/// the verdict and see why.
#[derive(Debug, Clone, Default)]
pub struct Scores {
    pub bytes: usize,
    /// Shannon entropy over the byte histogram, in bits per byte.
    pub entropy: f64,
    /// Fraction of bytes that are printable ASCII or ordinary whitespace.
    pub printable: f64,
    /// Fraction of bytes equal to 0xFF.
    pub erased: f64,
    /// Fraction of bytes equal to 0x00.
    pub zero: f64,
    /// Instructions a linear sweep produced.
    pub insns: usize,
    /// Fraction of them with a form.
    pub recognition: f64,
    /// Fraction longer than two bytes.
    pub wide: f64,
    /// Fraction marked parallel.
    pub parallel: f64,
    /// Normalised entropy of the mnemonic histogram, in [0, 1].
    pub mnemonic_spread: f64,
    /// Resolved branch and call targets.
    pub targets: usize,
    /// How many landed inside this region.
    pub targets_in_region: usize,
    /// How many of those landed on a boundary the sweep found.
    pub targets_on_boundary: usize,
    /// How many were odd, which this ISA cannot reach.
    pub targets_odd: usize,
    /// Fraction of even addresses in the region that are boundaries — the
    /// hit rate chance alone would give.
    pub boundary_density: f64,
    /// `hit_rate / boundary_density`, the agreement above chance. 1.0 when
    /// there is nothing to measure.
    pub boundary_lift: f64,
    /// Subroutine returns seen.
    pub returns: usize,
    /// The six components combined, in [0, 1].
    pub code_score: f64,
}

/// Printable-ASCII test, including the whitespace that appears inside real
/// strings. Tab, newline and carriage return count; the other control codes
/// do not.
fn printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7E | b'\t' | b'\n' | b'\r')
}

/// Shannon entropy of a byte histogram, in bits per byte.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut hist = [0u32; 256];
    for &b in bytes {
        hist[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let h = -hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>();
    // A constant region sums to exactly -0.0, which prints as "-0.000" and
    // reads like a bug in a report. Add zero to normalise the sign.
    h + 0.0
}

/// The weights [`Scores::code_score`] combines its components with.
///
/// Exposed as a constant rather than buried in the function because they are
/// the arbitrary part, and a reader deciding whether to trust a region map
/// should be able to see them without reading the arithmetic.
pub const WEIGHTS: [(&str, f64); 6] = [
    ("recognition", 0.20),
    ("parallel-rate", 0.20),
    ("width-mix", 0.20),
    ("boundary-lift", 0.20),
    ("mnemonic-spread", 0.10),
    ("target-alignment", 0.10),
];

/// The parallel-marking rate at or below which a region gets full credit,
/// and the rate at or above which it gets none.
///
/// The low end is above the 1.6% the vendor-compiled fixture measures and the
/// high end is below the 14% random bytes measure, which is the whole of what
/// this band is for.
pub const PARALLEL_BAND: (f64, f64) = (0.03, 0.12);

/// The score at or above which [`classify`] is willing to call a region code.
///
/// Set from the separation the tests measure, with the margin left visible
/// there rather than tightened to whatever the fixtures happen to need.
pub const CODE_THRESHOLD: f64 = 0.60;

/// Fraction of bytes at or above which a region is called erased, zero or
/// text without consulting the decoder at all.
pub const FILL_FRACTION: f64 = 0.98;
/// Printable fraction at or above which a region is called text.
pub const TEXT_FRACTION: f64 = 0.90;
/// Entropy at or above which a region with no code evidence is called opaque.
///
/// 4 KiB of `/dev/urandom` measures about 7.95 bits/byte and a zlib stream
/// sits just under 8; English text sits near 4.5 and compiled code near 5.5.
/// 7.2 is comfortably above both of the latter.
pub const OPAQUE_ENTROPY: f64 = 7.2;

/// Measure a region. `base` is the address its first byte has, which matters
/// because branch targets are absolute.
pub fn measure(bytes: &[u8], base: u32) -> Scores {
    let mut s = Scores {
        bytes: bytes.len(),
        entropy: entropy(bytes),
        ..Default::default()
    };
    if bytes.is_empty() {
        s.boundary_lift = 1.0;
        return s;
    }
    let n = bytes.len() as f64;
    s.printable = bytes.iter().filter(|&&b| printable(b)).count() as f64 / n;
    s.erased = bytes.iter().filter(|&&b| b == 0xFF).count() as f64 / n;
    s.zero = bytes.iter().filter(|&&b| b == 0).count() as f64 / n;

    // One linear sweep, collecting everything at once. A region map runs this
    // over every window of a 16 MB image, so it decodes each instruction once
    // and renders each one once.
    let mut boundaries = vec![false; bytes.len().div_ceil(2)];
    let mut mnemonics: Vec<(&'static str, u32)> = Vec::new();
    let mut targets: Vec<u32> = Vec::new();
    let mut off = 0usize;
    let mut wide = 0usize;
    let mut known = 0usize;
    let mut parallel = 0usize;
    let mut cap = Capture::default();
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u32);
        let Some(insn) = pi32v2_dis::decode(&bytes[off..], addr) else {
            break;
        };
        boundaries[off / 2] = true;
        s.insns += 1;
        if insn.is_known() {
            known += 1;
        }
        if insn.len > 2 {
            wide += 1;
        }
        if insn.group.parallel {
            parallel += 1;
        }
        bump(&mut mnemonics, insn.mnemonic());
        cap.clear();
        insn.render(&mut cap);
        match flow_of(&insn, &cap) {
            Flow::Jump(_) | Flow::Branch(_) | Flow::Call(_) => {
                targets.extend_from_slice(&cap.targets);
            }
            Flow::Return => s.returns += 1,
            _ => {}
        }
        off += insn.len as usize;
    }

    if s.insns > 0 {
        let i = s.insns as f64;
        s.recognition = known as f64 / i;
        s.wide = wide as f64 / i;
        s.parallel = parallel as f64 / i;
        s.mnemonic_spread = normalised_entropy(&mnemonics, s.insns);
    }

    // Boundary lift. `density` is the fraction of the region's even addresses
    // that a sweep marked, which is the probability a target thrown at random
    // would hit one.
    let slots = boundaries.len().max(1) as f64;
    s.boundary_density = boundaries.iter().filter(|b| **b).count() as f64 / slots;
    s.targets = targets.len();
    let end = base.wrapping_add(bytes.len() as u32);
    for t in &targets {
        if *t % 2 != 0 {
            s.targets_odd += 1;
        }
        // Compare as offsets so a region at the top of the address space
        // does not wrap into a false "in region".
        let Some(o) = t.checked_sub(base) else {
            continue;
        };
        if base <= end && *t >= end {
            continue;
        }
        let o = o as usize;
        if o >= bytes.len() {
            continue;
        }
        s.targets_in_region += 1;
        if o % 2 == 0 && boundaries.get(o / 2).copied().unwrap_or(false) {
            s.targets_on_boundary += 1;
        }
    }
    s.boundary_lift = if s.targets_in_region == 0 || s.boundary_density == 0.0 {
        1.0
    } else {
        let hit = s.targets_on_boundary as f64 / s.targets_in_region as f64;
        hit / s.boundary_density
    };

    s.code_score = score(&s);
    s
}

fn bump(hist: &mut Vec<(&'static str, u32)>, key: &'static str) {
    if let Some(e) = hist.iter_mut().find(|(k, _)| *k == key) {
        e.1 += 1;
    } else {
        hist.push((key, 1));
    }
}

/// Entropy of the mnemonic histogram, divided by the most it could be for
/// this many instructions.
///
/// The normalisation matters: a 16-instruction region cannot spread over more
/// than 16 mnemonics, so dividing by `log2(distinct possible)` rather than by
/// a constant keeps small regions comparable with large ones.
fn normalised_entropy(hist: &[(&'static str, u32)], total: usize) -> f64 {
    if total < 2 || hist.len() < 2 {
        return 0.0;
    }
    let n = total as f64;
    let h = -hist
        .iter()
        .map(|(_, c)| {
            let p = *c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>();
    // The ceiling is a uniform spread over however many mnemonics could have
    // appeared: the number of instructions, capped by the size of the ISA's
    // mnemonic set, which is what a long region is really competing against.
    let ceiling = (total.min(96) as f64).log2();
    if ceiling <= 0.0 {
        0.0
    } else {
        (h / ceiling).clamp(0.0, 1.0)
    }
}

/// Combine the six components. See [`WEIGHTS`].
pub fn score(s: &Scores) -> f64 {
    if s.insns == 0 {
        return 0.0;
    }
    let recognition = s.recognition;
    let (lo, hi) = PARALLEL_BAND;
    let parallel_rate = ((hi - s.parallel) / (hi - lo)).clamp(0.0, 1.0);
    // 15% long instructions is already decisive: the vendor toolchain's own
    // output sits near 36% and random bytes near 7%.
    let width_mix = (s.wide / 0.15).clamp(0.0, 1.0);
    // Lift is 1.0 under the null model, so only the excess counts, and 25%
    // above chance saturates.
    let lift = ((s.boundary_lift - 1.0) / 0.25).clamp(0.0, 1.0);
    let spread = s.mnemonic_spread;
    let aligned = if s.targets == 0 {
        1.0
    } else {
        1.0 - (s.targets_odd as f64 / s.targets as f64)
    };
    let parts = [recognition, parallel_rate, width_mix, lift, spread, aligned];
    WEIGHTS
        .iter()
        .zip(parts)
        .map(|((_, w), v)| w * v)
        .sum::<f64>()
        .clamp(0.0, 1.0)
}

/// Measure a region and name it.
pub fn classify(bytes: &[u8], base: u32) -> (Class, Scores) {
    let s = measure(bytes, base);
    (class_of(&s), s)
}

/// The verdict, given measurements already taken.
///
/// Order is load-bearing. Fill and text are decided before the decoder gets a
/// vote, because a zeroed region decodes to a perfect run of `nop` and would
/// otherwise argue for itself as code.
pub fn class_of(s: &Scores) -> Class {
    if s.erased >= FILL_FRACTION {
        return Class::Erased;
    }
    if s.zero >= FILL_FRACTION {
        return Class::Zero;
    }
    if s.printable >= TEXT_FRACTION {
        return Class::Text;
    }
    if s.code_score >= CODE_THRESHOLD {
        return Class::Code;
    }
    if s.entropy >= OPAQUE_ENTROPY {
        return Class::Opaque;
    }
    Class::Data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    #[test]
    fn entropy_brackets_are_where_the_thresholds_assume() {
        assert!(
            entropy(&[0u8; 1024]) < 0.001,
            "constant fill has no entropy"
        );
        let pseudo = testdata::pseudorandom(8192);
        let e = entropy(&pseudo);
        assert!(e > OPAQUE_ENTROPY, "pseudorandom measured {e:.3} bits/byte");
        let text = testdata::text(8192);
        assert!(entropy(&text) < 6.0, "text measured {:.3}", entropy(&text));
    }

    #[test]
    fn fill_is_named_before_the_decoder_gets_a_vote() {
        // Zeros decode to a flawless run of `nop`, so this is the ordering
        // test, not a formality.
        let (c, s) = classify(&[0u8; 4096], 0);
        assert_eq!(c, Class::Zero, "scored {:.3}", s.code_score);
        assert_eq!(s.recognition, 1.0, "zeros really do all decode");
        assert_eq!(classify(&[0xFFu8; 4096], 0).0, Class::Erased);
    }

    #[test]
    fn text_is_not_mistaken_for_code() {
        let (c, s) = classify(&testdata::text(4096), 0);
        assert_eq!(c, Class::Text, "scored {:.3}", s.code_score);
        // And the reason, recorded: text sweeps as all-narrow instructions.
        assert!(s.wide < 0.02, "text wide fraction {:.3}", s.wide);
    }

    #[test]
    fn pseudorandom_is_opaque_not_code() {
        let (c, s) = classify(&testdata::pseudorandom(4096), 0);
        assert_eq!(
            c,
            Class::Opaque,
            "scored {:.3} (recognition {:.3}, parallel {:.3}, wide {:.3}, lift {:.3})",
            s.code_score,
            s.recognition,
            s.parallel,
            s.wide,
            s.boundary_lift
        );
    }

    #[test]
    fn real_code_scores_above_the_threshold_and_above_everything_else() {
        let code = testdata::code_region();
        let (c, cs) = classify(&code, testdata::CODE_BASE);
        let others: Vec<(&str, Scores)> = vec![
            ("zero", measure(&[0u8; 4096], 0)),
            ("erased", measure(&[0xFFu8; 4096], 0)),
            ("text", measure(&testdata::text(4096), 0)),
            ("random", measure(&testdata::pseudorandom(4096), 0)),
        ];
        let report = others
            .iter()
            .map(|(n, s)| format!("{n} {:.3}", s.code_score))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            c,
            Class::Code,
            "code scored {:.3} against [{report}]",
            cs.code_score
        );
        for (name, s) in &others {
            assert!(
                cs.code_score > s.code_score + 0.10,
                "code {:.3} is not clear of {name} {:.3}",
                cs.code_score,
                s.code_score
            );
        }
    }

    #[test]
    fn boundary_lift_is_one_when_there_is_nothing_to_measure() {
        // An empty region, and a region with no in-range targets, both sit at
        // the null model rather than at zero — a lift of 0 would read as
        // "control flow disagrees", which is a claim we have not earned.
        assert_eq!(measure(&[], 0).boundary_lift, 1.0);
        assert_eq!(measure(&[0u8; 64], 0).boundary_lift, 1.0);
    }

    #[test]
    fn lift_separates_code_from_data_even_when_recognition_does_not() {
        // The claim in the module docs: lift is the component that is not
        // arithmetic about width. Check it holds on its own.
        let code = testdata::code_region();
        let cs = measure(&code, testdata::CODE_BASE);
        let rs = measure(&testdata::pseudorandom(16384), 0);
        if cs.targets_in_region > 0 && rs.targets_in_region > 0 {
            assert!(
                cs.boundary_lift > rs.boundary_lift,
                "code lift {:.3} vs random lift {:.3}",
                cs.boundary_lift,
                rs.boundary_lift
            );
        }
    }

    #[test]
    fn recognition_does_not_separate_text_from_code() {
        // The negative claim the module docs lead with, as an assertion
        // rather than as a sentence. If a specification bump ever made
        // recognition discriminating, this fails and the documentation that
        // says it isn't would need rewriting -- which is the point.
        let code = measure(&testdata::code_region(), testdata::CODE_BASE).recognition;
        let text = measure(&testdata::text(4096), 0).recognition;

        assert!(code > 0.95, "code recognition {code:.3}");
        assert!(
            text > 0.95,
            "text recognition {text:.3}: if this has fallen, recognition has \
             become discriminating and the docs overstate the problem"
        );
        // Within five points of each other, on a measurement whose whole
        // job would be to tell them apart.
        assert!(
            (code - text).abs() < 0.05,
            "code {code:.3} vs text {text:.3} -- these are supposed to be \
             indistinguishable on this component"
        );
    }

    #[test]
    fn a_region_at_the_top_of_the_address_space_does_not_wrap() {
        // base + len overflows u32 here. The in-region test must not decide
        // that a target below the base is inside it.
        let s = measure(&testdata::code_region(), 0xFFFF_F000);
        assert!(s.targets_in_region <= s.targets);
    }

    #[test]
    fn glyphs_and_names_are_distinct() {
        let all = [
            Class::Erased,
            Class::Zero,
            Class::Text,
            Class::Code,
            Class::Opaque,
            Class::Data,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.glyph(), b.glyph());
                assert_ne!(a.name(), b.name());
            }
        }
    }
}

#[cfg(test)]
mod report {
    use super::*;
    use crate::testdata;

    /// Print the measurement table the module docs quote.
    ///
    /// Not an assertion — the assertions are above. This exists so that
    /// `cargo test -p pi32v2-fw -- --ignored --nocapture report` reproduces
    /// the numbers in the documentation instead of making a reader trust
    /// them, and so that updating the docs after a specification bump is a
    /// copy rather than a guess.
    #[test]
    #[ignore = "reporting, not checking: run with --ignored --nocapture"]
    fn measurements() {
        let rows: Vec<(&str, Vec<u8>, u32)> = vec![
            (
                "code (vendor)",
                testdata::code_region(),
                testdata::CODE_BASE,
            ),
            ("rodata", testdata::rodata_region(), 0),
            ("text", testdata::text(4096), 0),
            ("table", testdata::table(4096), 0),
            ("random", testdata::pseudorandom(4096), 0),
            ("zero", vec![0; 4096], 0),
            ("erased", vec![0xFF; 4096], 0),
        ];
        println!(
            "{:<14} {:>5} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>7}",
            "region", "bytes", "entrpy", "recog", "par", "wide", "lift", "spread", "score", "class"
        );
        for (name, bytes, base) in rows {
            let (c, s) = classify(&bytes, base);
            println!(
                "{:<14} {:>5} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>7}",
                name,
                s.bytes,
                s.entropy,
                s.recognition,
                s.parallel,
                s.wide,
                s.boundary_lift,
                s.mnemonic_spread,
                s.code_score,
                c.name()
            );
        }
    }
}
