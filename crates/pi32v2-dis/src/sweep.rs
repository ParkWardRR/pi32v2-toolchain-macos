// SPDX-License-Identifier: BlueOak-1.0.0

//! Exhaustive sweep of the instruction encoding space.
//!
//! # What this answers that fuzzing cannot
//!
//! Differential fuzzing compares pi32d against the vendor's toolchain on
//! encodings a C compiler happens to emit. That found three real decoder bugs,
//! but it can only ever reach code the compiler generates: whole regions of
//! the encoding space are never visited, and the bugs that live there stay
//! invisible.
//!
//! A sweep asks a different, self-contained question: for *every* encoding,
//! which forms in the specification match it, and do they agree on the
//! instruction's width? Four answers matter, in increasing order of concern.
//!
//! - **No form matches.** Not an instruction. Expected for much of the space.
//! - **Forced.** Every matching form agrees on the width. The bits alone
//!   determine how far the disassembler advances.
//! - **Tiebreak.** Matching forms disagree about the width, and SLEIGH's
//!   rule -- the most constrained pattern wins -- picks one uniquely. The
//!   answer is determined, but by the resolution rule rather than by the
//!   bits. A decoder that implements that rule differently from Ghidra
//!   diverges exactly here, which makes these encodings the ones worth
//!   three-way checking.
//! - **Ambiguous.** Matching forms disagree about the width *and* the most
//!   constrained ones disagree with each other. Nothing in the
//!   specification decides it; the answer falls out of table order. This is
//!   the class worth reporting upstream.
//!
//! Calling the tiebreak class "ambiguous" would be wrong, and would bury the
//! genuinely undetermined encodings in a pile of ordinary ones.
//!
//! # Scope
//!
//! The sweep covers all 2^32 combinations of the first two halfwords, and
//! holds the third at zero. That is not a sampling compromise: no form in the
//! specification constrains halfword 2 at all -- for the 31 six-byte forms it
//! is pure immediate data. So these 2^32 encodings are the ISA's complete
//! decision space, and [`hw2_sensitive_forms`] returning anything but zero
//! would mean that is no longer true. A test asserts it.
//!
//! Group is derived from halfword 0, not swept independently: see
//! [`crate::Group::from_prefix`].

use pi32v2_isa::{BUCKET_COUNT, BUCKET_LO, CAND_IDS, CAND_SPANS, FORMS, FormDef};

use crate::{Group, extras_hold, guards_hold};

/// What the specification says about one encoding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// No form matches: not an instruction.
    Hole,
    /// Every matching form agrees on this width.
    Forced(u8),
    /// Widths disagree, but one form is strictly more constrained than every
    /// other width's, so SLEIGH's rule decides. `chosen` is that width.
    Tiebreak { chosen: u8, other: u8 },
    /// Widths disagree and the most constrained forms disagree too, so the
    /// width depends on table order rather than on the specification.
    Ambiguous { chosen: u8, other: u8 },
}

impl Verdict {
    /// The width a decoder will advance by, if any.
    pub fn width(&self) -> Option<u8> {
        match *self {
            Verdict::Hole => None,
            Verdict::Forced(w) => Some(w),
            Verdict::Tiebreak { chosen, .. } | Verdict::Ambiguous { chosen, .. } => Some(chosen),
        }
    }
}

/// Classifies a single encoding. The reference implementation: the GPU kernel
/// in `metal/sweep.metal` must agree with this everywhere.
///
/// `hw` is the three halfwords, little-endian, as [`crate::decode`] would see
/// them. Unlike `decode`, this does not stop at the first match -- the whole
/// point is to find out whether a second one exists.
pub fn classify(hw: [u16; 3]) -> Verdict {
    let group = Group::from_prefix(hw[0]);
    let bucket = ((hw[0] >> BUCKET_LO) & ((1 << pi32v2_isa::BUCKET_BITS) - 1)) as usize;
    let (start, count) = CAND_SPANS[group.index as usize * BUCKET_COUNT + bucket];
    let (start, count) = (start as usize, count as usize);

    let mut m = Matches::default();
    for i in 0..count {
        let id = CAND_IDS[start + i] as usize;
        let f: &FormDef = &FORMS[id];
        if form_matches(f, &hw) {
            m.add(f);
        }
    }
    m.verdict()
}

/// Accumulates the matching forms' widths and specificities.
///
/// Candidates arrive in bucket order, which is most-specific-first, so the
/// first match is what [`crate::decode`] would return. Tracking the best
/// specificity per width is enough to tell a decided tiebreak from a genuine
/// ambiguity, without keeping a list.
#[derive(Default)]
struct Matches {
    /// First matching form's width: what the decoder actually picks.
    chosen: u8,
    /// Highest specificity seen, and the width that carried it.
    best_spec: u16,
    best_width: u8,
    /// Whether some *other* width also reached `best_spec`.
    tied_across_widths: bool,
    /// Any width differing from `chosen`.
    other_width: u8,
    count: u32,
}

impl Matches {
    fn add(&mut self, f: &FormDef) {
        self.count += 1;
        if self.chosen == 0 {
            self.chosen = f.len;
        } else if f.len != self.chosen {
            self.other_width = f.len;
        }
        if f.specificity > self.best_spec {
            self.best_spec = f.specificity;
            self.best_width = f.len;
            self.tied_across_widths = false;
        } else if f.specificity == self.best_spec && f.len != self.best_width {
            self.tied_across_widths = true;
        }
    }

    fn verdict(&self) -> Verdict {
        if self.chosen == 0 {
            return Verdict::Hole;
        }
        if self.other_width == 0 {
            return Verdict::Forced(self.chosen);
        }
        if self.tied_across_widths {
            Verdict::Ambiguous {
                chosen: self.chosen,
                other: self.other_width,
            }
        } else {
            Verdict::Tiebreak {
                chosen: self.chosen,
                other: self.other_width,
            }
        }
    }
}

/// The full match test, with no early exit and no length-versus-buffer check:
/// a sweep has all six bytes by construction.
///
/// Guards are checked without the extension widening: the sweep describes the
/// specification's own opcode space, and an encoding the extension layer
/// rescues must still be counted as a hole in the specification.
#[inline]
fn form_matches(f: &FormDef, hw: &[u16; 3]) -> bool {
    hw[0] & f.masks[0] == f.values[0]
        && hw[1] & f.masks[1] == f.values[1]
        && hw[2] & f.masks[2] == f.values[2]
        && extras_hold(f, hw)
        && guards_hold(f, hw, false)
}

/// Counts forms whose verdict depends on halfword 2, and whose sweep result
/// is therefore conditional on the `hw2 = 0` simplification.
pub fn hw2_sensitive_forms() -> usize {
    FORMS
        .iter()
        .filter(|f| {
            f.masks[2] != 0
                || f.extra.iter().any(|e| e.token == 2)
                || f.guards
                    .iter()
                    .any(|g| g.alternatives.iter().any(|(m, _)| m[2] != 0))
        })
        .count()
}

/// Totals over a swept range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub holes: u64,
    pub forced2: u64,
    pub forced4: u64,
    pub forced6: u64,
    /// Widths disagreed, but SLEIGH's most-constrained rule decided.
    pub tiebreak: u64,
    /// Widths disagreed and the rule did not decide. The alarming one.
    pub ambiguous: u64,
}

impl Stats {
    pub fn total(&self) -> u64 {
        self.holes + self.forced2 + self.forced4 + self.forced6 + self.tiebreak + self.ambiguous
    }

    /// Encodings a decoder will treat as an instruction.
    pub fn instructions(&self) -> u64 {
        self.forced2 + self.forced4 + self.forced6 + self.tiebreak + self.ambiguous
    }

    pub fn record(&mut self, v: Verdict) {
        match v {
            Verdict::Hole => self.holes += 1,
            Verdict::Forced(2) => self.forced2 += 1,
            Verdict::Forced(4) => self.forced4 += 1,
            Verdict::Forced(6) => self.forced6 += 1,
            // The generator only emits widths 2, 4 and 6. A fourth would be
            // a generator bug, so it is counted somewhere visible rather
            // than silently dropped.
            Verdict::Forced(_) => self.ambiguous += 1,
            Verdict::Tiebreak { .. } => self.tiebreak += 1,
            Verdict::Ambiguous { .. } => self.ambiguous += 1,
        }
    }

    pub fn merge(&mut self, other: Stats) {
        self.holes += other.holes;
        self.forced2 += other.forced2;
        self.forced4 += other.forced4;
        self.forced6 += other.forced6;
        self.tiebreak += other.tiebreak;
        self.ambiguous += other.ambiguous;
    }
}

/// An encoding where the specification is ambiguous, kept as evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Witness {
    pub hw0: u16,
    pub hw1: u16,
    /// The width the decoder picks.
    pub chosen: u8,
    /// A width some other matching form claims.
    pub other: u8,
    /// False when SLEIGH's rule decided it; true when table order did.
    pub undecided: bool,
}

impl Witness {
    /// The encoding as a byte string, in the order a listing prints it.
    pub fn bytes(&self) -> [u8; 4] {
        let a = self.hw0.to_le_bytes();
        let b = self.hw1.to_le_bytes();
        [a[0], a[1], b[0], b[1]]
    }
}

/// The result of sweeping a range of halfword-0 values.
#[derive(Clone, Debug, Default)]
pub struct Sweep {
    pub stats: Stats,
    /// Ambiguity witnesses, capped: the interesting thing is which opcodes
    /// are ambiguous, and that is a small set even when the count is large.
    pub witnesses: Vec<Witness>,
    /// Which forms matched at least once. A form that never matches anywhere
    /// is unreachable, which is worth knowing about a generated table.
    pub reached: Vec<bool>,
}

/// Sweeps every halfword-1 value for each halfword-0 in `hw0_range`.
///
/// `witness_cap` bounds the evidence kept per sweep; `0` keeps none.
pub fn sweep_hw0_range(hw0_range: core::ops::Range<u32>, witness_cap: usize) -> Sweep {
    let mut out = Sweep {
        reached: vec![false; FORMS.len()],
        ..Default::default()
    };

    for hw0 in hw0_range {
        let hw0 = hw0 as u16;
        let group = Group::from_prefix(hw0);
        let bucket = ((hw0 >> BUCKET_LO) & ((1 << pi32v2_isa::BUCKET_BITS) - 1)) as usize;
        let (start, count) = CAND_SPANS[group.index as usize * BUCKET_COUNT + bucket];
        let (start, count) = (start as usize, count as usize);

        // Hoisted out of the inner loop: a halfword-0 value that no
        // candidate can match is 65536 holes, with no per-hw1 work at all.
        // This is the sweep's single biggest saving, and it is exact rather
        // than a heuristic -- unlike the length prefilter in `bulk`.
        let mut any_hw0 = false;
        for i in 0..count {
            let f = &FORMS[CAND_IDS[start + i] as usize];
            if hw0 & f.masks[0] == f.values[0] {
                any_hw0 = true;
                break;
            }
        }
        if !any_hw0 {
            out.stats.holes += 1 << 16;
            continue;
        }

        for hw1 in 0u32..=0xFFFF {
            let hw = [hw0, hw1 as u16, 0];
            let mut m = Matches::default();
            for i in 0..count {
                let id = CAND_IDS[start + i] as usize;
                let f = &FORMS[id];
                if form_matches(f, &hw) {
                    out.reached[id] = true;
                    m.add(f);
                }
            }
            let verdict = m.verdict();
            // Only genuine ambiguity is kept as evidence. Tiebreaks are
            // ordinary and far too numerous to list.
            if let Verdict::Ambiguous { chosen, other } = verdict
                && out.witnesses.len() < witness_cap
            {
                out.witnesses.push(Witness {
                    hw0,
                    hw1: hw1 as u16,
                    chosen,
                    other,
                    undecided: true,
                });
            }
            out.stats.record(verdict);
        }
    }

    out
}

/// Sweeps the whole 2^32 space across `threads` OS threads.
pub fn sweep_all(threads: usize, witness_cap: usize) -> Sweep {
    let threads = threads.max(1);
    let per = 0x1_0000u32.div_ceil(threads as u32);

    let chunks: Vec<core::ops::Range<u32>> = (0..threads)
        .map(|t| {
            let lo = (t as u32) * per;
            let hi = ((t as u32 + 1) * per).min(0x1_0000);
            lo..hi
        })
        .filter(|r| r.start < r.end)
        .collect();

    let cap_each = witness_cap.div_ceil(chunks.len().max(1));

    let parts: Vec<Sweep> = std::thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|r| s.spawn(move || sweep_hw0_range(r, cap_each)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut out = Sweep {
        reached: vec![false; FORMS.len()],
        ..Default::default()
    };
    for p in parts {
        out.stats.merge(p.stats);
        out.witnesses.extend(p.witnesses);
        for (i, r) in p.reached.iter().enumerate() {
            out.reached[i] |= *r;
        }
    }
    out.witnesses.truncate(witness_cap);
    out
}

/// Form indices that no encoding in the sweep reached.
pub fn unreachable_forms(reached: &[bool]) -> Vec<usize> {
    reached
        .iter()
        .enumerate()
        .filter(|(_, r)| !**r)
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_pure;
    use pi32v2_isa::LEN_BY_HIGH_BYTE;

    #[test]
    fn classify_agrees_with_decode_on_what_is_an_instruction() {
        // A verdict of Hole must mean decoding finds nothing, and any
        // resolved verdict must mean it finds something. Checked over a
        // deterministic spread rather than the whole space, which belongs
        // in the sweep binary rather than a unit test.
        //
        // Against `decode_pure`: `classify` is built from the specification's
        // own tables and exists to characterise the specification's opcode
        // space for the GPU sweep. A hole in the specification that a derived
        // extension form can decode is still a hole in the specification, and
        // calling it otherwise would make the sweep's "holes" figure mean
        // something different from what the write-up says it means.
        let mut state = 0x12345678u32;
        for _ in 0..200_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let hw0 = (state >> 16) as u16;
            let hw1 = state as u16;
            let bytes = [
                hw0.to_le_bytes()[0],
                hw0.to_le_bytes()[1],
                hw1.to_le_bytes()[0],
                hw1.to_le_bytes()[1],
                0,
                0,
            ];
            let verdict = classify([hw0, hw1, 0]);
            let decoded = decode_pure(&bytes, 0).unwrap();
            let known = decoded.form.is_some();
            match verdict {
                Verdict::Hole => assert!(
                    !known,
                    "classify says hole but decode found form {:?} for \
                     {hw0:#06x} {hw1:#06x}",
                    decoded.form
                ),
                _ => assert!(
                    known,
                    "classify says instruction but decode found nothing for \
                     {hw0:#06x} {hw1:#06x}"
                ),
            }
        }
    }

    #[test]
    fn decode_picks_a_length_the_classifier_saw() {
        // Where the specification is unambiguous, decode's length must be
        // *the* length. Where it is ambiguous, decode must at least pick one
        // of the candidates rather than inventing a third.
        let mut state = 0xC0FFEEu32;
        for _ in 0..200_000 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let hw0 = (state >> 16) as u16;
            let hw1 = state as u16;
            let bytes = [
                hw0.to_le_bytes()[0],
                hw0.to_le_bytes()[1],
                hw1.to_le_bytes()[0],
                hw1.to_le_bytes()[1],
                0,
                0,
            ];
            let decoded = decode_pure(&bytes, 0).unwrap();
            match classify([hw0, hw1, 0]) {
                Verdict::Hole => {}
                // The classifier claims to predict the decoder's width in
                // every case, tiebreaks and ambiguity included. If that
                // ever stops holding, the sweep is measuring a decoder
                // other than the one shipped.
                v => assert_eq!(
                    Some(decoded.len),
                    v.width(),
                    "{hw0:#06x} {hw1:#06x}: decode advanced {} but the \
                     classifier said {v:?}",
                    decoded.len
                ),
            }
        }
    }

    #[test]
    fn a_small_range_sweeps_consistently_however_it_is_split() {
        // The parallel decomposition must not change the answer.
        let whole = sweep_hw0_range(0x1000..0x1040, 16);
        let mut split = Sweep {
            reached: vec![false; FORMS.len()],
            ..Default::default()
        };
        for lo in (0x1000..0x1040).step_by(8) {
            let part = sweep_hw0_range(lo..lo + 8, 16);
            split.stats.merge(part.stats);
            for (i, r) in part.reached.iter().enumerate() {
                split.reached[i] |= *r;
            }
        }
        assert_eq!(whole.stats, split.stats);
        assert_eq!(whole.reached, split.reached);
    }

    #[test]
    fn every_swept_encoding_is_accounted_for_exactly_once() {
        let s = sweep_hw0_range(0x2000..0x2010, 0);
        assert_eq!(s.stats.total(), 16 * 65536);
    }

    #[test]
    fn the_published_verdict_counts_are_what_the_sweep_produces() {
        // The README and docs/SPEC-COVERAGE.md quote this breakdown. Nothing
        // pinned it until now, and it drifted: `holes` and `forced2` were
        // published as 1123971072 / 2962620416 for several releases while the
        // real sweep had moved 3,670,016 encodings from forced-2-byte to
        // not-an-instruction. The only other copy of the stale pair lived in
        // go/cmd/pi32v2ctl/sweep_test.go, which feeds a fixed report string to
        // the *parser* -- so it pins the output format and can never notice
        // the counters changing underneath it.
        //
        // Deliberately the whole space rather than a sub-range: these exact
        // numbers are the published claim, and a range that happened to
        // exclude the drift would reassure without checking anything. It costs
        // a couple of seconds in `cargo test --release`, which is what CI runs.
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        let s = sweep_all(threads, 0).stats;
        assert_eq!(s.holes, 1_127_641_088, "not an instruction");
        assert_eq!(s.forced2, 2_958_950_400, "forced 2-byte");
        assert_eq!(s.forced4, 205_075_968, "forced 4-byte");
        assert_eq!(s.forced6, 1_333_760, "forced 6-byte");
        assert_eq!(s.tiebreak, 1_966_080, "decided by tiebreak");
        assert_eq!(s.ambiguous, 0, "undetermined");
        assert_eq!(s.total(), 1u64 << 32, "the verdicts must partition 2^32");
    }

    #[test]
    fn the_hoisted_halfword_zero_filter_does_not_change_the_answer() {
        // The `any_hw0` shortcut claims a halfword-0 value no candidate can
        // match contributes 65536 holes. Verified against the unhoisted
        // classifier over a range chosen to contain such values.
        for hw0 in 0xE000u32..0xE008 {
            let s = sweep_hw0_range(hw0..hw0 + 1, 0);
            let mut want = Stats::default();
            for hw1 in 0u32..=0xFFFF {
                want.record(classify([hw0 as u16, hw1 as u16, 0]));
            }
            assert_eq!(s.stats, want, "hoisted filter changed hw0={hw0:#06x}");
        }
    }

    #[test]
    fn nothing_in_the_spec_constrains_halfword_two() {
        // This is what makes the sweep exhaustive rather than a sample: the
        // third halfword is pure immediate data in all 31 six-byte forms,
        // so (hw0, hw1) is the ISA's whole decision space. If upstream ever
        // adds a form that constrains halfword 2, this fails and the
        // completeness claim in the module docs and the README has to go.
        assert_eq!(
            hw2_sensitive_forms(),
            0,
            "a form now constrains halfword 2, so sweeping (hw0, hw1) is no \
             longer exhaustive"
        );
    }

    #[test]
    fn a_tiebreak_is_not_reported_as_ambiguity() {
        // Widths disagreeing is ordinary; SLEIGH resolves it by picking the
        // most constrained pattern. Only an unresolved disagreement counts
        // as ambiguous, or the alarming class drowns in the ordinary one.
        let s = sweep_hw0_range(0xFF00..0xFF10, 64);
        assert!(
            s.stats.tiebreak > 0,
            "expected tiebreaks in group 7; the test range may be wrong"
        );
        for w in &s.witnesses {
            assert!(w.undecided, "a decided tiebreak was kept as a witness");
            assert_ne!(w.chosen, w.other);
        }
    }

    #[test]
    fn the_sound_length_table_agrees_with_forced_verdicts() {
        // Ties the sweep back to the table `bulk` publishes for GPU use.
        for hw0 in 0u32..=0xFFFF {
            let hint = LEN_BY_HIGH_BYTE[hw0.to_le_bytes()[1] as usize];
            if hint == 0 {
                continue;
            }
            if let Verdict::Forced(len) = classify([hw0 as u16, 0, 0]) {
                assert_eq!(hint, len, "hw0 {hw0:#06x}: table {hint}, sweep {len}");
            }
        }
    }
}
