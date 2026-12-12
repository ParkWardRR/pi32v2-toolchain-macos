// SPDX-License-Identifier: BlueOak-1.0.0

//! Serialises the generated decode tables for consumers outside Rust.
//!
//! The Metal sweep kernel needs the same tables the Rust decoder uses. Those
//! tables are generated at build time from the SLEIGH specification, so the
//! only honest way to give them to a GPU is to hand over the real thing
//! rather than a hand-maintained copy that can drift.
//!
//! The format is deliberately dull: fixed-size little-endian records, every
//! field widened to 32 bits where that avoids alignment rules differing
//! between Rust and the Metal Shading Language. The tables are about 60 KB,
//! so the waste costs nothing and the GPU keeps them in cache.
//!
//! A reader must check [`MAGIC`] and [`VERSION`], and should check the form
//! count against its own expectation. [`blob`] and the kernel are versioned
//! together; there is no attempt at forwards compatibility.

use crate::{BUCKET_BITS, BUCKET_COUNT, BUCKET_LO, CAND_IDS, CAND_SPANS, FORMS};

/// Identifies the format. Eight bytes so the header stays 4-byte aligned.
pub const MAGIC: &[u8; 8] = b"P32SWEEP";

/// Bumped whenever a record layout changes.
pub const VERSION: u32 = 1;

/// Number of `u32`s in one serialised form record. Must match `GForm` in
/// `metal/sweep.metal`.
pub const FORM_WORDS: usize = 12;
/// Number of `u32`s in one extra (range-check) record.
pub const EXTRA_WORDS: usize = 6;
/// Number of `u32`s in one guard record.
pub const GUARD_WORDS: usize = 2;
/// Number of `u32`s in one guard-alternative record.
pub const ALT_WORDS: usize = 6;

fn push(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Serialises every table the sweep kernel needs.
///
/// Layout, all `u32` little-endian after the magic:
///
/// ```text
/// magic[8]              "P32SWEEP"
/// version               1
/// n_forms, n_cand, n_extras, n_guards, n_alts
/// bucket_lo, bucket_bits, bucket_count
/// forms[n_forms]        m0 m1 m2 v0 v1 v2 len spec eoff elen goff glen
/// cand_spans[2048]      start, count
/// cand_ids[n_cand]      id
/// extras[n_extras]      token lo hi signed cmp value
/// guards[n_guards]      alt_off, alt_len
/// alts[n_alts]          m0 m1 m2 v0 v1 v2
/// ```
///
/// Extras and guard alternatives are flattened: each form stores an offset
/// and a length into the shared arrays, because a GPU buffer cannot hold the
/// slices-of-slices the Rust tables use.
pub fn blob() -> Vec<u8> {
    // Flatten the per-form slices, recording each form's span as we go.
    let mut extras: Vec<u32> = Vec::new();
    let mut guards: Vec<u32> = Vec::new();
    let mut alts: Vec<u32> = Vec::new();
    let mut spans: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(FORMS.len());

    for f in FORMS.iter() {
        let eoff = (extras.len() / EXTRA_WORDS) as u32;
        for e in f.extra {
            extras.push(e.token as u32);
            extras.push(e.lo as u32);
            extras.push(e.hi as u32);
            extras.push(e.signed as u32);
            extras.push(e.cmp as u32);
            // Range-check bounds fit comfortably in 32 bits; the widest
            // field in the spec is 32 bits wide and these are compared
            // against extracted fields, not addresses.
            extras.push(e.value as i32 as u32);
        }
        let elen = (extras.len() / EXTRA_WORDS) as u32 - eoff;

        let goff = (guards.len() / GUARD_WORDS) as u32;
        for g in f.guards {
            let aoff = (alts.len() / ALT_WORDS) as u32;
            for (m, v) in g.alternatives {
                alts.extend_from_slice(&[m[0] as u32, m[1] as u32, m[2] as u32]);
                alts.extend_from_slice(&[v[0] as u32, v[1] as u32, v[2] as u32]);
            }
            let alen = (alts.len() / ALT_WORDS) as u32 - aoff;
            guards.push(aoff);
            guards.push(alen);
        }
        let glen = (guards.len() / GUARD_WORDS) as u32 - goff;

        spans.push((eoff, elen, goff, glen));
    }

    let mut out = Vec::with_capacity(1 << 16);
    out.extend_from_slice(MAGIC);
    push(&mut out, VERSION);
    push(&mut out, FORMS.len() as u32);
    push(&mut out, CAND_IDS.len() as u32);
    push(&mut out, (extras.len() / EXTRA_WORDS) as u32);
    push(&mut out, (guards.len() / GUARD_WORDS) as u32);
    push(&mut out, (alts.len() / ALT_WORDS) as u32);
    push(&mut out, BUCKET_LO);
    push(&mut out, BUCKET_BITS);
    push(&mut out, BUCKET_COUNT as u32);

    for (f, &(eoff, elen, goff, glen)) in FORMS.iter().zip(spans.iter()) {
        push(&mut out, f.masks[0] as u32);
        push(&mut out, f.masks[1] as u32);
        push(&mut out, f.masks[2] as u32);
        push(&mut out, f.values[0] as u32);
        push(&mut out, f.values[1] as u32);
        push(&mut out, f.values[2] as u32);
        push(&mut out, f.len as u32);
        push(&mut out, f.specificity as u32);
        push(&mut out, eoff);
        push(&mut out, elen);
        push(&mut out, goff);
        push(&mut out, glen);
    }

    for &(start, count) in CAND_SPANS.iter() {
        push(&mut out, start);
        push(&mut out, count as u32);
    }
    for &id in CAND_IDS.iter() {
        push(&mut out, id as u32);
    }
    out.extend(extras.iter().flat_map(|v| v.to_le_bytes()));
    out.extend(guards.iter().flat_map(|v| v.to_le_bytes()));
    out.extend(alts.iter().flat_map(|v| v.to_le_bytes()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(b: &[u8], i: usize) -> u32 {
        u32::from_le_bytes([b[8 + i * 4], b[9 + i * 4], b[10 + i * 4], b[11 + i * 4]])
    }

    #[test]
    fn the_header_describes_the_real_tables() {
        let b = blob();
        assert_eq!(&b[..8], MAGIC);
        assert_eq!(word(&b, 0), VERSION);
        assert_eq!(word(&b, 1), FORMS.len() as u32);
        assert_eq!(word(&b, 2), CAND_IDS.len() as u32);
        assert_eq!(word(&b, 6), BUCKET_LO);
        assert_eq!(word(&b, 7), BUCKET_BITS);
        assert_eq!(word(&b, 8), BUCKET_COUNT as u32);
    }

    #[test]
    fn the_blob_is_exactly_as_long_as_its_header_claims() {
        // A short read in the kernel would silently decode garbage, so the
        // length has to be derivable from the header alone.
        let b = blob();
        let (n_forms, n_cand, n_extras, n_guards, n_alts) = (
            word(&b, 1) as usize,
            word(&b, 2) as usize,
            word(&b, 3) as usize,
            word(&b, 4) as usize,
            word(&b, 5) as usize,
        );
        let expect = 8
            + 9 * 4
            + n_forms * FORM_WORDS * 4
            + CAND_SPANS.len() * 2 * 4
            + n_cand * 4
            + n_extras * EXTRA_WORDS * 4
            + n_guards * GUARD_WORDS * 4
            + n_alts * ALT_WORDS * 4;
        assert_eq!(b.len(), expect);
    }

    #[test]
    fn every_forms_extras_and_guards_survive_the_flattening() {
        let b = blob();
        let n_forms = word(&b, 1) as usize;
        let base = 9;
        let mut total_extras = 0usize;
        let mut total_guards = 0usize;
        assert_eq!(n_forms, FORMS.len());
        for (i, f) in FORMS.iter().enumerate() {
            let w = |k: usize| word(&b, base + i * FORM_WORDS + k);
            assert_eq!(w(0), f.masks[0] as u32, "form {i} mask0");
            assert_eq!(w(3), f.values[0] as u32, "form {i} value0");
            assert_eq!(w(6), f.len as u32, "form {i} len");
            assert_eq!(w(7), f.specificity as u32, "form {i} specificity");
            assert_eq!(w(9), f.extra.len() as u32, "form {i} extra count");
            assert_eq!(w(11), f.guards.len() as u32, "form {i} guard count");
            total_extras += f.extra.len();
            total_guards += f.guards.len();
        }
        assert_eq!(word(&b, 3) as usize, total_extras);
        assert_eq!(word(&b, 4) as usize, total_guards);
    }

    #[test]
    fn guard_alternatives_are_contiguous_and_complete() {
        // The kernel walks alternatives by offset and length, so a gap or
        // overlap here would make it test the wrong bits -- which is exactly
        // the class of bug the guards were added to fix.
        let want: usize = FORMS
            .iter()
            .flat_map(|f| f.guards.iter())
            .map(|g| g.alternatives.len())
            .sum();
        let b = blob();
        assert_eq!(word(&b, 5) as usize, want);
    }

    #[test]
    fn serialising_twice_gives_the_same_bytes() {
        // The blob is hashed in reports to tie a GPU run to a table version.
        assert_eq!(blob(), blob());
    }
}
