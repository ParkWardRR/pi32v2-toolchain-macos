// SPDX-License-Identifier: BlueOak-1.0.0
//! Finding the table that says what is in the image.
//!
//! Most firmware containers are the same idea with different spellings: a
//! header, then an array of fixed-size records, each naming a payload and
//! saying where in the file it lives and how long it is. The spellings differ
//! in record size, field order, field width, whether offsets are absolute or
//! relative, and whether there is a checksum. The *idea* does not.
//!
//! This module does not implement anybody's format. It looks for that idea,
//! and the search is made tractable by one observation: **a record table is
//! over-determined.** A candidate reading has to satisfy several independent
//! constraints at once —
//!
//! - the name fields have to be printable and NUL-padded, at the same offset
//!   in every record,
//! - the offset fields have to point inside the file,
//! - offset plus length has to stay inside the file,
//! - the offsets have to increase across records,
//! - and the entries have to not overlap each other.
//!
//! — and a wrong stride or a wrong field position fails at least one of them
//! almost immediately. So [`find_tables`] enumerates strides and field
//! positions, scores each reading against all five, and reports what
//! survived. A reading that survives for six records is not a coincidence.
//!
//! ## What it is not
//!
//! It is not an unpacker for a specific container, and a reading it returns
//! is not a parse. It cannot tell you which field is a version and which is a
//! flags word, it does not know about compression or any whole-file
//! transform, and an image whose records are obfuscated — scrambled,
//! compressed, or merely stored big-endian when this looks little-endian —
//! will yield nothing. Nothing is the right answer in those cases, and a
//! guess dressed as a parse would not be.
//!
//! When it does fire, what you get is the entry list: names, offsets,
//! lengths. That is enough to carve the payloads out and point the rest of
//! this crate at them, which is the whole job.

use std::collections::BTreeSet;

/// Record strides tried, in bytes.
///
/// Powers of two and the common multiples of four between 16 and 64. A
/// container with a stride outside this set is not found; widening the set
/// costs linear time and raises the false-positive rate, so it is a list
/// rather than a range.
pub const STRIDES: [usize; 11] = [16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64];

/// The fewest records a reading must explain before it is reported.
///
/// Three. Two records can line up by chance often enough to matter in a
/// sixteen-megabyte image; three satisfying all five constraints does not.
pub const MIN_RECORDS: usize = 3;

/// The shortest name a record's name field must hold.
pub const MIN_NAME: usize = 3;

/// One entry a candidate table describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// Offset into the image, as the record's offset field reads.
    pub off: u32,
    pub len: u32,
    /// Where the record itself is.
    pub record_at: usize,
}

impl Entry {
    /// Whether this entry's payload lies inside an image of `n` bytes.
    pub fn fits(&self, n: usize) -> bool {
        (self.off as u64 + self.len as u64) <= n as u64
    }
}

/// A self-consistent reading of a record table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// Offset of the first record.
    pub at: usize,
    pub stride: usize,
    /// Byte offset of the name field within a record.
    pub name_field: usize,
    /// Byte offset of the little-endian u32 offset field.
    pub off_field: usize,
    /// Byte offset of the little-endian u32 length field.
    pub len_field: usize,
    pub entries: Vec<Entry>,
}

impl Table {
    /// Bytes of the image the entries account for.
    pub fn covered(&self) -> u64 {
        self.entries.iter().map(|e| e.len as u64).sum()
    }
    /// How many records the reading explains.
    pub fn records(&self) -> usize {
        self.entries.len()
    }
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Read a NUL-padded name at `at`, up to `max` bytes.
///
/// Returns `None` unless it is at least [`MIN_NAME`] printable characters
/// followed by a NUL or the end of the field, and the rest of the field is
/// NUL. The padding requirement is doing real work: it is what stops a run of
/// ordinary text from reading as a name field.
fn name_at(b: &[u8], at: usize, max: usize) -> Option<String> {
    let field = b.get(at..at + max)?;
    let end = field.iter().position(|c| *c == 0).unwrap_or(max);
    if end < MIN_NAME {
        return None;
    }
    if !field[..end]
        .iter()
        .all(|c| matches!(c, 0x20..=0x7E) && *c != b' ')
    {
        return None;
    }
    if !field[end..].iter().all(|c| *c == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(&field[..end]).into_owned())
}

/// How many bytes the name field can occupy, given where the other fields
/// are.
///
/// It runs from `name_field` to whichever of the numeric fields comes next,
/// or to the end of the record if neither does. Getting this wrong is not a
/// detail: a name field assumed to run to the end of the record swallows the
/// offset and length words, their non-zero bytes fail the NUL-padding test,
/// and *every* correct reading is rejected while shifted ones that happen to
/// put the numbers outside the assumed field survive. That is precisely what
/// the first version of this did, and the synthesised-directory test caught
/// it by finding a four-record reading of a five-record table.
fn name_extent(stride: usize, name_field: usize, off_field: usize, len_field: usize) -> usize {
    [off_field, len_field, stride]
        .into_iter()
        .filter(|f| *f > name_field)
        .min()
        .unwrap_or(stride)
        .saturating_sub(name_field)
}

/// Cheap pre-filter: does a name plausibly start here at all?
///
/// Only checks the first [`MIN_NAME`] bytes, because the field's true extent
/// is not known until the numeric field positions are chosen.
fn name_starts_at(bytes: &[u8], at: usize) -> bool {
    bytes
        .get(at..at + MIN_NAME)
        .is_some_and(|s| s.iter().all(|c| matches!(c, 0x21..=0x7E)))
}

/// Try one (start, stride, name_field, off_field, len_field) reading and
/// return the records it explains, stopping at the first that fails.
fn read_records(
    bytes: &[u8],
    at: usize,
    stride: usize,
    name_field: usize,
    off_field: usize,
    len_field: usize,
) -> Vec<Entry> {
    let name_max = name_extent(stride, name_field, off_field, len_field);
    if name_max < MIN_NAME {
        return Vec::new();
    }
    let mut out: Vec<Entry> = Vec::new();
    let mut r = at;
    let mut last_end = 0u64;
    let mut claimed: Vec<(u64, u64)> = Vec::new();
    while r + stride <= bytes.len() {
        let Some(name) = name_at(bytes, r + name_field, name_max) else {
            break;
        };
        let (Some(off), Some(len)) = (u32le(bytes, r + off_field), u32le(bytes, r + len_field))
        else {
            break;
        };
        let e = Entry {
            name,
            off,
            len,
            record_at: r,
        };
        // Inside the file, non-empty, increasing, and not overlapping an
        // entry already read.
        if len == 0 || !e.fits(bytes.len()) {
            break;
        }
        if (off as u64) < last_end {
            break;
        }
        let span = (off as u64, off as u64 + len as u64);
        if claimed.iter().any(|(s, t)| span.0 < *t && *s < span.1) {
            break;
        }
        last_end = span.1;
        claimed.push(span);
        out.push(e);
        r += stride;
    }
    out
}

/// Search an image for record tables.
///
/// `limit` caps how far into the image the *table* may start; a container's
/// directory is near the front, and searching a whole sixteen-megabyte dump
/// for one is both slow and a way to find coincidences in the payload. Pass
/// the image length to search all of it.
///
/// Results are best first, by record count then by how much of the image they
/// account for.
pub fn find_tables(bytes: &[u8], limit: usize) -> Vec<Table> {
    let limit = limit.min(bytes.len());
    let mut out: Vec<Table> = Vec::new();
    let mut seen: BTreeSet<(usize, usize, usize)> = BTreeSet::new();

    for &stride in STRIDES.iter() {
        if stride < 12 {
            continue;
        }
        // Where could a name field be? Anywhere in the record with room for
        // the shortest name; where could the two u32s be? Anywhere with room
        // for four bytes, and not overlapping the name.
        for at in 0..limit.min(bytes.len().saturating_sub(stride)) {
            for name_field in [0usize, 4, 8, 12, 16] {
                if name_field + MIN_NAME >= stride {
                    continue;
                }
                // A name has to start here *and* one stride on. Checking the
                // second record before entering the field loops is what keeps
                // this affordable: it costs two byte comparisons and rejects
                // almost every offset in a region of noise, where a single
                // plausible name start is common and two at exactly one
                // stride apart is not.
                if !name_starts_at(bytes, at + name_field)
                    || !name_starts_at(bytes, at + stride + name_field)
                {
                    continue;
                }
                for off_field in (0..stride.saturating_sub(3)).step_by(4) {
                    for len_field in (0..stride.saturating_sub(3)).step_by(4) {
                        if off_field == len_field {
                            continue;
                        }
                        // Fields must not land inside the name.
                        let name_end = at + name_field;
                        let overlaps = |f: usize| {
                            let a = at + f;
                            a + 4 > name_end && a < name_end + MIN_NAME
                        };
                        if overlaps(off_field) || overlaps(len_field) {
                            continue;
                        }
                        let entries =
                            read_records(bytes, at, stride, name_field, off_field, len_field);
                        if entries.len() < MIN_RECORDS {
                            continue;
                        }
                        // One reading per (start, stride, record count): the
                        // same table found through two field permutations is
                        // the same table.
                        if !seen.insert((at, stride, entries.len())) {
                            continue;
                        }
                        out.push(Table {
                            at,
                            stride,
                            name_field,
                            off_field,
                            len_field,
                            entries,
                        });
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| {
        b.records()
            .cmp(&a.records())
            .then(b.covered().cmp(&a.covered()))
            .then(a.at.cmp(&b.at))
    });
    out
}

/// How far into an image [`find_tables`] looks for a table by default.
///
/// 64 KiB. A container directory that is further in than that is not one this
/// is going to find by brute force anyway.
pub const DEFAULT_LIMIT: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a container: a 32-byte-per-record directory with the name at
    /// offset 0, the payload offset at 20 and the length at 24, then the
    /// payloads. Deliberately *not* a format this module knows — the point
    /// is that it does not know any.
    fn synthesize(names: &[&str]) -> (Vec<u8>, Vec<Entry>) {
        const STRIDE: usize = 32;
        let dir_len = STRIDE * names.len();
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        for (i, _) in names.iter().enumerate() {
            payloads.push(vec![0xA0 + i as u8; 0x40 * (i + 1)]);
        }
        let mut img = vec![0u8; dir_len];
        let mut expect = Vec::new();
        let mut at = dir_len;
        for (i, n) in names.iter().enumerate() {
            let r = i * STRIDE;
            img[r..r + n.len()].copy_from_slice(n.as_bytes());
            img[r + 20..r + 24].copy_from_slice(&(at as u32).to_le_bytes());
            img[r + 24..r + 28].copy_from_slice(&(payloads[i].len() as u32).to_le_bytes());
            // A plausible extra field, so the search has to pick the right
            // two columns out of several.
            img[r + 28..r + 32].copy_from_slice(&0x1234_5678u32.to_le_bytes());
            expect.push(Entry {
                name: n.to_string(),
                off: at as u32,
                len: payloads[i].len() as u32,
                record_at: r,
            });
            at += payloads[i].len();
        }
        for p in &payloads {
            img.extend_from_slice(p);
        }
        (img, expect)
    }

    #[test]
    fn a_synthesised_directory_is_found_with_its_entries() {
        let (img, want) = synthesize(&["uboot.boot", "app.bin", "cfg_tool.bin", "audlogo", "cfg"]);
        let t = find_tables(&img, DEFAULT_LIMIT);
        assert!(
            !t.is_empty(),
            "no table found in a {}-byte image",
            img.len()
        );
        let best = &t[0];
        assert_eq!(best.records(), want.len(), "reading: {best:?}");
        assert_eq!(best.at, 0);
        assert_eq!(best.stride, 32);
        assert_eq!(best.entries, want);
    }

    #[test]
    fn the_entries_point_at_the_payloads_they_name() {
        let (img, _) = synthesize(&["first", "second", "third", "fourth"]);
        let t = find_tables(&img, DEFAULT_LIMIT);
        let best = &t[0];
        for (i, e) in best.entries.iter().enumerate() {
            assert!(e.fits(img.len()));
            let payload = &img[e.off as usize..(e.off + e.len) as usize];
            assert!(
                payload.iter().all(|b| *b == 0xA0 + i as u8),
                "{} does not point at payload {i}",
                e.name
            );
        }
    }

    #[test]
    fn two_records_are_below_the_floor() {
        let (img, _) = synthesize(&["one", "two"]);
        let t = find_tables(&img, DEFAULT_LIMIT);
        assert!(
            t.iter().all(|t| t.records() >= MIN_RECORDS),
            "a reading below the floor was reported: {t:?}"
        );
    }

    #[test]
    fn an_entry_pointing_outside_the_image_truncates_the_reading() {
        let (mut img, _) = synthesize(&["a_one", "b_two", "c_three", "d_four"]);
        // Make the third entry's length absurd. The reading must stop at two
        // records, which is below the floor, so the table is not reported at
        // that stride and start.
        let r = 2 * 32;
        img[r + 24..r + 28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let t = find_tables(&img, DEFAULT_LIMIT);
        for table in &t {
            for e in &table.entries {
                assert!(
                    e.fits(img.len()),
                    "{e:?} is outside a {}-byte image",
                    img.len()
                );
            }
        }
    }

    #[test]
    fn overlapping_entries_are_rejected() {
        let (mut img, _) = synthesize(&["a_one", "b_two", "c_three", "d_four"]);
        // Point the fourth entry back at the second's payload.
        let r = 3 * 32;
        let second_off = u32le(&img, 32 + 20).unwrap();
        img[r + 20..r + 24].copy_from_slice(&second_off.to_le_bytes());
        let t = find_tables(&img, DEFAULT_LIMIT);
        for table in &t {
            let mut spans: Vec<(u64, u64)> = table
                .entries
                .iter()
                .map(|e| (e.off as u64, e.off as u64 + e.len as u64))
                .collect();
            spans.sort();
            for w in spans.windows(2) {
                assert!(w[0].1 <= w[1].0, "overlapping entries reported: {spans:?}");
            }
        }
    }

    #[test]
    fn a_region_of_text_is_not_read_as_a_directory() {
        // The padding requirement is what stops this: prose has no NULs
        // where a name field's padding would be.
        let text = crate::testdata::text(8192);
        let t = find_tables(&text, DEFAULT_LIMIT);
        assert!(
            t.is_empty(),
            "a text region was read as {} table(s): {:?}",
            t.len(),
            t.first()
        );
    }

    #[test]
    fn pseudorandom_bytes_yield_nothing() {
        let r = crate::testdata::pseudorandom(16384);
        let t = find_tables(&r, 4096);
        assert!(
            t.is_empty(),
            "random bytes read as a table: {:?}",
            t.first()
        );
    }

    #[test]
    fn an_empty_or_tiny_image_does_not_panic() {
        assert!(find_tables(&[], DEFAULT_LIMIT).is_empty());
        assert!(find_tables(&[0; 8], DEFAULT_LIMIT).is_empty());
        assert!(find_tables(&[0xFF; 64], DEFAULT_LIMIT).is_empty());
    }

    #[test]
    fn a_name_field_must_be_padded_with_nuls() {
        // Printable, long enough, but the field's tail is not NUL.
        assert!(name_at(b"app.bin\x01\x02\x03\x04", 0, 11).is_none());
        assert_eq!(
            name_at(b"app.bin\0\0\0\0", 0, 11).as_deref(),
            Some("app.bin")
        );
        assert!(
            name_at(b"ab\0\0\0\0", 0, 6).is_none(),
            "shorter than MIN_NAME"
        );
        assert!(
            name_at(b"a b\0\0\0", 0, 6).is_none(),
            "an embedded space is prose, not an identifier"
        );
    }

    #[test]
    fn a_directory_not_at_offset_zero_is_still_found() {
        let (dir, want) = synthesize(&["alpha", "bravo", "charlie", "delta"]);
        let pad = 0x200;
        let mut img = vec![0xFFu8; pad];
        img.extend_from_slice(&dir);
        // The offsets inside the records are relative to the directory, so
        // shift them to stay correct in the padded image.
        for i in 0..want.len() {
            let r = pad + i * 32;
            let o = u32le(&img, r + 20).unwrap() + pad as u32;
            img[r + 20..r + 24].copy_from_slice(&o.to_le_bytes());
        }
        let t = find_tables(&img, DEFAULT_LIMIT);
        assert!(
            !t.is_empty(),
            "no table found after {pad:#x} bytes of padding"
        );

        // Assert on the entries, not on where the reading says the table and
        // its fields are. With padding in front, the same table also reads
        // self-consistently from four bytes earlier with every field shifted
        // by four — the two readings are genuinely indistinguishable, and
        // they describe identical entries. The entries are what a caller
        // uses; the field offsets are how this module got to them.
        let shifted: Vec<(String, u32, u32)> = want
            .iter()
            .map(|e| (e.name.clone(), e.off + pad as u32, e.len))
            .collect();
        assert!(
            t.iter().any(|table| {
                let got: Vec<(String, u32, u32)> = table
                    .entries
                    .iter()
                    .map(|e| (e.name.clone(), e.off, e.len))
                    .collect();
                got == shifted
            }),
            "no reading describes the planted entries {shifted:?}; best was {:?}",
            t[0]
        );
    }
}
