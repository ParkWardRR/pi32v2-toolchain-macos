// SPDX-License-Identifier: BlueOak-1.0.0
//! Strings, and — the part that is actually worth having — which instruction
//! loads each one.
//!
//! Extracting printable runs from a binary is a twenty-line job and every
//! platform ships a tool for it. What `strings(1)` cannot do on this target
//! is tell you that the address of `"panel busy timeout"` is materialised by
//! a `mov r1, #0x20005c4` at `0x0200048e`, because that requires decoding
//! pi32v2 and reconstructing a six-byte immediate. That cross-reference is
//! how a message gets you to the routine that prints it, which is how you
//! find the error path, which is usually what you came for.
//!
//! The reference search is over *immediates*, not over loads, and the
//! distinction is deliberate. On this ISA a 32-bit constant arrives in a
//! register through a six-byte `mov` (and the compiler does exactly that for
//! a string-table address: see `samples/firmware-shaped.c` compiled, where
//! `message()` loads `0x20002cc` before indexing it). Scanning for immediates
//! that happen to equal a string's address catches that, catches the same
//! constant used as a struct base, and will occasionally catch an arithmetic
//! constant that collides with an address. It is a candidate list. A
//! collision is visible in the listing in one line, which is cheaper than a
//! dataflow pass that would miss the indexed cases anyway.

use crate::xref::Capture;

/// A printable run found in an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Offset into the image.
    pub off: usize,
    /// Address, given the image's base.
    pub addr: u32,
    pub text: String,
    pub encoding: Encoding,
    /// Whether the run was terminated by a NUL rather than by a non-printable
    /// byte or the end of the region. A C string table is all `true`, and a
    /// run of text inside a resource is not; it is the cheapest signal for
    /// "this was meant to be a string".
    pub terminated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// One byte per character.
    Ascii,
    /// Two bytes per character, low byte first, high byte zero. Firmware with
    /// a UI carries these for anything it has to render.
    Utf16Le,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Ascii => "ascii",
            Encoding::Utf16Le => "utf16le",
        }
    }
}

/// The shortest run worth reporting, when no length is given.
///
/// Four, not the conventional `strings(1)` default of four-or-more-printable;
/// the same number, but reached differently: three-character runs in pi32v2
/// code are mostly coincidence, because the byte ranges that spell short
/// printable runs are also the ranges the common two-byte forms occupy.
pub const DEFAULT_MIN: usize = 4;

fn printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7E | b'\t')
}

/// Find printable runs of at least `min` characters.
///
/// Both encodings are scanned in one pass over the bytes. A UTF-16 run is not
/// also reported as the ASCII runs its low bytes spell, because the ASCII
/// scanner requires consecutive printable bytes and a UTF-16 string's zero
/// high bytes break that — which is the whole reason ASCII-only extraction
/// misses them.
pub fn find(bytes: &[u8], base: u32, min: usize) -> Vec<Found> {
    let min = min.max(1);
    let mut out = Vec::new();

    let mut start = None::<usize>;
    for i in 0..=bytes.len() {
        let ok = i < bytes.len() && printable(bytes[i]);
        match (ok, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= min {
                    out.push(Found {
                        off: s,
                        addr: base.wrapping_add(s as u32),
                        text: String::from_utf8_lossy(&bytes[s..i]).into_owned(),
                        encoding: Encoding::Ascii,
                        terminated: bytes.get(i) == Some(&0),
                    });
                }
                start = None;
            }
            _ => {}
        }
    }

    // UTF-16LE: both alignments, because a string table is not guaranteed to
    // start even relative to the region we were handed.
    for parity in 0..2usize {
        let mut s = None::<usize>;
        let mut i = parity;
        while i < bytes.len() {
            let pair_ok = i + 1 < bytes.len() && printable(bytes[i]) && bytes[i + 1] == 0;
            match (pair_ok, s) {
                (true, None) => s = Some(i),
                (false, Some(st)) => {
                    let chars = (i - st) / 2;
                    if chars >= min {
                        let text: String = bytes[st..i].chunks(2).map(|c| c[0] as char).collect();
                        out.push(Found {
                            off: st,
                            addr: base.wrapping_add(st as u32),
                            text,
                            encoding: Encoding::Utf16Le,
                            terminated: bytes.get(i) == Some(&0) && bytes.get(i + 1) == Some(&0),
                        });
                    }
                    s = None;
                }
                _ => {}
            }
            i += 2;
        }
    }

    out.sort_by_key(|f| (f.off, f.encoding == Encoding::Utf16Le));
    out
}

/// One instruction that materialises an address.
#[derive(Debug, Clone)]
pub struct Reference {
    /// Where the instruction is.
    pub from: u32,
    /// The constant it put in a register.
    pub to: u32,
    /// The instruction, rendered.
    pub text: String,
}

/// Find instructions in `code` whose immediate operands equal one of
/// `addrs`.
///
/// `code` is a region of instructions at `code_base`. The returned references
/// are in address order. Pass the addresses sorted; this does a binary search
/// per immediate, because a megabyte of code against a few thousand strings
/// is a few million comparisons done the wrong way.
pub fn references_to(code: &[u8], code_base: u32, addrs: &[u32]) -> Vec<Reference> {
    let mut sorted: Vec<u32> = addrs.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut out = Vec::new();
    let mut cap = Capture::default();
    let mut off = 0usize;
    while off + 2 <= code.len() {
        let addr = code_base.wrapping_add(off as u32);
        let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
            break;
        };
        cap.clear();
        insn.render(&mut cap);
        for v in &cap.imms {
            // Only non-negative immediates that fit in the address space can
            // be an address at all.
            if *v < 0 || *v > u32::MAX as i64 {
                continue;
            }
            let v = *v as u32;
            if sorted.binary_search(&v).is_ok() {
                out.push(Reference {
                    from: addr,
                    to: v,
                    text: cap.trimmed().to_string(),
                });
            }
        }
        off += insn.len as usize;
    }
    out
}

/// Attach to each string the instructions that reference it.
///
/// Returns pairs in the order [`find`] returned the strings, with an empty
/// vector for a string nothing referenced — which is itself informative: a
/// string table entry reached only by indexing has no direct reference, and a
/// string nothing anywhere reaches is probably in a region that is not code.
pub fn with_references(
    found: &[Found],
    code: &[u8],
    code_base: u32,
) -> Vec<(usize, Vec<Reference>)> {
    let addrs: Vec<u32> = found.iter().map(|f| f.addr).collect();
    let refs = references_to(code, code_base, &addrs);
    found
        .iter()
        .enumerate()
        .map(|(i, f)| (i, refs.iter().filter(|r| r.to == f.addr).cloned().collect()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    #[test]
    fn finds_nul_terminated_runs_and_says_they_were_terminated() {
        let mut b = Vec::new();
        b.extend_from_slice(b"battery low\0");
        b.extend_from_slice(&[0x01, 0x02, 0x03]);
        b.extend_from_slice(b"charging\0");
        let f = find(&b, 0x1000, DEFAULT_MIN);
        let ascii: Vec<_> = f.iter().filter(|x| x.encoding == Encoding::Ascii).collect();
        assert_eq!(ascii.len(), 2);
        assert_eq!(ascii[0].text, "battery low");
        assert_eq!(ascii[0].addr, 0x1000);
        assert!(ascii[0].terminated);
        assert_eq!(ascii[1].text, "charging");
        assert_eq!(ascii[1].off, 15);
    }

    #[test]
    fn a_run_that_hits_the_end_is_not_called_terminated() {
        let f = find(b"ready", 0, 4);
        assert_eq!(f.len(), 1);
        assert!(
            !f[0].terminated,
            "nothing terminated it; we ran out of bytes"
        );
    }

    #[test]
    fn short_runs_are_below_the_floor() {
        assert!(find(b"ab\0cd\0", 0, DEFAULT_MIN).is_empty());
        assert_eq!(find(b"ab\0cd\0", 0, 2).len(), 2);
    }

    #[test]
    fn utf16_is_found_and_is_not_double_reported_as_ascii() {
        let mut b = Vec::new();
        for c in "Sleeping".bytes() {
            b.push(c);
            b.push(0);
        }
        b.extend_from_slice(&[0, 0]);
        let f = find(&b, 0, DEFAULT_MIN);
        let wide: Vec<_> = f
            .iter()
            .filter(|x| x.encoding == Encoding::Utf16Le)
            .collect();
        assert_eq!(wide.len(), 1, "{f:?}");
        assert_eq!(wide[0].text, "Sleeping");
        assert!(wide[0].terminated);
        // The low bytes alone never form a run of four printable bytes.
        assert!(
            f.iter().all(|x| x.encoding == Encoding::Utf16Le),
            "UTF-16 leaked into the ASCII scan: {f:?}"
        );
    }

    #[test]
    fn utf16_is_found_at_either_alignment() {
        let mut b = vec![0x11];
        for c in "Charging".bytes() {
            b.push(c);
            b.push(0);
        }
        b.push(0);
        let f = find(&b, 0, DEFAULT_MIN);
        assert!(
            f.iter()
                .any(|x| x.encoding == Encoding::Utf16Le && x.text == "Charging"),
            "odd-aligned UTF-16 missed: {f:?}"
        );
    }

    #[test]
    fn the_real_rodata_contains_the_messages_the_sample_declares() {
        let rodata = testdata::rodata_region();
        // .rodata is linked immediately after .text in the fixture's layout.
        let base = testdata::CODE_BASE + testdata::code_region().len() as u32;
        let f = find(&rodata, base, DEFAULT_MIN);
        for want in [
            "battery low",
            "panel busy timeout",
            "update rejected: bad checksum",
        ] {
            assert!(
                f.iter().any(|x| x.text == want),
                "{want:?} not among {:?}",
                f.iter().map(|x| &x.text).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn the_string_table_address_is_referenced_from_the_code_that_indexes_it() {
        // `message()` materialises the address of `messages[]` and indexes
        // it. That is the reference this pass exists to find, and it is a
        // six-byte `mov` of a 32-bit constant, so it exercises the hardest
        // immediate reconstruction in the ISA.
        let code = testdata::code_region();
        let rodata = testdata::rodata_region();
        let rodata_base = testdata::CODE_BASE + code.len() as u32;

        // Candidate targets: every four-byte-aligned address in .rodata. The
        // table of pointers is in there somewhere and we do not want the test
        // to depend on where.
        let addrs: Vec<u32> = (0..rodata.len())
            .step_by(4)
            .map(|o| rodata_base + o as u32)
            .collect();
        let refs = references_to(&code, testdata::CODE_BASE, &addrs);
        assert!(
            !refs.is_empty(),
            "no instruction in the fixture references .rodata at {rodata_base:#010x}"
        );
        for r in &refs {
            assert!(
                r.to >= rodata_base && (r.to as usize) < rodata_base as usize + rodata.len(),
                "{r:?} is not in .rodata"
            );
            assert!(r.text.contains("mov") || r.text.contains('#'), "{r:?}");
        }
    }

    #[test]
    fn with_references_keeps_strings_that_nothing_points_at() {
        let found = find(b"orphan string\0", 0x9000_0000, DEFAULT_MIN);
        let paired = with_references(&found, &testdata::code_region(), testdata::CODE_BASE);
        assert_eq!(paired.len(), found.len());
        assert!(paired[0].1.is_empty());
    }
}
