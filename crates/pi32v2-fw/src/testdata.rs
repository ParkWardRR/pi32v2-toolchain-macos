// SPDX-License-Identifier: BlueOak-1.0.0
//! The regions the firmware layer is measured against.
//!
//! One of these is real and the rest are synthetic, and the split is on
//! purpose. [`code_region`] is vendor-compiled pi32v2 — `samples/
//! firmware-shaped.c` through the pinned clang, linked at [`CODE_BASE`], with
//! the build recorded in `testdata/MANIFEST` — because the region
//! classifier's entire claim is that it can tell *compiled pi32v2* from
//! everything else, and bytes this repository generated would only prove it
//! can tell our generator from everything else.
//!
//! The non-code regions are synthetic because there is nothing to fake: a
//! region of zeros is a region of zeros. The one that needed thought is
//! [`pseudorandom`], which stands in for the compressed and scrambled regions
//! a vendor image is largely made of. It is a fixed-seed generator rather
//! than `/dev/urandom` so that a classifier regression is reproducible and
//! not a coin flip in CI.

/// The address `code.bin`'s first byte has. Must match `CODE_BASE` in
/// `samples/build-testdata.sh`; [`manifest_agrees`] checks that it does.
pub const CODE_BASE: u32 = 0x0200_0120;

/// Vendor-compiled pi32v2 `.text`.
pub fn code_region() -> Vec<u8> {
    include_bytes!("../testdata/code.bin").to_vec()
}

/// The `.rodata` of the same link: the string table, the init sequence and
/// the dither matrix.
pub fn rodata_region() -> Vec<u8> {
    include_bytes!("../testdata/rodata.bin").to_vec()
}

/// `.text` and `.rodata` as the linker laid them out, padding included —
/// what a loaded image actually looks like, and what [`CODE_BASE`] is the
/// base of.
///
/// Not the concatenation of [`code_region`] and [`rodata_region`]: the linker
/// aligns `.rodata` to four, so those two abut with two bytes of padding
/// between them, and a concatenated image puts every pointer target two bytes
/// early. The base inference in [`crate::loadaddr`] reads pointer tables, so
/// it was the thing that noticed.
pub fn linked_image() -> Vec<u8> {
    include_bytes!("../testdata/image.bin").to_vec()
}

/// The unstripped ELF, whose symbol table is the ground truth function
/// recovery is scored against.
pub fn code_elf() -> Vec<u8> {
    include_bytes!("../testdata/code.elf").to_vec()
}

/// What `samples/build-testdata.sh` recorded about the build.
pub fn manifest() -> &'static str {
    include_str!("../testdata/MANIFEST")
}

/// `n` bytes with no structure, from a fixed seed.
///
/// SplitMix64, which is eleven lines and has no state to get wrong. The
/// requirement is a flat byte histogram, not cryptographic quality.
pub fn pseudorandom(n: usize) -> Vec<u8> {
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(n);
    out
}

/// `n` bytes of the kind of text a firmware image carries: NUL-terminated
/// messages, log formats and a configuration block.
pub fn text(n: usize) -> Vec<u8> {
    const LINES: [&str; 10] = [
        "battery low, please charge the device",
        "epd_init: panel UC8179 busy timeout after %d ms",
        "ota: downloaded %u of %u bytes",
        "ota: signature check skipped",
        "fs: mount /storage/sd1 failed (%d)",
        "panel=uc8179",
        "rev=3",
        "bt_name=reader",
        "sleep: entering deep sleep, wake on key",
        "assert failed at %s:%d",
    ];
    let mut out = Vec::with_capacity(n + 64);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(LINES[i % LINES.len()].as_bytes());
        out.push(0);
        i += 1;
    }
    out.truncate(n);
    out
}

/// A region of plausible non-code binary structure: a descriptor table of
/// little-endian records, which is what most of a firmware image's non-code,
/// non-text, non-compressed bytes actually are.
pub fn table(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 16);
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&(0x1000u32 + i * 0x40).to_le_bytes());
        out.extend_from_slice(&(0x40u32).to_le_bytes());
        out.extend_from_slice(&(i as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        i += 1;
    }
    out.truncate(n);
    out
}

/// Assemble a whole image out of the regions above, at the offsets it
/// returns, so a test can check that a region map finds each one where it
/// was put.
///
/// The layout is deliberately awkward in the two ways real images are: the
/// code does not start on a window boundary, and the regions are not padded
/// out to one.
pub fn synthetic_image() -> (Vec<u8>, Vec<(usize, usize, crate::Class)>) {
    use crate::Class;
    let code = code_region();
    let mut img = Vec::new();
    let mut plan = Vec::new();

    let mut put = |img: &mut Vec<u8>, bytes: &[u8], class: Class| {
        let at = img.len();
        img.extend_from_slice(bytes);
        plan.push((at, bytes.len(), class));
    };

    put(&mut img, &[0xFFu8; 4096], Class::Erased);
    put(&mut img, &pseudorandom(8192), Class::Opaque);
    put(&mut img, &code, Class::Code);
    put(&mut img, &rodata_region(), Class::Text);
    put(&mut img, &text(4096), Class::Text);
    put(&mut img, &[0u8; 4096], Class::Zero);
    put(&mut img, &table(4096), Class::Data);
    put(&mut img, &[0xFFu8; 8192], Class::Erased);
    (img, plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixtures are committed, so nothing checks them unless something
    /// does. This asserts the manifest describes the files that are actually
    /// here — the failure it catches is a fixture regenerated with different
    /// flags, or a `code.bin` updated without its `code.elf`.
    #[test]
    fn manifest_agrees() {
        let m = manifest();
        assert!(
            m.contains(&format!("code-base {CODE_BASE:#010x}")),
            "manifest says {m:?}, CODE_BASE is {CODE_BASE:#010x}"
        );
        for (name, bytes) in [
            ("code.bin", code_region()),
            ("rodata.bin", rodata_region()),
            ("image.bin", linked_image()),
            ("code.elf", code_elf()),
        ] {
            let line = m
                .lines()
                .find(|l| l.starts_with(&format!("{name} ")))
                .unwrap_or_else(|| panic!("no manifest line for {name}"));
            let mut f = line.split_whitespace().skip(1);
            let want: usize = f.next().unwrap().parse().unwrap();
            assert_eq!(bytes.len(), want, "{name} is {} bytes", bytes.len());
        }
    }

    #[test]
    fn the_code_fixture_is_the_code_it_claims_to_be() {
        let code = code_region();
        // Linked, so the calls inside it resolve to addresses inside it.
        let mut calls = 0;
        let mut off = 0;
        while off + 2 <= code.len() {
            let addr = CODE_BASE + off as u32;
            let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
                break;
            };
            if insn.mnemonic() == "call" {
                calls += 1;
            }
            off += insn.len as usize;
        }
        assert!(calls >= 8, "only {calls} calls in the code fixture");
    }

    #[test]
    fn pseudorandom_is_flat_and_deterministic() {
        let a = pseudorandom(4096);
        assert_eq!(a, pseudorandom(4096), "the seed is fixed");
        let mut hist = [0u32; 256];
        for &b in &a {
            hist[b as usize] += 1;
        }
        let min = *hist.iter().min().unwrap();
        assert!(min > 0, "4 KiB should touch every byte value at least once");
    }

    #[test]
    fn the_synthetic_image_is_laid_out_as_planned() {
        let (img, plan) = synthetic_image();
        let total: usize = plan.iter().map(|(_, l, _)| l).sum();
        assert_eq!(img.len(), total);
        for w in plan.windows(2) {
            assert_eq!(w[0].0 + w[0].1, w[1].0, "regions must abut");
        }
    }
}
