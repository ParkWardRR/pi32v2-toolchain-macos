// SPDX-License-Identifier: BlueOak-1.0.0
//! An image, and the map of what is in it.
//!
//! The map is made in two passes, and the second one is the reason the first
//! is allowed to be crude. Pass one classifies fixed windows, which is fast
//! and wrong at every boundary: a window straddling the end of the code and
//! the start of the string table is neither. Pass two coalesces runs of
//! like-classified windows into regions, **re-measures each coalesced region
//! whole**, and reports that measurement. So the scores a region map prints
//! are scores of the region, not an average of window scores — which matters
//! most for the statistic that is a ratio ([`crate::class::Scores::
//! boundary_lift`]), where averaging windows would be meaningless.
//!
//! Boundaries land on window granularity and no finer. Refining them would
//! mean a search per boundary, and the honest answer is that a map is for
//! deciding where to point `pi32fw funcs`, which then finds the real extent
//! of the code by following its control flow. A map that claimed byte-exact
//! region edges would be claiming more than the method supports.

use crate::class::{self, Class, Scores};

/// A loaded image: the bytes, and the address the first byte has.
#[derive(Debug, Clone)]
pub struct Image {
    pub bytes: Vec<u8>,
    /// The address of byte 0. Zero for a flash dump read from offset 0, and
    /// whatever the container says for a region lifted out of one.
    pub base: u32,
}

/// A run of the image that measured the same way.
#[derive(Debug, Clone)]
pub struct Region {
    /// Offset into the image.
    pub off: usize,
    pub len: usize,
    pub class: Class,
    /// Measured over the whole coalesced region, not averaged over windows.
    pub scores: Scores,
}

impl Region {
    /// The address this region starts at, given the image it came from.
    pub fn addr(&self, img: &Image) -> u32 {
        img.base.wrapping_add(self.off as u32)
    }
    pub fn end(&self) -> usize {
        self.off + self.len
    }
}

/// The window size a map uses when none is given.
///
/// 1 KiB: small enough that a 1 KiB function shows up as its own region, and
/// large enough that the decode statistics in [`crate::class`] have a few
/// hundred instructions to work from. Below about 256 bytes the mnemonic
/// spread and the boundary lift both get noisy.
pub const DEFAULT_WINDOW: usize = 1024;

impl Image {
    pub fn new(bytes: Vec<u8>, base: u32) -> Image {
        Image { bytes, base }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The address of an offset.
    pub fn addr_of(&self, off: usize) -> u32 {
        self.base.wrapping_add(off as u32)
    }

    /// The offset of an address, or `None` if it is outside the image.
    pub fn off_of(&self, addr: u32) -> Option<usize> {
        let off = addr.wrapping_sub(self.base) as usize;
        (off < self.bytes.len()).then_some(off)
    }

    /// Bytes of a region.
    pub fn slice(&self, off: usize, len: usize) -> &[u8] {
        let end = (off + len).min(self.bytes.len());
        &self.bytes[off.min(self.bytes.len())..end]
    }

    /// Classify `window`-sized windows and coalesce the runs.
    pub fn map(&self, window: usize) -> Vec<Region> {
        let window = window.max(2);
        if self.bytes.is_empty() {
            return Vec::new();
        }
        // Pass one: a class per window.
        let mut classes: Vec<Class> = Vec::with_capacity(self.bytes.len().div_ceil(window));
        let mut off = 0;
        while off < self.bytes.len() {
            let len = window.min(self.bytes.len() - off);
            let (c, _) = class::classify(&self.bytes[off..off + len], self.addr_of(off));
            classes.push(c);
            off += len;
        }
        // Pass two: coalesce, then measure each run as a whole.
        let mut regions = Vec::new();
        let mut i = 0;
        while i < classes.len() {
            let c = classes[i];
            let start = i;
            while i < classes.len() && classes[i] == c {
                i += 1;
            }
            let off = start * window;
            let len = ((i - start) * window).min(self.bytes.len() - off);
            let scores = class::measure(&self.bytes[off..off + len], self.addr_of(off));
            // The re-measurement can disagree with the windows that voted for
            // this run — a long run of code windows measured whole has more
            // control flow to find and usually scores higher, but a run of two
            // short windows can fall back under the threshold. Take the
            // whole-region verdict: it is the better-informed one.
            regions.push(Region {
                off,
                len,
                class: class::class_of(&scores),
                scores,
            });
        }
        coalesce_again(regions, self)
    }

    /// Map with [`DEFAULT_WINDOW`].
    pub fn map_default(&self) -> Vec<Region> {
        self.map(DEFAULT_WINDOW)
    }

    /// A one-character-per-region-chunk strip of the whole image, for a
    /// terminal. Each character covers `self.len() / width` bytes and takes
    /// the class of whichever region covers its midpoint.
    pub fn strip(&self, regions: &[Region], width: usize) -> String {
        if self.bytes.is_empty() || width == 0 {
            return String::new();
        }
        let per = (self.bytes.len() as f64) / (width as f64);
        (0..width)
            .map(|i| {
                let mid = ((i as f64 + 0.5) * per) as usize;
                regions
                    .iter()
                    .find(|r| mid >= r.off && mid < r.end())
                    .map(|r| r.class.glyph())
                    .unwrap_or(' ')
            })
            .collect()
    }

    /// The regions a map called code, largest first — where to point the
    /// recovery pass.
    pub fn code_regions<'a>(&self, regions: &'a [Region]) -> Vec<&'a Region> {
        let mut v: Vec<&Region> = regions.iter().filter(|r| r.class == Class::Code).collect();
        v.sort_by_key(|r| std::cmp::Reverse(r.len));
        v
    }
}

/// Merge neighbouring regions the re-measurement turned into the same class.
///
/// Pass two can produce `code | code` out of `code | data` when the data
/// window was a straddle; without this the map prints two regions where there
/// is one.
fn coalesce_again(regions: Vec<Region>, img: &Image) -> Vec<Region> {
    let mut out: Vec<Region> = Vec::with_capacity(regions.len());
    for r in regions {
        match out.last_mut() {
            Some(prev) if prev.class == r.class && prev.end() == r.off => {
                prev.len += r.len;
                prev.scores = class::measure(
                    &img.bytes[prev.off..prev.off + prev.len],
                    img.addr_of(prev.off),
                );
            }
            _ => out.push(r),
        }
    }
    out
}

/// A summary of an image, for `pi32fw info`.
#[derive(Debug, Clone)]
pub struct Summary {
    pub bytes: usize,
    pub base: u32,
    pub entropy: f64,
    pub regions: usize,
    /// Bytes per class, in the order [`Summary::CLASSES`] gives.
    pub by_class: [usize; 6],
    pub largest_code: Option<(usize, usize)>,
}

impl Summary {
    pub const CLASSES: [Class; 6] = [
        Class::Code,
        Class::Text,
        Class::Data,
        Class::Opaque,
        Class::Zero,
        Class::Erased,
    ];

    pub fn of(img: &Image, regions: &[Region]) -> Summary {
        let mut by_class = [0usize; 6];
        for r in regions {
            let i = Self::CLASSES
                .iter()
                .position(|c| *c == r.class)
                .unwrap_or(0);
            by_class[i] += r.len;
        }
        let largest = img.code_regions(regions).first().map(|r| (r.off, r.len));
        Summary {
            bytes: img.len(),
            base: img.base,
            entropy: class::entropy(&img.bytes),
            regions: regions.len(),
            by_class,
            largest_code: largest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    #[test]
    fn an_empty_image_maps_to_nothing() {
        let img = Image::new(Vec::new(), 0);
        assert!(img.map_default().is_empty());
        assert_eq!(img.strip(&[], 40), "");
    }

    #[test]
    fn offsets_and_addresses_round_trip() {
        let img = Image::new(vec![0; 256], 0x0200_0000);
        assert_eq!(img.addr_of(16), 0x0200_0010);
        assert_eq!(img.off_of(0x0200_0010), Some(16));
        assert_eq!(img.off_of(0x0100_0000), None, "before the base");
        assert_eq!(img.off_of(0x0200_1000), None, "past the end");
    }

    #[test]
    fn the_map_finds_each_planted_region() {
        let (bytes, plan) = testdata::synthetic_image();
        let img = Image::new(bytes, 0);
        let regions = img.map_default();

        // Every planted region of at least two windows should be covered by
        // regions of its own class for most of its length. One window of slop
        // at each edge is expected and documented: boundaries land on window
        // granularity.
        for (off, len, want) in &plan {
            if *len < 2 * DEFAULT_WINDOW {
                continue;
            }
            let inner = (*off + DEFAULT_WINDOW)..(*off + *len - DEFAULT_WINDOW);
            let covered: usize = regions
                .iter()
                .filter(|r| r.class == *want)
                .map(|r| {
                    let s = r.off.max(inner.start);
                    let e = r.end().min(inner.end);
                    e.saturating_sub(s)
                })
                .sum();
            let total = inner.end - inner.start;
            assert!(
                covered * 10 >= total * 8,
                "{want:?} region at {off:#x}+{len:#x}: only {covered}/{total} bytes classified as \
                 {want:?}\nmap: {}",
                describe(&regions)
            );
        }
    }

    #[test]
    fn the_code_region_is_found_and_is_the_right_one() {
        let (bytes, plan) = testdata::synthetic_image();
        let img = Image::new(bytes, 0);
        let regions = img.map_default();
        let code = img.code_regions(&regions);
        assert!(
            !code.is_empty(),
            "no code found\nmap: {}",
            describe(&regions)
        );

        let (planted_off, planted_len, _) = plan
            .iter()
            .find(|(_, _, c)| *c == Class::Code)
            .copied()
            .unwrap();
        let found = code[0];
        // The found region must overlap the planted one, and must not be
        // wildly bigger than it: one window of slop on each side.
        let overlap =
            found.end().min(planted_off + planted_len) as i64 - found.off.max(planted_off) as i64;
        assert!(
            overlap > 0,
            "largest code region {:#x}+{:#x} does not overlap the planted {:#x}+{:#x}",
            found.off,
            found.len,
            planted_off,
            planted_len
        );
        assert!(
            found.len <= planted_len + 2 * DEFAULT_WINDOW,
            "code region {:#x} bytes for a {:#x}-byte plant",
            found.len,
            planted_len
        );
    }

    #[test]
    fn the_strip_is_one_character_per_column() {
        let (bytes, _) = testdata::synthetic_image();
        let img = Image::new(bytes, 0);
        let regions = img.map_default();
        let s = img.strip(&regions, 64);
        assert_eq!(s.chars().count(), 64);
        assert!(s.contains(Class::Erased.glyph()));
    }

    #[test]
    fn a_summary_accounts_for_every_byte() {
        let (bytes, _) = testdata::synthetic_image();
        let img = Image::new(bytes, 0);
        let regions = img.map_default();
        let sum = Summary::of(&img, &regions);
        assert_eq!(sum.by_class.iter().sum::<usize>(), sum.bytes);
    }

    #[test]
    fn regions_tile_the_image_without_gaps_or_overlap() {
        let (bytes, _) = testdata::synthetic_image();
        let img = Image::new(bytes, 0);
        let regions = img.map_default();
        let mut at = 0;
        for r in &regions {
            assert_eq!(r.off, at, "gap or overlap before {:#x}", r.off);
            at = r.end();
        }
        assert_eq!(at, img.len());
    }

    fn describe(regions: &[Region]) -> String {
        regions
            .iter()
            .map(|r| format!("{:#x}+{:#x} {}", r.off, r.len, r.class.name()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
