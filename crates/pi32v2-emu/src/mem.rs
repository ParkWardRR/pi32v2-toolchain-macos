// SPDX-License-Identifier: BlueOak-1.0.0
//! A sparse 32-bit address space.
//!
//! Paged rather than flat because pi32v2 firmware puts code at one end of the
//! space and peripherals at the other, and a flat array would be four
//! gigabytes to hold a few kilobytes of it.
//!
//! Unmapped access is an error rather than a silent zero. An emulator that
//! invents zeroes for unmapped reads will run a program with a wild pointer
//! all the way to a plausible wrong answer.

use std::collections::BTreeMap;

pub const PAGE_BITS: u32 = 12;
pub const PAGE_SIZE: usize = 1 << PAGE_BITS;

/// What went wrong with an access, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub addr: u32,
    pub size: u8,
    pub write: bool,
    pub kind: FaultKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// No page is mapped at this address.
    Unmapped,
    /// The page is mapped read-only and this was a write.
    ReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prot {
    Read,
    ReadWrite,
}

struct Page {
    bytes: Box<[u8; PAGE_SIZE]>,
    prot: Prot,
}

/// The address space.
#[derive(Default)]
pub struct Memory {
    pages: BTreeMap<u32, Page>,
    /// When set, an unmapped access maps a zeroed read-write page instead of
    /// faulting. Off by default; useful for a scratch run where the program's
    /// own memory map is not known.
    pub grow_on_fault: bool,
    /// The first fault since it was last taken. Access goes through a trait
    /// whose methods cannot fail, so a fault is recorded here and collected by
    /// the step loop.
    fault: Option<Fault>,
}

impl Memory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Map `len` bytes at `addr`, rounded out to whole pages, and copy `data`
    /// in at `addr`. Existing pages in the range keep their contents outside
    /// the copied bytes.
    pub fn map(&mut self, addr: u32, len: u32, prot: Prot) {
        let first = addr >> PAGE_BITS;
        let last = addr.saturating_add(len.saturating_sub(1)) >> PAGE_BITS;
        for p in first..=last {
            self.pages.entry(p).or_insert_with(|| Page {
                bytes: Box::new([0u8; PAGE_SIZE]),
                prot,
            });
        }
    }

    /// Map and fill in one step — how a loaded image arrives.
    pub fn load(&mut self, addr: u32, data: &[u8], prot: Prot) {
        self.map(addr, data.len().max(1) as u32, prot);
        for (i, b) in data.iter().enumerate() {
            let a = addr.wrapping_add(i as u32);
            if let Some(p) = self.pages.get_mut(&(a >> PAGE_BITS)) {
                p.bytes[(a as usize) & (PAGE_SIZE - 1)] = *b;
            }
        }
        // Loading sets the protection of every page it touched, so a text
        // segment mapped read-only stays read-only even if a previous `map`
        // created the page read-write.
        let first = addr >> PAGE_BITS;
        let last = addr.wrapping_add(data.len().max(1) as u32 - 1) >> PAGE_BITS;
        for p in first..=last {
            if let Some(page) = self.pages.get_mut(&p) {
                page.prot = prot;
            }
        }
    }

    pub fn is_mapped(&self, addr: u32) -> bool {
        self.pages.contains_key(&(addr >> PAGE_BITS))
    }

    /// Total mapped bytes, for a status line.
    pub fn mapped_bytes(&self) -> usize {
        self.pages.len() * PAGE_SIZE
    }

    pub fn take_fault(&mut self) -> Option<Fault> {
        self.fault.take()
    }

    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    fn page_for(&mut self, addr: u32, write: bool) -> Option<&mut Page> {
        let idx = addr >> PAGE_BITS;
        if !self.pages.contains_key(&idx) {
            if !self.grow_on_fault {
                return None;
            }
            self.pages.insert(
                idx,
                Page {
                    bytes: Box::new([0u8; PAGE_SIZE]),
                    prot: Prot::ReadWrite,
                },
            );
        }
        let p = self.pages.get_mut(&idx)?;
        if write && p.prot == Prot::Read {
            return None;
        }
        Some(p)
    }

    /// Read one byte, or record a fault and yield zero.
    pub fn read_u8(&mut self, addr: u32) -> u8 {
        match self.page_for(addr, false) {
            Some(p) => p.bytes[(addr as usize) & (PAGE_SIZE - 1)],
            None => {
                self.record(addr, 1, false);
                0
            }
        }
    }

    pub fn write_u8(&mut self, addr: u32, v: u8) {
        let ro = self.is_mapped(addr) && !self.writable(addr);
        match self.page_for(addr, true) {
            Some(p) => p.bytes[(addr as usize) & (PAGE_SIZE - 1)] = v,
            None => {
                let kind = if ro {
                    FaultKind::ReadOnly
                } else {
                    FaultKind::Unmapped
                };
                self.record_kind(addr, 1, true, kind);
            }
        }
    }

    fn writable(&self, addr: u32) -> bool {
        self.pages
            .get(&(addr >> PAGE_BITS))
            .is_some_and(|p| p.prot == Prot::ReadWrite)
    }

    /// Little-endian load of `size` bytes. pi32v2 is little-endian in both
    /// its instruction stream and its data.
    pub fn read(&mut self, addr: u32, size: u8) -> u64 {
        let mut v = 0u64;
        for i in 0..size as u32 {
            v |= (self.read_u8(addr.wrapping_add(i)) as u64) << (i * 8);
        }
        v
    }

    pub fn write(&mut self, addr: u32, size: u8, value: u64) {
        for i in 0..size as u32 {
            self.write_u8(addr.wrapping_add(i), (value >> (i * 8)) as u8);
        }
    }

    /// A contiguous read that does not fault, for fetching an instruction near
    /// the end of a mapped region: short reads are normal there.
    pub fn read_bytes(&mut self, addr: u32, out: &mut [u8]) -> usize {
        let mut n = 0;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = addr.wrapping_add(i as u32);
            if !self.is_mapped(a) {
                break;
            }
            *slot = self.read_u8(a);
            n += 1;
        }
        n
    }

    fn record(&mut self, addr: u32, size: u8, write: bool) {
        self.record_kind(addr, size, write, FaultKind::Unmapped);
    }

    fn record_kind(&mut self, addr: u32, size: u8, write: bool, kind: FaultKind) {
        if self.fault.is_none() {
            self.fault = Some(Fault {
                addr,
                size,
                write,
                kind,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unmapped_read_faults_instead_of_returning_zero() {
        let mut m = Memory::new();
        assert_eq!(m.read(0x1234, 4), 0);
        let f = m.take_fault().expect("a fault was recorded");
        assert_eq!(f.addr, 0x1234);
        assert!(!f.write);
        assert_eq!(f.kind, FaultKind::Unmapped);
        assert!(m.fault().is_none(), "taking the fault clears it");
    }

    #[test]
    fn a_word_round_trips_little_endian() {
        let mut m = Memory::new();
        m.map(0x2000, 4, Prot::ReadWrite);
        m.write(0x2000, 4, 0xdead_beef);
        assert_eq!(m.read(0x2000, 4), 0xdead_beef);
        assert_eq!(m.read_u8(0x2000), 0xef, "low byte at the low address");
        assert_eq!(m.read_u8(0x2003), 0xde);
        assert!(m.fault().is_none());
    }

    #[test]
    fn an_access_spanning_two_pages_works() {
        let mut m = Memory::new();
        m.map(0x0000, 2 * PAGE_SIZE as u32, Prot::ReadWrite);
        let addr = PAGE_SIZE as u32 - 2;
        m.write(addr, 4, 0x1122_3344);
        assert_eq!(m.read(addr, 4), 0x1122_3344);
    }

    #[test]
    fn a_write_to_a_read_only_page_faults() {
        let mut m = Memory::new();
        m.load(0x3000, &[1, 2, 3, 4], Prot::Read);
        assert_eq!(m.read(0x3000, 4), 0x0403_0201);
        m.write(0x3000, 1, 0xff);
        let f = m.take_fault().expect("a fault was recorded");
        assert_eq!(f.kind, FaultKind::ReadOnly);
        assert!(f.write);
        assert_eq!(m.read_u8(0x3000), 1, "and the byte did not change");
    }

    #[test]
    fn growing_on_fault_maps_rather_than_faulting() {
        let mut m = Memory::new();
        m.grow_on_fault = true;
        m.write(0x9999, 4, 7);
        assert_eq!(m.read(0x9999, 4), 7);
        assert!(m.fault().is_none());
    }

    #[test]
    fn a_short_fetch_reports_how_much_it_got() {
        let mut m = Memory::new();
        m.load(0x1000, &[0xaa; 4], Prot::Read);
        let mut buf = [0u8; 6];
        // Four bytes mapped by `load`, but `map` rounds to a whole page, so
        // the rest of the page reads as zero rather than stopping short.
        assert_eq!(m.read_bytes(0x1000, &mut buf), 6);
        assert_eq!(&buf[..4], &[0xaa; 4]);
        // Two bytes before the end of that page, there is nothing after it.
        let end = 0x1000 + PAGE_SIZE as u32 - 2;
        assert_eq!(m.read_bytes(end, &mut buf), 2);
        // And before the page there is nothing at all.
        assert_eq!(m.read_bytes(0x0ffe, &mut buf), 0);
    }
}
