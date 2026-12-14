// SPDX-License-Identifier: BlueOak-1.0.0
//! The register space.
//!
//! Registers are a byte-addressed space, not a list of named slots, because
//! that is how `define register` declares them and because the overlaps are
//! real: `r0_r1` is eight bytes at the same offset as the four-byte `r0`, and
//! the spec's double-word load writes the pair and expects the halves to
//! follow. Modelling the space makes every such pair work for nothing; a
//! `struct Regs { r0: u32, … }` would need a special case per pair.

use pi32v2_isa::REGISTERS;

/// Big enough for the whole space: `contextreg` is eight bytes at 0x300.
pub const SPACE: usize = 0x400;

// Offsets used by the stepper itself. Checked against the generated table by
// `offsets_match_the_specification`.
pub const R0: u32 = 0x000;
pub const SP: u32 = 0x138;
pub const PC: u32 = 0x13c;
pub const RETS: u32 = 0x10c;
/// `psr` — the processor status register. Bit 1 is the carry: `clc` and
/// `stc` are the only forms in the specification that touch it, and they
/// write `psr[1,1]`. Nothing in the specification *produces* it; see
/// [`crate::Emu::carry`].
pub const PSR: u32 = 0x114;
pub const MULT_ADDR: u32 = 0x160;
/// `cres` — "Register used to store any if...then...else condition result"
/// (pi32v2.slaspec:26). The conditional-block instructions set it and the
/// *hardware*, not the p-code, uses it to decide which branch runs.
pub const CRES: u32 = 0x164;
pub const REP_COUNT: u32 = 0x168;

#[derive(Clone)]
pub struct Regs {
    bytes: [u8; SPACE],
}

impl Default for Regs {
    fn default() -> Self {
        Self {
            bytes: [0u8; SPACE],
        }
    }
}

impl Regs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read `size` bytes little-endian. An out-of-range offset reads zero;
    /// the generated code cannot produce one, since every offset it emits came
    /// from `define register`.
    pub fn read(&self, off: u32, size: u8) -> u64 {
        let mut v = 0u64;
        for i in 0..size as usize {
            let idx = off as usize + i;
            if idx >= SPACE {
                break;
            }
            v |= (self.bytes[idx] as u64) << (i * 8);
        }
        v
    }

    pub fn write(&mut self, off: u32, size: u8, value: u64) {
        for i in 0..size as usize {
            let idx = off as usize + i;
            if idx >= SPACE {
                break;
            }
            self.bytes[idx] = (value >> (i * 8)) as u8;
        }
    }

    pub fn gpr(&self, n: u32) -> u32 {
        self.read(R0 + (n & 0xf) * 4, 4) as u32
    }

    pub fn set_gpr(&mut self, n: u32, v: u32) {
        self.write(R0 + (n & 0xf) * 4, 4, v as u64);
    }

    pub fn pc(&self) -> u32 {
        self.read(PC, 4) as u32
    }

    pub fn set_pc(&mut self, v: u32) {
        self.write(PC, 4, v as u64);
    }

    pub fn sp(&self) -> u32 {
        self.read(SP, 4) as u32
    }

    pub fn set_sp(&mut self, v: u32) {
        self.write(SP, 4, v as u64);
    }

    /// Look a register up by the name the specification gives it.
    pub fn by_name(&self, name: &str) -> Option<u64> {
        let (_, off, size) = REGISTERS.iter().find(|(n, _, _)| *n == name)?;
        Some(self.read(*off, *size))
    }

    pub fn set_by_name(&mut self, name: &str, v: u64) -> bool {
        match REGISTERS.iter().find(|(n, _, _)| *n == name) {
            Some((_, off, size)) => {
                self.write(*off, *size, v);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_match_the_specification() {
        let find = |n: &str| {
            REGISTERS
                .iter()
                .find(|(name, _, _)| *name == n)
                .map(|(_, off, _)| *off)
                .unwrap_or_else(|| panic!("{n} is not a declared register"))
        };
        assert_eq!(find("r0"), R0);
        assert_eq!(find("sp"), SP);
        assert_eq!(find("pc"), PC);
        assert_eq!(find("rets"), RETS);
        assert_eq!(find("psr"), PSR);
        assert_eq!(find("mult_addr"), MULT_ADDR);
        assert_eq!(find("cres"), CRES);
        assert_eq!(find("rep_count"), REP_COUNT);
    }

    #[test]
    fn every_declared_register_fits_in_the_space() {
        for (name, off, size) in REGISTERS {
            assert!(
                (*off as usize + *size as usize) <= SPACE,
                "{name} at {off:#x}+{size} runs past the modelled space"
            );
        }
    }

    #[test]
    fn a_pair_is_the_two_halves_it_overlaps() {
        let mut r = Regs::new();
        r.set_gpr(0, 0x1111_2222);
        r.set_gpr(1, 0x3333_4444);
        // `r0_r1` is eight bytes at r0's offset; r0 is the low half because
        // the register space is little-endian like everything else here.
        assert_eq!(r.by_name("r0_r1"), Some(0x3333_4444_1111_2222));

        r.set_by_name("r2_r3", 0xaaaa_bbbb_cccc_dddd);
        assert_eq!(r.gpr(2), 0xcccc_dddd);
        assert_eq!(r.gpr(3), 0xaaaa_bbbb);
    }

    #[test]
    fn a_register_number_wraps_into_the_sixteen() {
        let mut r = Regs::new();
        r.set_gpr(0, 7);
        assert_eq!(r.gpr(16), 7, "r16 is r0");
    }
}
