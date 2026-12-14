// SPDX-License-Identifier: BlueOak-1.0.0
//! The register-list `build`s, executed by hand.
//!
//! The generated `exec` covers every form's body except one statement:
//! `build <reglist>`. A register list is a *recursive* SLEIGH subtable driven
//! by the `counter` context register — sixteen productions, one per register,
//! each guarded by `counter=N`, reached by a production that increments the
//! counter and reinvokes itself. Flattening that into straight-line code means
//! generating a loop from a recursion whose trip count the decoder already
//! knows, so it is written here as the loop it is, against the spec text.
//!
//! This is the same split [`crate::sub`] uses for the *display* of these
//! lists: the form generates, the list does not. Everything else in those
//! bodies — `mult_addr = sp`, the lone `pushreg(rets)`, `sp = mult_addr`,
//! `return [pc]` — is generated like any other form.
//!
//! # The two macros
//!
//! Every production in every one of these tables is one macro call:
//!
//! ```text
//! macro pushreg(reg) { mult_addr = mult_addr - 4; *mult_addr = reg; }
//! macro popreg(reg)  { reg = *mult_addr; mult_addr = mult_addr + 4; }
//! ```
//!
//! (`pi32v2_ins_loadstore.sinc:12` spells the same two as `putreg`/`getreg`.)
//! So a list is just an order of registers plus which macro to apply, and that
//! is all each function below has to get right.
//!
//! # Where the order comes from
//!
//! A recursive production's p-code order is set by where the `build` of the
//! recursive instance sits relative to the `build` of the current register:
//!
//! ```text
//! { build pshmapregs; build pshmreg; }   recurse first  → highest counter acts first
//! { build popmreg; build popmapregs; }   current first  → lowest counter acts first
//! ```
//!
//! combined with whether the recursion steps the counter up (`next`) or down
//! (`prev`). Those two bits of each table are what the comments below cite.

use crate::exec::{Flow, Machine};

// ───────────────────────── register locations ─────────────────────────
//
// Byte offsets into the register space, from `define register` in
// pi32v2.slaspec:11-26. `registers_are_where_the_spec_puts_them` below checks
// each of these against the generated table, so a change upstream fails a test
// rather than silently moving a push.

/// `r0` — the general-purpose block starts at zero, four bytes apart.
const GPR0: u32 = 0x00;
/// `rets` — fourth of the special-function block at 0x100.
const RETS: u32 = 0x10c;
const SP: u32 = 0x138;
const PC: u32 = 0x13c;
/// `mult_addr` — "Special internal register for dealing with multiple
/// stores/loads" (pi32v2.slaspec:26). Every one of these lists walks it.
const MULT_ADDR: u32 = 0x160;
/// `reti` — the special-function block, whose first four are what
/// `popsrmap` covers.
const SREG0: u32 = 0x100;

#[inline]
const fn gpr(n: u32) -> u32 {
    GPR0 + (n & 0xf) * 4
}

#[inline]
const fn sreg(n: u32) -> u32 {
    SREG0 + (n & 0xf) * 4
}

// ──────────────────────────── the two macros ──────────────────────────

/// `pushreg(reg)` / `putreg(reg)`: pre-decrement, then store.
fn pushreg(m: &mut dyn Machine, reg: u32) {
    let addr = (m.reg_read(MULT_ADDR, 4) as u32).wrapping_sub(4);
    m.reg_write(MULT_ADDR, 4, addr as u64);
    let v = m.reg_read(reg, 4);
    m.mem_write(addr, 4, v);
}

/// `popreg(reg)` / `getreg(reg)`: load, then post-increment.
fn popreg(m: &mut dyn Machine, reg: u32) {
    let addr = m.reg_read(MULT_ADDR, 4) as u32;
    let v = m.mem_read(addr, 4);
    m.reg_write(reg, 4, v);
    m.reg_write(MULT_ADDR, 4, addr.wrapping_add(4) as u64);
}

// ───────────────────────────── the fields ─────────────────────────────

/// `imm1631` — the 16-bit register bitmap, halfword 1. Bit *n* selects r*n*.
#[inline]
fn bitmap(hw: &[u16; 3]) -> u16 {
    hw[1]
}

/// `ins0003` — the boundary register, or the special-register bitmap.
#[inline]
fn ins0003(hw: &[u16; 3]) -> u32 {
    (hw[0] as u32) & 0xf
}

// ──────────────────────────── bitmap lists ────────────────────────────

/// `pshmap` — `pi32v2_ins_stack.sinc:78`.
///
/// `pshmapregs` recurses with `next` and builds the recursive instance
/// *first*, so the highest selected register is pushed first and r0 ends at
/// the lowest address.
pub fn build_pshmap(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let map = bitmap(hw);
    for i in (0..16u32).rev() {
        if map & (1 << i) != 0 {
            pushreg(m, gpr(i));
        }
    }
    None
}

/// `popmap` — `pi32v2_ins_stack.sinc:84`.
///
/// `popmapregs` builds the current register first, so r0 is popped first,
/// from the lowest address. The exact mirror of [`build_pshmap`].
pub fn build_popmap(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let map = bitmap(hw);
    for i in 0..16u32 {
        if map & (1 << i) != 0 {
            popreg(m, gpr(i));
        }
    }
    None
}

/// `popsrmap` — `pi32v2_ins_stack.sinc:91`.
///
/// Four special registers (`reti rete retx rets`) selected by `ins0003`,
/// current-first like `popmap`.
///
/// The instruction that uses this carries the spec's own caveat ("Not sure
/// that it only concerns psr/rets/reti", `pi32v2_ins_stack.sinc:214`), so
/// this is exactly as certain as its source and no more.
pub fn build_popsrmap(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let map = ins0003(hw);
    for i in 0..4u32 {
        if map & (1 << i) != 0 {
            popreg(m, sreg(i));
        }
    }
    None
}

/// `WriteRegs` — `pi32v2_ins_loadstore.sinc:66`.
///
/// `WriteRegsMap` recurses first, like `pshmapregs`, so r15 is stored first
/// and each `putreg` pre-decrements: the block grows *downward* from the base
/// address the form put in `mult_addr`.
#[allow(non_snake_case)]
pub fn build_WriteRegs(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let map = bitmap(hw);
    for i in (0..16u32).rev() {
        if map & (1 << i) != 0 {
            pushreg(m, gpr(i));
        }
    }
    None
}

/// `ReadRegs` — `pi32v2_ins_loadstore.sinc:73`.
///
/// Also recurses first, so r15 is loaded from the base and the address walks
/// *upward*. Note this is not the mirror of [`build_WriteRegs`]: `sw
/// {WriteRegs}` fills downward from the base while `sw {ReadRegs}` reads
/// upward from it, which is what the spec says and is recorded in
/// `docs/UPSTREAM-FINDINGS.md`.
#[allow(non_snake_case)]
pub fn build_ReadRegs(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let map = bitmap(hw);
    for i in (0..16u32).rev() {
        if map & (1 << i) != 0 {
            popreg(m, gpr(i));
        }
    }
    None
}

// ─────────────────────────── boundary lists ───────────────────────────

/// `pushreglist4` — registers rX down to r4, X = `ins0003`.
/// `pi32v2_ins_stack.sinc:120`.
///
/// `pshrl4` recurses with `prev` and builds the current register first, so rX
/// is pushed first and **r4 ends at the lowest address** — the same "low
/// register, low address" layout as `pshmap` and `pushreglist3`.
pub fn build_pushreglist4(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let x = ins0003(hw).max(4);
    for i in (4..=x).rev() {
        pushreg(m, gpr(i));
    }
    None
}

/// `popreglist4` — registers r4 up to rX, X = `ins0003`.
/// `pi32v2_ins_stack.sinc:127`.
///
/// # This one diverges from the specification, deliberately
///
/// `poprl4` is written `{ build rlpopreg; build poprl4; }` with `prev`, which
/// pops **rX first, from the lowest address** — the reverse of what
/// [`build_pushreglist4`] stored. Taken literally, `push {rets, r4-r8}`
/// followed by `pop {pc, r4-r8}` does not restore r4 and r8; it swaps them.
///
/// Every other list in the ISA pairs up: `pshmap`/`popmap` both put r0 at the
/// lowest address, and `pushreglist3`/`popreglist3` both put the lowest
/// register at the lowest address. `poprl4` is the only one that does not,
/// and these two instructions are a compiler's function prologue and epilogue
/// — code that cannot work unless they mirror.
///
/// So this pops ascending, r4 first, mirroring the push. The divergence is
/// filed upstream as finding 12a (`docs/UPSTREAM-FINDINGS.md`) and pinned by
/// `push_then_pop_restores_every_register` below. Finding 12b is the other
/// half: row `0x43_` pops `rets` from the low end as well, and that one is
/// repaired in `pi32v2-emu`'s `semext::stack_list` because it is in the row
/// rather than in the list.
pub fn build_popreglist4(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let x = ins0003(hw).max(4);
    for i in 4..=x {
        popreg(m, gpr(i));
    }
    None
}

/// `pushreglist3` — registers r3 down to rX, X = `ins0003` (X ≤ 3).
/// `pi32v2_ins_stack.sinc:136`.
///
/// `pshrl3` recurses with `next` and builds the recursion first, so r3 is
/// pushed first and rX ends lowest.
pub fn build_pushreglist3(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let x = ins0003(hw).min(3);
    for i in (x..=3).rev() {
        pushreg(m, gpr(i));
    }
    None
}

/// `popreglist3` — registers rX up to r3. `pi32v2_ins_stack.sinc:142`.
///
/// `poprl3` builds the current register first, so rX is popped first, from
/// the lowest address. The exact mirror of [`build_pushreglist3`].
pub fn build_popreglist3(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let x = ins0003(hw).min(3);
    for i in x..=3 {
        popreg(m, gpr(i));
    }
    None
}

// ──────────────────────── the two helper tables ───────────────────────
//
// These are not register lists but whole bodies, because the spec writes them
// as subtables with their own `mult_addr = sp` / `sp = mult_addr` framing.

/// `pshretsregs` — `{rets, pushreglist4}`. `pi32v2_ins_stack.sinc:150`.
///
/// ```text
/// mult_addr = sp;
/// pushreg(rets);
/// build pushreglist4;
/// sp = mult_addr;
/// ```
///
/// `rets` goes first, so it ends at the highest address of the frame.
pub fn build_pshretsregs(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let sp = m.reg_read(SP, 4);
    m.reg_write(MULT_ADDR, 4, sp);
    pushreg(m, RETS);
    build_pushreglist4(hw, m);
    let end = m.reg_read(MULT_ADDR, 4);
    m.reg_write(SP, 4, end);
    None
}

/// `poppcregs` — `{pc, popreglist4}`. `pi32v2_ins_stack.sinc:160`.
///
/// ```text
/// mult_addr = sp;
/// build popreglist4;
/// popreg(pc);
/// sp = mult_addr;
/// return [pc];
/// ```
///
/// The `return [pc]` is why these functions return an `Option<Flow>` at all:
/// a built subtable can end the instruction, and the caller has to be told.
pub fn build_poppcregs(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let sp = m.reg_read(SP, 4);
    m.reg_write(MULT_ADDR, 4, sp);
    build_popreglist4(hw, m);
    popreg(m, PC);
    let end = m.reg_read(MULT_ADDR, 4);
    m.reg_write(SP, 4, end);
    Some(Flow::Return(m.reg_read(PC, 4) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A machine just big enough to watch a register list move.
    #[derive(Default)]
    struct Mem {
        regs: BTreeMap<u32, u64>,
        ram: BTreeMap<u32, u8>,
    }

    impl Machine for Mem {
        fn reg_read(&mut self, off: u32, _size: u8) -> u64 {
            self.regs.get(&off).copied().unwrap_or(0)
        }
        fn reg_write(&mut self, off: u32, _size: u8, value: u64) {
            self.regs.insert(off, value);
        }
        fn mem_read(&mut self, addr: u32, size: u8) -> u64 {
            let mut v = 0u64;
            for i in 0..size as u32 {
                v |= (self.ram.get(&(addr + i)).copied().unwrap_or(0) as u64) << (i * 8);
            }
            v
        }
        fn mem_write(&mut self, addr: u32, size: u8, value: u64) {
            for i in 0..size as u32 {
                self.ram.insert(addr + i, (value >> (i * 8)) as u8);
            }
        }
        fn userop(&mut self, _name: &'static str, _args: &[u64]) {}
        fn delay_slot(&mut self, _n: u32) {
            unreachable!("no register-list form has a delay slot")
        }
    }

    impl Mem {
        fn with_regs(vals: &[(u32, u64)]) -> Self {
            let mut m = Self::default();
            for (o, v) in vals {
                m.regs.insert(*o, *v);
            }
            m
        }
    }

    #[test]
    fn registers_are_where_the_spec_puts_them() {
        let find = |n: &str| {
            crate::REGISTERS
                .iter()
                .find(|(name, _, _)| *name == n)
                .map(|(_, off, _)| *off)
                .unwrap_or_else(|| panic!("{n} is not in the generated register table"))
        };
        assert_eq!(find("r0"), GPR0);
        assert_eq!(find("r15"), gpr(15));
        assert_eq!(find("rets"), RETS);
        assert_eq!(find("sp"), SP);
        assert_eq!(find("pc"), PC);
        assert_eq!(find("mult_addr"), MULT_ADDR);
        assert_eq!(find("reti"), SREG0);
        assert_eq!(find("rets"), sreg(3));
    }

    #[test]
    fn a_pushed_bitmap_puts_the_lowest_register_at_the_lowest_address() {
        // push {r0, r2, r5}
        let mut m = Mem::with_regs(&[
            (MULT_ADDR, 0x1000),
            (gpr(0), 0xaaaa_aaaa),
            (gpr(2), 0xbbbb_bbbb),
            (gpr(5), 0xcccc_cccc),
        ]);
        let hw = [0u16, 0b0010_0101, 0];
        assert_eq!(build_pshmap(&hw, &mut m), None);
        // Three words, so mult_addr fell by twelve.
        assert_eq!(m.reg_read(MULT_ADDR, 4), 0x0ff4);
        assert_eq!(m.mem_read(0x0ff4, 4), 0xaaaa_aaaa, "r0 lowest");
        assert_eq!(m.mem_read(0x0ff8, 4), 0xbbbb_bbbb, "then r2");
        assert_eq!(m.mem_read(0x0ffc, 4), 0xcccc_cccc, "then r5");
    }

    #[test]
    fn a_bitmap_round_trips_through_push_and_pop() {
        let map = 0b1001_0110_0011_0101u16;
        let mut m = Mem::with_regs(&[(MULT_ADDR, 0x2000)]);
        for i in 0..16u32 {
            m.reg_write(gpr(i), 4, 0x1000_0000 + i as u64);
        }
        let hw = [0u16, map, 0];
        build_pshmap(&hw, &mut m);
        let after_push = m.reg_read(MULT_ADDR, 4);
        for i in 0..16u32 {
            m.reg_write(gpr(i), 4, 0);
        }
        m.reg_write(MULT_ADDR, 4, after_push);
        build_popmap(&hw, &mut m);
        assert_eq!(m.reg_read(MULT_ADDR, 4), 0x2000, "the stack is balanced");
        for i in 0..16u32 {
            let want = if map & (1 << i) != 0 {
                0x1000_0000 + i as u64
            } else {
                0
            };
            assert_eq!(m.reg_read(gpr(i), 4), want, "r{i}");
        }
    }

    /// The property [`build_popreglist4`] diverges from the spec to hold.
    ///
    /// A compiler emits `push {rets, r4-rX}` in a prologue and `pop {pc,
    /// r4-rX}` in the matching epilogue. If these two do not mirror, every
    /// non-leaf function returns with its callee-saved registers permuted.
    #[test]
    fn push_then_pop_restores_every_register() {
        for x in 4..=15u32 {
            let hw = [x as u16, 0, 0];
            let mut m = Mem::with_regs(&[(SP, 0x8000), (RETS, 0xdead_beef)]);
            for i in 4..=x {
                m.reg_write(gpr(i), 4, 0x2000_0000 + i as u64);
            }

            build_pshretsregs(&hw, &mut m);
            let frame = m.reg_read(SP, 4);
            // rets plus (x - 3) general registers.
            assert_eq!(frame, 0x8000 - 4 * (x as u64 - 3 + 1), "frame size, x={x}");

            for i in 4..=x {
                m.reg_write(gpr(i), 4, 0);
            }
            // The epilogue's `pop {pc, r4-rX}` reads the frame the prologue
            // wrote; rets was pushed last-highest, and the pop takes it as pc.
            let flow = build_poppcregs(&hw, &mut m);
            assert_eq!(flow, Some(Flow::Return(0xdead_beef)), "x={x}");
            assert_eq!(m.reg_read(SP, 4), 0x8000, "the stack is balanced, x={x}");
            for i in 4..=x {
                assert_eq!(m.reg_read(gpr(i), 4), 0x2000_0000 + i as u64, "r{i}, x={x}");
            }
        }
    }

    #[test]
    fn the_three_boundary_lists_round_trip_too() {
        for x in 0..=3u32 {
            let hw = [x as u16, 0, 0];
            let mut m = Mem::with_regs(&[(MULT_ADDR, 0x4000)]);
            for i in x..=3 {
                m.reg_write(gpr(i), 4, 0x3000_0000 + i as u64);
            }
            build_pushreglist3(&hw, &mut m);
            let after = m.reg_read(MULT_ADDR, 4);
            assert_eq!(after, 0x4000 - 4 * (4 - x as u64));
            for i in x..=3 {
                m.reg_write(gpr(i), 4, 0);
            }
            build_popreglist3(&hw, &mut m);
            assert_eq!(m.reg_read(MULT_ADDR, 4), 0x4000, "balanced, x={x}");
            for i in x..=3 {
                assert_eq!(m.reg_read(gpr(i), 4), 0x3000_0000 + i as u64, "r{i}");
            }
        }
    }

    #[test]
    fn a_special_register_bitmap_pops_ascending() {
        // pop {reti, rets} — bits 0 and 3 of ins0003.
        let mut m = Mem::with_regs(&[(MULT_ADDR, 0x6000)]);
        m.mem_write(0x6000, 4, 0x1111_1111);
        m.mem_write(0x6004, 4, 0x2222_2222);
        let hw = [0b1001u16, 0, 0];
        build_popsrmap(&hw, &mut m);
        assert_eq!(m.reg_read(sreg(0), 4), 0x1111_1111, "reti from the lowest");
        assert_eq!(m.reg_read(sreg(3), 4), 0x2222_2222, "then rets");
        assert_eq!(m.reg_read(MULT_ADDR, 4), 0x6008);
    }

    #[test]
    fn an_empty_bitmap_moves_nothing() {
        let mut m = Mem::with_regs(&[(MULT_ADDR, 0x1000)]);
        let hw = [0u16; 3];
        build_pshmap(&hw, &mut m);
        build_popmap(&hw, &mut m);
        build_popsrmap(&hw, &mut m);
        assert_eq!(m.reg_read(MULT_ADDR, 4), 0x1000);
        assert!(m.ram.is_empty());
    }

    #[test]
    fn a_boundary_of_zero_on_a_list4_still_moves_r4() {
        // `ins0003 >= 4` is a decode constraint on the forms that use
        // pushreglist4, but the subtable itself is reached with whatever the
        // counter holds; r4 is the floor either way.
        let hw = [0u16; 3];
        let mut m = Mem::with_regs(&[(MULT_ADDR, 0x1000), (gpr(4), 0x44)]);
        build_pushreglist4(&hw, &mut m);
        assert_eq!(m.reg_read(MULT_ADDR, 4), 0x0ffc);
        assert_eq!(m.mem_read(0x0ffc, 4), 0x44);
    }
}
