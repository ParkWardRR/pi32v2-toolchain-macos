// SPDX-License-Identifier: BlueOak-1.0.0

//! The runtime the generated semantics call into.
//!
//! The `exec` function in `decode_tables.rs` is generated from the
//! specification's p-code, one arm per form, the same way `render` is
//! generated from its display sections. Everything the generated code needs at
//! run time is here, and it is deliberately thin: a trait for the machine's
//! storage and a few helpers for the arithmetic p-code defines differently
//! from Rust.
//!
//! # Values carry a size
//!
//! A p-code value is a bit pattern of a known width, not an integer. Every
//! value here is held zero-extended in a `u64` alongside that width in bytes,
//! which is what makes the two extension operators behave: `zext` is then
//! nothing at all, and `sext` is an explicit widening from the source's width.
//! Collapsing the two into "just use i64" is how a byte load of `0xff` becomes
//! `-1` in a comparison that the hardware would have read as `255`.
//!
//! # Signedness is in the operator
//!
//! SLEIGH spells the signed comparisons and the arithmetic shift `s<`, `s>=`,
//! `s>>` and so on. The unsigned spellings are unsigned on any width. So the
//! helpers below take the operand width and sign-extend only where the
//! operator says to.

/// Where the machine keeps things, and what it does with the operations the
/// specification declares but does not define.
///
/// Registers are addressed by byte offset into a register space rather than by
/// name, because that is how the specification declares them and it is
/// load-bearing: `r0_r1` is eight bytes at the same offset as the four-byte
/// `r0`, so writing the pair and reading a half agree without either knowing
/// about the other.
pub trait Machine {
    fn reg_read(&mut self, off: u32, size: u8) -> u64;
    fn reg_write(&mut self, off: u32, size: u8, value: u64);
    /// A load. `size` is 1, 2, 4 or 8.
    fn mem_read(&mut self, addr: u32, size: u8) -> u64;
    fn mem_write(&mut self, addr: u32, size: u8, value: u64);
    /// One of the specification's 21 `define pcodeop` userops. `define
    /// pcodeop` states only that a name exists, so there is nothing to
    /// execute; the call is passed on by name so an implementation can trap,
    /// log or ignore it as a deliberate choice.
    fn userop(&mut self, name: &'static str, args: &[u64]);

    /// The value of a `packedimm12` or `notpackedimm12` operand, where the
    /// specification and the vendor toolchain disagree.
    ///
    /// Two of that subtable's sixteen selector values are wrong in the
    /// specification: selector 1 carries selector 2's value and selector 2 has
    /// no production at all (see [`crate::sub::packedimm12_vendor_value`]).
    /// Those two selectors reach roughly a quarter of every `and`, `or`,
    /// `xor`, `add`, `sub`, `mul`, `if` and `ifs` form that takes a packed
    /// immediate, so an emulator that uses the specification's value computes
    /// the wrong answer on real compiled code.
    ///
    /// Both readings are computed and handed over, so the choice belongs to
    /// the machine and is visible at every call site in the generated source.
    /// The default is the specification's, because that is this crate's
    /// contract; `pi32v2-emu` overrides it unless asked to be faithful.
    fn packed_imm(&mut self, spec: u64, vendor: u64) -> u64 {
        let _ = vendor;
        spec
    }

    /// `delayslot(n)` — run what follows this instruction *before* the rest of
    /// this instruction's body.
    ///
    /// The parallel forms are written
    ///
    /// ```text
    /// { delayslot(1); regAl = regBl - regCxl; }
    /// ```
    ///
    /// with the spec's own comment "next instruction is executed first". So
    /// the delay slot is not a transfer that ends the instruction — the
    /// statements after it still run, and they must run *after* the slot. That
    /// makes this a re-entrant call into the machine rather than something the
    /// generated code can return, which is why it is on the trait.
    ///
    /// Every generated call passes `1`. The repeat forms also write
    /// `delayslot(nwords)` with a byte count, but a repeat block is a
    /// hardware loop rather than a delay slot and `pi32v2-emu` implements
    /// those in its stepper; see its `step` documentation.
    fn delay_slot(&mut self, n: u32);
}

/// What an instruction did to the program counter.
///
/// `Next` means it fell through; everything else is an explicit transfer. The
/// distinction between `Goto`, `Call` and `Return` carries no behavioural
/// weight for a plain interpreter — all three set the pc — but it is what the
/// specification says, and an emulator that wants a call stack, a trace, or a
/// return-address check needs to be told which is which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Next,
    Goto(u32),
    Call(u32),
    Return(u32),
    /// The form matched but its semantics cannot be executed: the body reads
    /// state the instruction's own bits do not carry. The generated code says
    /// which construct in a comment on the arm.
    Unimplemented,
}

/// Mask a value to `size` bytes, keeping it zero-extended.
#[inline]
pub const fn trunc(v: u64, size: u8) -> u64 {
    if size >= 8 {
        v
    } else {
        v & ((1u64 << (size * 8)) - 1)
    }
}

/// Widen a `size`-byte value to a full 64-bit two's-complement integer.
#[inline]
pub const fn sext(v: u64, size: u8) -> u64 {
    if size >= 8 {
        v
    } else {
        let sh = 64 - size * 8;
        (((v << sh) as i64) >> sh) as u64
    }
}

/// Signed comparison helpers. Each widens from the operand width first, which
/// is the whole point of having the width available.
#[inline]
pub fn slt(a: u64, b: u64, size: u8) -> u64 {
    ((sext(a, size) as i64) < (sext(b, size) as i64)) as u64
}
#[inline]
pub fn sle(a: u64, b: u64, size: u8) -> u64 {
    ((sext(a, size) as i64) <= (sext(b, size) as i64)) as u64
}
#[inline]
pub fn sgt(a: u64, b: u64, size: u8) -> u64 {
    ((sext(a, size) as i64) > (sext(b, size) as i64)) as u64
}
#[inline]
pub fn sge(a: u64, b: u64, size: u8) -> u64 {
    ((sext(a, size) as i64) >= (sext(b, size) as i64)) as u64
}

/// Arithmetic right shift of a `size`-byte value, result truncated back.
///
/// A shift count at or past the width is not undefined here: p-code says the
/// result is all sign bits, where Rust's `>>` would panic or wrap. The
/// difference shows up on `r0 s>> 32`, which real code emits.
#[inline]
pub fn sar(a: u64, b: u64, size: u8) -> u64 {
    let bits = (size as u32) * 8;
    let wide = sext(a, size) as i64;
    let sh = if b >= bits as u64 { bits - 1 } else { b as u32 };
    trunc((wide >> sh) as u64, size)
}

/// Logical right shift, saturating the count the same way.
#[inline]
pub fn shr(a: u64, b: u64, size: u8) -> u64 {
    let bits = (size as u32) * 8;
    if b >= bits as u64 {
        return 0;
    }
    trunc(trunc(a, size) >> b, size)
}

/// Left shift, saturating the count.
#[inline]
pub fn shl(a: u64, b: u64, size: u8) -> u64 {
    let bits = (size as u32) * 8;
    if b >= bits as u64 {
        return 0;
    }
    trunc(a << b, size)
}

/// Unsigned division. Division by zero is a trap on real hardware and has no
/// p-code meaning; yielding zero keeps an emulator running rather than
/// aborting a whole trace on one bad instruction, and the caller can detect it
/// from the operands if it cares.
#[inline]
pub fn div(a: u64, b: u64, size: u8) -> u64 {
    if trunc(b, size) == 0 {
        0
    } else {
        trunc(trunc(a, size) / trunc(b, size), size)
    }
}
#[inline]
pub fn sdiv(a: u64, b: u64, size: u8) -> u64 {
    let (x, y) = (sext(a, size) as i64, sext(b, size) as i64);
    if y == 0 {
        0
    } else {
        trunc(x.wrapping_div(y) as u64, size)
    }
}
#[inline]
pub fn rem(a: u64, b: u64, size: u8) -> u64 {
    if trunc(b, size) == 0 {
        0
    } else {
        trunc(trunc(a, size) % trunc(b, size), size)
    }
}
#[inline]
pub fn srem(a: u64, b: u64, size: u8) -> u64 {
    let (x, y) = (sext(a, size) as i64, sext(b, size) as i64);
    if y == 0 {
        0
    } else {
        trunc(x.wrapping_rem(y) as u64, size)
    }
}

/// `lzcount`: leading zeros of a `size`-byte value.
#[inline]
pub fn lzcount(v: u64, size: u8) -> u64 {
    let bits = (size as u32) * 8;
    let v = trunc(v, size);
    if v == 0 {
        bits as u64
    } else {
        (v.leading_zeros() - (64 - bits)) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The distinction the whole value model exists for: a byte `0xff` is 255
    /// unsigned and -1 signed, and which one you get is the operator's choice,
    /// not the storage's.
    #[test]
    fn a_byte_of_all_ones_is_255_or_minus_1_by_operator() {
        let v = 0xffu64;
        assert_eq!(trunc(v, 1), 255);
        assert_eq!(sext(v, 1) as i64, -1);
        // Unsigned: 255 > 0. Signed: -1 < 0.
        assert_eq!(slt(v, 0, 1), 1);
        assert_eq!(sgt(v, 0, 1), 0);
        assert!(trunc(v, 1) > 0);
    }

    /// Shift counts at or past the width. Rust would panic in debug and mask
    /// in release; p-code does neither.
    #[test]
    fn shifts_saturate_rather_than_wrap_or_panic() {
        assert_eq!(shl(1, 32, 4), 0);
        assert_eq!(shr(0x8000_0000, 32, 4), 0);
        // Arithmetic: all sign bits, not zero.
        assert_eq!(sar(0x8000_0000, 32, 4), 0xffff_ffff);
        assert_eq!(sar(0x7fff_ffff, 32, 4), 0);
        assert_eq!(sar(0x8000_0000, 31, 4), 0xffff_ffff);
    }

    #[test]
    fn arithmetic_shift_keeps_the_sign_of_its_own_width() {
        // 0x80 as one byte is negative; as four bytes it is not.
        assert_eq!(sar(0x80, 1, 1), 0xc0);
        assert_eq!(sar(0x80, 1, 4), 0x40);
    }

    #[test]
    fn division_by_zero_yields_zero_rather_than_aborting() {
        assert_eq!(div(10, 0, 4), 0);
        assert_eq!(sdiv(10, 0, 4), 0);
        assert_eq!(rem(10, 0, 4), 0);
        assert_eq!(srem(10, 0, 4), 0);
    }

    #[test]
    fn signed_division_rounds_toward_zero() {
        let neg7 = trunc((-7i64) as u64, 4);
        assert_eq!(sext(sdiv(neg7, 2, 4), 4) as i64, -3);
        assert_eq!(sext(srem(neg7, 2, 4), 4) as i64, -1);
    }

    #[test]
    fn lzcount_counts_within_its_width() {
        assert_eq!(lzcount(1, 4), 31);
        assert_eq!(lzcount(1, 1), 7);
        assert_eq!(lzcount(0, 4), 32);
        assert_eq!(lzcount(0x8000_0000, 4), 0);
    }

    #[test]
    fn truncation_is_to_the_low_bytes() {
        assert_eq!(trunc(0x1234_5678, 1), 0x78);
        assert_eq!(trunc(0x1234_5678, 2), 0x5678);
        assert_eq!(trunc(0x1234_5678, 4), 0x1234_5678);
        assert_eq!(trunc(u64::MAX, 8), u64::MAX);
    }
}
