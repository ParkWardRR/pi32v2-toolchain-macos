// SPDX-License-Identifier: BlueOak-1.0.0
//! The instruction-stream state machine.
//!
//! Four pi32v2 constructs are not a pure function of one instruction's own
//! bytes. SLEIGH carries them in its context register and expresses them
//! with `globalset`, which pushes a value forward to the *next* instruction:
//!
//! | construct | SLEIGH | effect |
//! |---|---|---|
//! | `if/then/else` block | `thenbranch`, `elsebranch`, `closebracket` | display: `}` and `} else {` |
//! | repeat block | `reploop`, `replen` | display: loop extent |
//! | parallel execution | `parallel`, remap of `group` | semantics, and group selection |
//! | register-list cursor | `counter`, `bitset`, `sep` | handled inside the subtable helpers |
//!
//! **Only the parallel-prefix remap can change an instruction's length**, and
//! that one is resolved inside [`crate::Group::from_prefix`] from the
//! instruction's own bits. Everything here affects *display* only.
//!
//! That separation is what makes the cross-check meaningful: instruction
//! boundaries can be compared against another decoder without either tool
//! having to agree about bracket placement.
//!
//! The conditional-block instructions encode how many instructions each
//! branch covers — `ifcnt` and `elsecnt`, halfword-1 bits 14..=15 and
//! 12..=13 — so the extent is known the moment the `if` is decoded rather
//! than discovered by scanning for a terminator.

use crate::Insn;
use pi32v2_isa::{Sink, TextSink};

/// How a decoded instruction sits inside the enclosing block structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Framing {
    /// Emit a closing `}` before this instruction.
    pub close_before: bool,
    /// Emit `} else {` before this instruction.
    pub else_before: bool,
    /// Nesting depth, for indenting a listing.
    pub depth: u8,
    /// This instruction runs in parallel with the next one.
    pub parallel: bool,
}

/// Tracks `if/then/else` and repeat extents across a sweep.
///
/// Built as an explicit state machine rather than inferred from brackets in
/// the text, because the counts come from the `if` instruction's own
/// encoding and are therefore exact.
#[derive(Clone, Debug, Default)]
pub struct StreamState {
    /// Instructions still owed to the current `then` branch.
    then_left: u8,
    /// Instructions still owed to the current `else` branch.
    else_left: u8,
    /// A `}` is owed before the next instruction.
    close_pending: bool,
    /// An `} else {` is owed before the next instruction.
    else_pending: bool,
    depth: u8,
}

/// Mnemonics that open a conditional block. The spec spells all of them
/// `if` or `ifs` — `pi32v2_ins_ifthenelse.sinc`.
fn opens_block(mnemonic: &str) -> bool {
    matches!(mnemonic, "if" | "ifs")
}

impl StreamState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Account for one decoded instruction and report how to frame it.
    pub fn advance(&mut self, insn: &Insn) -> Framing {
        let mut f = Framing {
            parallel: insn.group.parallel,
            depth: self.depth,
            ..Default::default()
        };

        // Brackets owed by the previous instruction land before this one.
        if self.else_pending {
            f.else_before = true;
            self.else_pending = false;
        } else if self.close_pending {
            f.close_before = true;
            self.close_pending = false;
            self.depth = self.depth.saturating_sub(1);
            f.depth = self.depth;
        }

        // Inside a branch: consume one instruction from it.
        if self.then_left > 0 {
            self.then_left -= 1;
            if self.then_left == 0 {
                if self.else_left > 0 {
                    self.else_pending = true;
                } else {
                    self.close_pending = true;
                }
            }
            return f;
        }
        if self.else_left > 0 {
            self.else_left -= 1;
            if self.else_left == 0 {
                self.close_pending = true;
            }
            return f;
        }

        // A new conditional block. `ifcnt` is halfword-1 bits 14..=15 and
        // `elsecnt` bits 12..=13; the `then` branch is ifcnt + 1
        // instructions long (pi32v2_ins_ifthenelse.sinc:11).
        if insn.is_known() && opens_block(insn.mnemonic()) {
            let hw1 = insn.halfwords()[1];
            let ifcnt = ((hw1 >> 14) & 0b11) as u8;
            let elsecnt = ((hw1 >> 12) & 0b11) as u8;
            self.then_left = ifcnt + 1;
            self.else_left = elsecnt;
            self.depth = self.depth.saturating_add(1);
        }
        f
    }

    /// True when a block is still open — at the end of a sweep this means
    /// the buffer ended mid-block.
    pub fn in_block(&self) -> bool {
        self.then_left > 0 || self.else_left > 0 || self.close_pending || self.else_pending
    }
}

/// A full listing line: address, bytes and text.
#[derive(Clone, Debug)]
pub struct Line {
    pub addr: u32,
    pub len: u8,
    pub bytes: [u8; 6],
    pub text: String,
    pub framing: Framing,
    pub known: bool,
}

/// Disassemble a buffer into listing lines, tracking block structure.
///
/// Allocates one `String` per line; [`crate::Disassembler`] plus a reusable
/// [`TextSink`] is the allocation-free path.
pub fn listing(code: &[u8], base: u32) -> Vec<Line> {
    listing_with(code, base, true)
}

/// As [`listing`], but using only the SLEIGH specification.
pub fn listing_pure(code: &[u8], base: u32) -> Vec<Line> {
    listing_with(code, base, false)
}

fn listing_with(code: &[u8], base: u32, extensions: bool) -> Vec<Line> {
    let mut state = StreamState::new();
    let mut sink = TextSink::new();
    let mut out = Vec::new();
    let dis = if extensions {
        crate::Disassembler::new(code, base)
    } else {
        crate::Disassembler::new_pure(code, base)
    };
    for insn in dis {
        let framing = state.advance(&insn);
        sink.clear();
        if framing.parallel {
            // The delay-slot marker the vendor toolchain prints.
            sink.lit("|| ");
        }
        insn.render(&mut sink);
        out.push(Line {
            addr: insn.addr,
            len: insn.len,
            bytes: insn.bytes,
            text: sink.as_str().to_string(),
            framing,
            known: insn.is_known(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;

    /// Build a synthetic `if` instruction with the given branch counts.
    ///
    /// `if (regA == eregC) {` is group 7, `ins0411 = 0x81`, with
    /// `imm1623 = 0` — pi32v2_ins_ifthenelse.sinc:367.
    fn if_insn(ifcnt: u16, elsecnt: u16) -> [u8; 4] {
        let hw0: u16 = 0xE000 | (0x81 << 4);
        let hw1: u16 = (ifcnt << 14) | (elsecnt << 12);
        let a = hw0.to_le_bytes();
        let b = hw1.to_le_bytes();
        [a[0], a[1], b[0], b[1]]
    }

    #[test]
    fn the_synthetic_if_really_decodes_as_a_block_opener() {
        let i = decode(&if_insn(0, 0), 0).unwrap();
        assert_eq!(i.mnemonic(), "if", "fixture must be a real `if` form");
        assert_eq!(i.len, 4);
    }

    #[test]
    fn then_branch_of_one_closes_after_one_instruction() {
        let mut s = StreamState::new();
        let open = decode(&if_insn(0, 0), 0).unwrap(); // then = 1, else = 0
        let body = decode(&[0x10, 0x1c], 4).unwrap();
        let after = decode(&[0x80, 0x00], 6).unwrap();

        let f0 = s.advance(&open);
        assert!(!f0.close_before && !f0.else_before);
        let f1 = s.advance(&body);
        assert!(!f1.close_before, "the body itself is inside the block");
        let f2 = s.advance(&after);
        assert!(f2.close_before, "the brace lands on the instruction after");
        assert!(!s.in_block());
    }

    #[test]
    fn then_branch_length_follows_ifcnt_plus_one() {
        for ifcnt in 0u16..4 {
            let mut s = StreamState::new();
            s.advance(&decode(&if_insn(ifcnt, 0), 0).unwrap());
            // ifcnt + 1 instructions belong to the branch.
            for n in 0..=ifcnt {
                let f = s.advance(&decode(&[0x10, 0x1c], 4 + n as u32 * 2).unwrap());
                assert!(!f.close_before, "instruction {n} is still in the branch");
            }
            let f = s.advance(&decode(&[0x80, 0x00], 0x40).unwrap());
            assert!(f.close_before, "ifcnt={ifcnt} should close here");
        }
    }

    #[test]
    fn else_branch_emits_an_else_bracket_then_closes() {
        let mut s = StreamState::new();
        // then = 1 instruction, else = 2 instructions.
        s.advance(&decode(&if_insn(0, 2), 0).unwrap());
        let f_then = s.advance(&decode(&[0x10, 0x1c], 4).unwrap());
        assert!(!f_then.else_before);

        let f_else1 = s.advance(&decode(&[0x10, 0x1c], 6).unwrap());
        assert!(f_else1.else_before, "first else instruction opens the else");

        let f_else2 = s.advance(&decode(&[0x10, 0x1c], 8).unwrap());
        assert!(!f_else2.else_before && !f_else2.close_before);

        let f_after = s.advance(&decode(&[0x80, 0x00], 10).unwrap());
        assert!(f_after.close_before, "block closes after the else branch");
        assert!(!s.in_block());
    }

    #[test]
    fn depth_returns_to_zero_after_a_block() {
        let mut s = StreamState::new();
        s.advance(&decode(&if_insn(0, 0), 0).unwrap());
        s.advance(&decode(&[0x10, 0x1c], 4).unwrap());
        let f = s.advance(&decode(&[0x80, 0x00], 6).unwrap());
        assert_eq!(f.depth, 0);
    }

    #[test]
    fn an_unterminated_block_is_reported() {
        let mut s = StreamState::new();
        s.advance(&decode(&if_insn(3, 0), 0).unwrap());
        assert!(s.in_block(), "buffer ended mid-block");
    }

    #[test]
    fn framing_does_not_change_instruction_lengths() {
        // The property the cross-check depends on: block structure is a
        // display concern, so the byte boundaries a sweep produces must be
        // identical whether or not framing is tracked.
        let code = [
            if_insn(1, 1).as_slice(),
            &[0x10, 0x1c],
            &[0x81, 0xa5],
            &[0x35, 0xe4, 0x01, 0x01],
            &[0x80, 0x00],
        ]
        .concat();

        let plain: Vec<(u32, u8)> = crate::Disassembler::new(&code, 0)
            .map(|i| (i.addr, i.len))
            .collect();
        let framed: Vec<(u32, u8)> = listing(&code, 0).iter().map(|l| (l.addr, l.len)).collect();
        assert_eq!(plain, framed);
    }

    #[test]
    fn parallel_prefix_is_surfaced_in_the_listing() {
        // prefix=6 decodes as group 0 and is marked parallel.
        let lines = listing(&[0x10, 0x1c | 0xC0], 0);
        assert!(!lines.is_empty());
        assert!(
            lines[0].framing.parallel,
            "prefix 6 should be flagged parallel, got {:?}",
            lines[0]
        );
    }
}
