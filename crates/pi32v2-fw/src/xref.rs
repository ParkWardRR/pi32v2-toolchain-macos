// SPDX-License-Identifier: BlueOak-1.0.0
//! Getting the operands back out of a decoded instruction.
//!
//! `pi32v2-isa` renders an instruction by pushing its parts at a [`Sink`]:
//! literal text, register names, immediates, and — the useful one —
//! `addr(a)` for *a resolved pc-relative branch target*. The generated
//! renderer calls `addr` exactly where the specification declares a `jaddr*`
//! operand, and the value it passes has already been through that operand's
//! own reconstruction: the sign extension, the shift, and the addition of
//! `inst_next`. Four of the eight `jaddr` forms are not a plain shifted
//! displacement (`jaddr32` does not shift at all, and three splice a
//! sign-extended high field onto a low one), so recomputing targets from the
//! encoding by hand would be eight more chances to get a firmware map subtly
//! wrong.
//!
//! So we do not recompute them. [`Capture`] is a `Sink` that keeps what the
//! renderer pushed, which makes the branch targets in this module *the
//! specification's own*, from the same tables the disassembly prints.
//!
//! The one thing a `Sink` cannot tell you is whether an instruction with no
//! `addr` operand transfers control anyway — `goto r3` and `rts` both push
//! no address. That part is a mnemonic classification, in [`Flow`], and it is
//! a list of names rather than a property read out of the IR because the
//! specification's p-code expresses a return as an assignment to the program
//! counter and does not label it a return.

use pi32v2_dis::Insn;
use pi32v2_isa::Sink;

/// What a rendered instruction was made of.
///
/// `text` is the same string [`Insn::text`] would produce; the vectors are
/// the operands that went into it, in render order.
#[derive(Default, Debug, Clone)]
pub struct Capture {
    /// Resolved pc-relative branch targets, as the specification computed
    /// them. Empty for an indirect transfer or a non-branch.
    pub targets: Vec<u32>,
    /// Immediate operand values, signed as the display section renders them.
    pub imms: Vec<i64>,
    /// Register names, resolved through the `attach variables` tables.
    pub regs: Vec<&'static str>,
    /// The rendered text, so a caller that wants both does not decode twice.
    pub text: String,
}

impl Sink for Capture {
    fn lit(&mut self, s: &str) {
        self.text.push_str(s);
    }
    fn reg(&mut self, s: &str) {
        // The `Sink` trait hands register names as `&str`, but every name the
        // generated renderer passes is a `&'static str` out of `ATTACH`. We
        // cannot recover that lifetime through the trait, so look the name
        // back up in the register table to get a `'static` one. A name that
        // is not in the table (the `?` placeholder a malformed attach index
        // renders) is dropped rather than leaked as an allocation.
        if let Some(found) = pi32v2_isa::GPR
            .iter()
            .chain(pi32v2_isa::SREG.iter())
            .find(|r| **r == s)
        {
            self.regs.push(found);
        }
        self.text.push_str(s);
    }
    fn imm(&mut self, v: i64) {
        self.imms.push(v);
        let mut t = pi32v2_isa::TextSink::new();
        t.imm(v);
        self.text.push_str(t.as_str());
    }
    fn addr(&mut self, a: u32) {
        self.targets.push(a);
        let mut t = pi32v2_isa::TextSink::new();
        t.addr(a);
        self.text.push_str(t.as_str());
    }
}

impl Capture {
    /// Render `insn` and keep its parts.
    pub fn of(insn: &Insn) -> Capture {
        let mut c = Capture::default();
        insn.render(&mut c);
        c
    }

    /// Empty the capture but keep its allocations, for a sweep that renders
    /// every instruction in a megabyte and wants to do it once.
    pub fn clear(&mut self) {
        self.targets.clear();
        self.imms.clear();
        self.regs.clear();
        self.text.clear();
    }

    /// The rendered text with trailing whitespace removed, which is what
    /// [`Insn::text`] produces.
    pub fn trimmed(&self) -> &str {
        self.text.trim_end()
    }
}

/// How an instruction moves the program counter.
///
/// This is the control-flow fact a walker needs, and it is deliberately
/// coarse: a predicated block's *members* are `Flow::Next` because they
/// execute in sequence, and whether any of them runs at all is the `if`'s
/// business, not theirs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the following instruction.
    Next,
    /// Unconditional transfer to a known address.
    Jump(u32),
    /// Conditional: either the target or the following instruction.
    Branch(u32),
    /// A call to a known address; execution is expected back.
    Call(u32),
    /// Returns to the caller.
    Return,
    /// Transfers control somewhere this analysis cannot know — a register
    /// target, or a table branch.
    Indirect,
    /// Leaves for an exception vector: a breakpoint, a syscall, a trap.
    Trap,
}

impl Flow {
    /// Whether the instruction after this one is reached by falling through.
    pub fn falls_through(self) -> bool {
        matches!(
            self,
            Flow::Next | Flow::Branch(_) | Flow::Call(_) | Flow::Trap
        )
    }
    /// The transfer target, when there is a known one.
    pub fn target(self) -> Option<u32> {
        match self {
            Flow::Jump(a) | Flow::Branch(a) | Flow::Call(a) => Some(a),
            _ => None,
        }
    }
    /// Whether this ends a basic block.
    pub fn terminates_block(self) -> bool {
        !matches!(self, Flow::Next | Flow::Call(_) | Flow::Trap)
    }
}

/// Mnemonics that return from a subroutine, an interrupt, or an exception.
///
/// `rts` is the ordinary one; `rti`, `rte` and `rtx` return from interrupt,
/// exception and the extended frame. All four end a block.
///
/// They are also, in compiled code, the *rare* way to return. See
/// [`is_return`]: the vendor compiler's epilogue is `pop pc`, and a recovery
/// pass that only knew this list would run off the end of nearly every
/// function it found. The fixture in `testdata/` contains one `rts` and
/// fourteen `pop pc`.
pub const RETURNS: [&str; 4] = ["rts", "rti", "rte", "rtx"];

/// Whether this instruction returns, including the form the compiler
/// actually emits.
///
/// `pop pc` and `pop {pc, r7-r4}` pop the saved return address straight into
/// the program counter. The specification does not call that a return — its
/// p-code is a load and an assignment to `pc`, indistinguishable in kind from
/// any other write — so recognising it is this crate's job, and it is done by
/// looking for `pc` in the registers the renderer named rather than by
/// matching encodings, because the pop forms differ in which other registers
/// come back with it.
///
/// Only `pop` is treated this way. `pc` cannot appear in a `push` register
/// list (those are indexed through the GPR table, which has no `pc`), so
/// there is no symmetric case to exclude.
pub fn is_return(insn: &Insn, cap: &Capture) -> bool {
    let m = insn.mnemonic();
    RETURNS.contains(&m) || (m == "pop" && cap.regs.contains(&"pc"))
}

/// Mnemonics that leave for a vector rather than a computed address.
pub const TRAPS: [&str; 4] = ["bkpt", "hbkpt", "syscall", "swi"];

/// Conditional transfers. Every one of them is `j` plus a condition, and
/// every one takes its target as a `jaddr*` operand — which is why this list
/// is only consulted to decide *conditional* versus *unconditional*, never to
/// find the address.
pub const CONDITIONAL: [&str; 15] = [
    "je", "jne", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "jz", "jnz", "jmz", "jmnz",
    "decjnz",
];

/// Mnemonics that branch through a table in memory: `tbb` and `tbh` read a
/// byte or halfword index and add it to the program counter, so their targets
/// are data this analysis has not read.
pub const TABLE_BRANCH: [&str; 2] = ["tbb", "tbh"];

/// Classify how `insn` moves the program counter, given its rendered parts.
///
/// Pass the [`Capture`] you already made rather than making another: callers
/// in this crate want the text and the immediates too.
pub fn flow_of(insn: &Insn, cap: &Capture) -> Flow {
    let m = insn.mnemonic();
    let first = cap.targets.first().copied();
    if is_return(insn, cap) {
        return Flow::Return;
    }
    if TRAPS.contains(&m) {
        return Flow::Trap;
    }
    if TABLE_BRANCH.contains(&m) {
        return Flow::Indirect;
    }
    if m == "call" {
        return match first {
            Some(a) => Flow::Call(a),
            // `call regA`: a call whose target is in a register.
            None => Flow::Indirect,
        };
    }
    if m == "goto" {
        return match first {
            Some(a) => Flow::Jump(a),
            None => Flow::Indirect,
        };
    }
    if CONDITIONAL.contains(&m) {
        return match first {
            Some(a) => Flow::Branch(a),
            // A conditional with no resolved target is a decoding we do not
            // understand; treat it as opaque rather than as a fall-through,
            // so a walker stops instead of marching into whatever follows.
            None => Flow::Indirect,
        };
    }
    // Anything else that still carries a resolved address is a form this list
    // has not been taught. Reporting it as a branch is the safe direction: a
    // spurious edge is visible in a call graph, a missing one is not.
    if let Some(a) = first {
        return Flow::Branch(a);
    }
    // An instruction that names `pc` and is not one of the returns above
    // computes a destination this analysis cannot follow. Stopping is the
    // conservative choice and it costs something: an instruction that merely
    // *reads* `pc` would truncate a block here. Compiled pi32v2 does not read
    // it — the fixture names `pc` only in epilogues — and the alternative,
    // walking past a real computed jump, produces a function whose recovered
    // extent is fiction.
    if cap.regs.contains(&"pc") {
        return Flow::Indirect;
    }
    Flow::Next
}

/// Decode at `addr` and return the instruction, its parts and its flow.
///
/// `code` is the whole region and `addr` an address inside it, with `base`
/// the address the region's first byte has.
pub fn at(code: &[u8], base: u32, addr: u32) -> Option<(Insn, Capture, Flow)> {
    let off = addr.checked_sub(base)? as usize;
    if off >= code.len() {
        return None;
    }
    let insn = pi32v2_dis::decode(&code[off..], addr)?;
    let cap = Capture::of(&insn);
    let flow = flow_of(&insn, &cap);
    Some((insn, cap, flow))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `rts` is 2 bytes of `0x0007` per the specification's progflow table;
    /// rather than hard-code an encoding, find it by sweeping the 16-bit
    /// space for the first halfword that decodes to it. That keeps the test
    /// honest if the pinned specification ever moves the encoding.
    fn encoding_of(mnemonic: &str) -> Option<[u8; 2]> {
        (0u32..=0xFFFF).find_map(|hw| {
            let b = [(hw & 0xFF) as u8, (hw >> 8) as u8];
            let insn = pi32v2_dis::decode(&b, 0)?;
            (insn.len == 2 && insn.mnemonic() == mnemonic).then_some(b)
        })
    }

    #[test]
    fn a_return_is_recognised_as_one() {
        let b = encoding_of("rts").expect("the ISA has an `rts`");
        let (insn, cap, flow) = at(&b, 0, 0).unwrap();
        assert_eq!(insn.mnemonic(), "rts");
        assert_eq!(flow, Flow::Return);
        assert!(cap.targets.is_empty());
        assert!(!flow.falls_through());
        assert!(flow.terminates_block());
    }

    #[test]
    fn a_call_target_comes_from_the_renderer_not_from_us() {
        // Sweep for any 4-byte `call` with a resolved target, then check the
        // captured address equals what the text says. The point is that the
        // two come from one code path: if they ever disagree, the capture is
        // not the specification's own value any more.
        let mut found = 0;
        for hw0 in 0u32..=0xFFFF {
            let b = [(hw0 & 0xFF) as u8, (hw0 >> 8) as u8, 0x34, 0x12];
            let Some(insn) = pi32v2_dis::decode(&b, 0x2000_0000) else {
                continue;
            };
            if insn.mnemonic() != "call" {
                continue;
            }
            let cap = Capture::of(&insn);
            let Some(t) = cap.targets.first() else {
                continue;
            };
            assert_eq!(cap.trimmed(), insn.text());
            assert!(cap.text.contains(&format!("{t:#010x}")));
            assert_eq!(flow_of(&insn, &cap), Flow::Call(*t));
            found += 1;
            if found > 16 {
                break;
            }
        }
        assert!(found > 0, "no direct call forms decoded");
    }

    #[test]
    fn an_indirect_transfer_has_no_target() {
        // `goto regA` renders a register and no address.
        let mut seen = false;
        for hw0 in 0u32..=0xFFFF {
            let b = [(hw0 & 0xFF) as u8, (hw0 >> 8) as u8];
            let Some(insn) = pi32v2_dis::decode(&b, 0) else {
                continue;
            };
            if insn.mnemonic() != "goto" || insn.len != 2 {
                continue;
            }
            let cap = Capture::of(&insn);
            if !cap.targets.is_empty() {
                continue;
            }
            assert_eq!(flow_of(&insn, &cap), Flow::Indirect);
            assert!(
                !cap.regs.is_empty(),
                "`goto regA` should capture a register"
            );
            seen = true;
            break;
        }
        assert!(seen, "no register-target `goto` decoded");
    }

    #[test]
    fn flow_predicates_agree_with_each_other() {
        for f in [
            Flow::Next,
            Flow::Jump(4),
            Flow::Branch(4),
            Flow::Call(4),
            Flow::Return,
            Flow::Indirect,
            Flow::Trap,
        ] {
            // A block-terminating flow never falls through, except that a
            // call and a trap both continue and neither terminates.
            if f.terminates_block() && f != Flow::Branch(4) {
                assert!(!f.falls_through(), "{f:?}");
            }
        }
        assert!(Flow::Branch(4).falls_through());
        assert!(Flow::Branch(4).terminates_block());
    }
}
