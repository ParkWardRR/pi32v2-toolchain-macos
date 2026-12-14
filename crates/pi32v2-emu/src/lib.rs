// SPDX-License-Identifier: BlueOak-1.0.0
//! A pi32v2 emulator.
//!
//! The instruction semantics are not written here. They are generated from
//! the ghidra-jieli SLEIGH specification's p-code into
//! [`pi32v2_isa::exec_form`], the same way the disassembler's text is
//! generated from its display sections. What is written here is everything
//! p-code cannot say:
//!
//! * **storage** — a register space and a sparse address space ([`regs`],
//!   [`mem`]);
//! * **the stateful constructs** — conditional blocks, repeat blocks and
//!   delay slots, which SLEIGH carries in its context register and cannot
//!   execute (see [`Emu::step`]);
//! * **what to do when the specification runs out** — an instruction the spec
//!   has no form for, or a form whose body reads state the bits do not carry,
//!   stops the machine with a [`Trap`] instead of quietly doing nothing.
//!
//! That division is the point. Anything the specification says is executed
//! from the specification; anything it does not say is visible as a trap
//! rather than guessed at.
//!
//! # Example
//!
//! ```
//! use pi32v2_emu::{Emu, mem::Prot};
//!
//! let mut emu = Emu::new();
//! // mov r0, #7  — two halfwords, group 7.
//! emu.load(0x1000, &[0x00, 0xe0, 0x07, 0x00], Prot::Read);
//! emu.regs.set_pc(0x1000);
//! emu.step().unwrap();
//! assert_eq!(emu.regs.gpr(0), 7);
//! ```

pub mod divergence;
pub mod elf;
pub mod mem;
pub mod regs;
pub mod semext;

use mem::{Fault, Memory, Prot};
use pi32v2_dis::{FormRef, Insn};
use pi32v2_isa::exec::{Flow, Machine};
use regs::Regs;

/// Why the machine stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trap {
    /// Nothing in the specification or the derived extension layer decodes
    /// the halfword at this address.
    Undecodable { addr: u32, hw0: u16 },
    /// The instruction decodes only through the derived extension layer,
    /// which was reconstructed from the vendor assembler's *rendering*. There
    /// is no p-code for it anywhere, so there is nothing to execute.
    NoSemantics { addr: u32, text: String },
    /// The form's generated body reads state the instruction's own bits do
    /// not carry. The generated source names the construct in a comment on
    /// the arm.
    Unimplemented { addr: u32, form: &'static str },
    /// A load or store outside mapped memory, or a write to a read-only page.
    Memory { addr: u32, fault: Fault },
    /// Execution reached the configured halt address.
    Halted { addr: u32 },
    /// The step budget ran out. Not an error: a budget is how a run of
    /// unknown code is kept finite.
    StepLimit { steps: u64 },
    /// A delay slot, a repeat block or a `build` nested deeper than the
    /// machine will follow. Real code does not; a corrupt stream can.
    TooDeep { addr: u32 },
    /// A `define pcodeop` userop was reached and [`Emu::trap_on_userop`] is
    /// set. `define pcodeop` declares only that a name exists, so there is
    /// nothing to execute either way — this makes the choice explicit.
    Userop { addr: u32, name: &'static str },
}

impl std::fmt::Display for Trap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Trap::Undecodable { addr, hw0 } => {
                write!(f, "{addr:#010x}: no form decodes {hw0:#06x}")
            }
            Trap::NoSemantics { addr, text } => write!(
                f,
                "{addr:#010x}: `{text}` decodes only through a derived form, \
                 which has no p-code to execute"
            ),
            Trap::Unimplemented { addr, form } => {
                write!(f, "{addr:#010x}: semantics not generated for {form}")
            }
            Trap::Memory { addr, fault } => write!(
                f,
                "{addr:#010x}: {} of {} bytes at {:#010x} is {}",
                if fault.write { "store" } else { "load" },
                fault.size,
                fault.addr,
                match fault.kind {
                    mem::FaultKind::Unmapped => "unmapped",
                    mem::FaultKind::ReadOnly => "read-only",
                }
            ),
            Trap::Halted { addr } => write!(f, "{addr:#010x}: halted"),
            Trap::StepLimit { steps } => write!(f, "step limit reached after {steps} steps"),
            Trap::TooDeep { addr } => write!(f, "{addr:#010x}: nested too deeply"),
            Trap::Userop { addr, name } => write!(f, "{addr:#010x}: userop `{name}`"),
        }
    }
}

impl std::error::Error for Trap {}

/// One entry of a conditional block.
///
/// The `if` instructions encode how long each branch is — `ifcnt` and
/// `elsecnt`, halfword-1 bits 14..=15 and 12..=13 — and set `cres` to the
/// condition's truth. Which branch *runs* is then a hardware decision that
/// appears nowhere in the p-code: the instructions inside a block are not
/// predicated, they are skipped. This is that decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    then_left: u32,
    else_left: u32,
    /// Whether the condition held.
    cres: bool,
    in_else: bool,
}

/// What a tracer is told, once per instruction.
#[derive(Clone, Debug)]
pub struct Step {
    pub addr: u32,
    pub len: u8,
    pub text: String,
    /// False when the instruction was inside a conditional branch that did
    /// not run. It was fetched and counted, but not executed.
    pub executed: bool,
    /// Nesting depth of conditional blocks at this instruction.
    pub depth: usize,
}

/// A per-instruction callback. See [`Emu::tracer`].
pub type Tracer = Box<dyn FnMut(&Step)>;

/// One data access the machine made, as [`Emu::watch`] reports it.
///
/// Data only: an instruction fetch goes through [`Memory::read_bytes`] and
/// never reaches the hook that produces these, so a trace of a device window
/// is accesses to that device and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// The program counter when the access happened.
    ///
    /// Architectural, so inside a delay slot it is the address of the
    /// instruction that owns the slot rather than of the slot's own
    /// instruction. That is the useful attribution for a driver trace —
    /// "which instruction drove the bus" — but it is worth knowing before
    /// using these to index a listing.
    pub pc: u32,
    pub write: bool,
    pub addr: u32,
    /// Bytes: 1, 2 or 4.
    pub size: u8,
    pub value: u64,
}

/// A per-access callback. See [`Emu::watcher`].
pub type Watcher = Box<dyn FnMut(&Access)>;

/// The machine.
pub struct Emu {
    pub regs: Regs,
    pub mem: Memory,
    /// Instructions fetched, executed or skipped.
    pub steps: u64,
    /// Stop with [`Trap::StepLimit`] after this many. Zero means no limit.
    pub max_steps: u64,
    /// Stop with [`Trap::Halted`] when the pc reaches this address. Set it to
    /// a sentinel return address to run one function and stop.
    pub halt_at: Option<u32>,
    /// Make a userop a trap rather than a recorded no-op.
    pub trap_on_userop: bool,
    /// Every userop reached, in order, with its arguments.
    pub userops: Vec<(&'static str, Vec<u64>)>,
    /// Called once per instruction when set.
    pub tracer: Option<Tracer>,
    /// Address ranges, `(start, len)`, whose data accesses are reported to
    /// [`Emu::watcher`].
    ///
    /// Empty means report nothing, which is the default: the check runs on
    /// every load and store, so it has to cost nothing when unused.
    pub watch: Vec<(u32, u32)>,
    /// Called for each access to a watched range.
    ///
    /// A callback rather than a vector because the interesting traces are
    /// long — pushing one frame to a panel is hundreds of thousands of
    /// accesses — and a caller who wants them in memory can collect them.
    pub watcher: Option<Watcher>,
    /// Execute the specification exactly, including the places where it
    /// disagrees with the vendor toolchain about what an instruction does.
    ///
    /// Off by default, because the default should run real code. `pi32emu
    /// --divergences` lists everything this turns off, with a witness
    /// encoding each: [`divergence`] holds the swapped selectors, [`semext`]
    /// the wrong operands and the opcodes the specification has no production
    /// for at all. Turn it on to reproduce what Ghidra's decompiler would
    /// say.
    pub faithful: bool,
    /// Decode with the derived extension forms as well as the specification.
    /// On by default so that an instruction the spec cannot decode is
    /// reported as [`Trap::NoSemantics`] with its rendering, rather than as
    /// an opaque [`Trap::Undecodable`].
    pub extensions: bool,

    blocks: Vec<Block>,
    /// Address the current instruction's delay slot starts at.
    delay_from: u32,
    /// Bytes the current instruction's delay slot consumed.
    delay_bytes: u32,
    /// Re-entrancy guard for delay slots and repeat blocks.
    depth: u32,
    /// A trap raised inside a `Machine` method, which cannot return one.
    pending: Option<Trap>,
}

/// How deep delay slots and repeat blocks may nest before the machine refuses.
const MAX_DEPTH: u32 = 8;

impl Default for Emu {
    fn default() -> Self {
        Self::new()
    }
}

impl Emu {
    pub fn new() -> Self {
        Self {
            regs: Regs::new(),
            mem: Memory::new(),
            steps: 0,
            max_steps: 0,
            halt_at: None,
            faithful: false,
            trap_on_userop: false,
            userops: Vec::new(),
            tracer: None,
            watch: Vec::new(),
            watcher: None,
            extensions: true,
            blocks: Vec::new(),
            delay_from: 0,
            delay_bytes: 0,
            depth: 0,
            pending: None,
        }
    }

    /// Map an image and copy it in.
    pub fn load(&mut self, addr: u32, data: &[u8], prot: Prot) {
        self.mem.load(addr, data, prot);
    }

    /// Give the machine a stack: `size` writable bytes ending at `top`, with
    /// `sp` set to the top.
    /// Tell [`Emu::watcher`] about an access, if it falls in a watched range.
    ///
    /// The early return on an empty `watch` list is the point: this sits on
    /// every load and every store the machine makes, so an emulator with no
    /// watches set must pay one comparison for the feature and no more.
    fn report_access(&mut self, write: bool, addr: u32, size: u8, value: u64) {
        if self.watch.is_empty() {
            return;
        }
        if !self
            .watch
            .iter()
            .any(|(s, l)| addr >= *s && addr.wrapping_sub(*s) < *l)
        {
            return;
        }
        let access = Access {
            pc: self.regs.pc(),
            write,
            addr,
            size,
            value,
        };
        // Take the watcher out while calling it: it is an `FnMut` that may
        // want the machine, and leaving it borrowed would forbid that.
        if let Some(mut w) = self.watcher.take() {
            w(&access);
            self.watcher = Some(w);
        }
    }

    pub fn map_stack(&mut self, top: u32, size: u32) {
        self.mem.map(top - size, size, Prot::ReadWrite);
        self.regs.set_sp(top);
    }

    /// Nesting depth of open conditional blocks.
    pub fn block_depth(&self) -> usize {
        self.blocks.len()
    }

    /// Fetch and decode the instruction at `addr`.
    pub fn fetch(&mut self, addr: u32) -> Result<Insn, Trap> {
        let mut buf = [0u8; 6];
        let got = self.mem.read_bytes(addr, &mut buf);
        self.mem.take_fault();
        if got < 2 {
            return Err(Trap::Memory {
                addr,
                fault: Fault {
                    addr,
                    size: 2,
                    write: false,
                    kind: mem::FaultKind::Unmapped,
                },
            });
        }
        let decoded = if self.extensions {
            pi32v2_dis::decode(&buf[..got], addr)
        } else {
            pi32v2_dis::decode_pure(&buf[..got], addr)
        };
        match decoded {
            Some(i) if i.is_known() => Ok(i),
            _ => Err(Trap::Undecodable {
                addr,
                hw0: u16::from_le_bytes([buf[0], buf[1]]),
            }),
        }
    }

    /// Execute one instruction.
    ///
    /// # What happens beyond the generated p-code
    ///
    /// **Conditional blocks.** An `if` sets `cres` and declares how many
    /// instructions each branch holds. The instructions inside are ordinary,
    /// unpredicated instructions; the hardware simply does not run the branch
    /// that lost. So this keeps a stack of open blocks and skips rather than
    /// executes. A skipped instruction is still fetched and still counted,
    /// because the branch lengths are counted in instructions.
    ///
    /// **Repeat blocks.** `rep` is a hardware loop over the *bytes* that
    /// follow it, which is why the specification's own comment on it reads
    /// "Impossible to implement?" — p-code has no way to say "re-execute the
    /// next eight bytes six times". It is executed here as the loop it is.
    ///
    /// **Delay slots.** The parallel forms are written `{ delayslot(1); rA =
    /// rB - rC; }`: the following instruction runs *first*, then the rest of
    /// this body. The generated code calls [`Machine::delay_slot`] at the
    /// right point and this runs the slot there, then continues the body, and
    /// the pc afterwards skips what the slot consumed.
    pub fn step(&mut self) -> Result<(), Trap> {
        if self.max_steps != 0 && self.steps >= self.max_steps {
            return Err(Trap::StepLimit { steps: self.steps });
        }
        let pc = self.regs.pc();
        if self.halt_at == Some(pc) {
            return Err(Trap::Halted { addr: pc });
        }
        let insn = self.fetch(pc)?;
        self.steps += 1;

        let skip = self.block_advance();
        if self.tracer.is_some() {
            let mut t = self.tracer.take();
            if let Some(f) = t.as_mut() {
                f(&Step {
                    addr: insn.addr,
                    len: insn.len,
                    text: insn.text(),
                    executed: !skip,
                    depth: self.blocks.len(),
                });
            }
            self.tracer = t;
        }
        if skip {
            self.regs.set_pc(insn.next_addr());
            return Ok(());
        }

        // A repeat block is a loop over instruction bytes, not a statement.
        if insn.mnemonic() == "rep" {
            return self.run_repeat(&insn);
        }

        let next = insn.next_addr();
        self.delay_from = next;
        self.delay_bytes = 0;
        // Instructions the specification describes wrongly, or not at all.
        // Tried before the generated p-code, and for specification forms too:
        // the two conditional grids were measured whole, and within them the
        // spec is right about most cells and wrong about a dozen, with no mark
        // on the encoding to say which. `semext::DEFECTS` lists the cells that
        // differ and a test proves the override changes nothing anywhere else.
        if !self.faithful {
            if let Some(flow) = semext::exec(&insn.halfwords(), next, self) {
                return self.finish(&insn, flow, next);
            }
        }

        let matched = match insn.form {
            Some(FormRef::Spec(id)) => id,
            Some(FormRef::Ext(_)) => {
                return Err(Trap::NoSemantics {
                    addr: insn.addr,
                    text: insn.text(),
                });
            }
            None => unreachable!("fetch rejects an unknown form"),
        };
        // Two instruction pairs have their selector assigned backwards in the
        // specification; running real code means running the other member.
        let id = match self.faithful {
            true => matched,
            false => divergence::substitute(matched).unwrap_or(matched),
        };

        // One form reads the wrong field entirely, and there is no other form
        // to borrow, so it is the one divergence with its own code.
        if !self.faithful
            && divergence::lookup(matched).map(|d| d.fix) == Some(divergence::Fix::PackedAnd)
            && divergence::packed_and(&insn.halfwords(), self)
        {
            return self.finish(&insn, Flow::Next, next);
        }
        // The carry has to be computed from the operands as they are *now*:
        // `add regA, regB` writes one of its own sources, so after the body
        // has run the addend is gone. Reading is all this does.
        let carry = match self.faithful {
            true => None,
            false => pi32v2_isa::carry_out(id, &insn.halfwords(), insn.addr, next, self),
        };
        let flow = pi32v2_isa::exec_form(id, &insn.halfwords(), insn.addr, next, self);
        if let Some(c) = carry {
            self.set_carry(c);
        }
        self.finish(&insn, flow, next)
    }

    /// The carry flag, `psr` bit 1.
    ///
    /// The specification places it — `clc` and `stc` write `psr[1,1]` — and
    /// then never produces it: not one form sets the bit, and `addc` and
    /// `subc` have the same bodies as `add` and `sub`. Both halves are
    /// supplied outside faithful mode, the producing half by
    /// `pi32v2_isa::carry_out` and the consuming half by [`semext`].
    pub fn carry(&self) -> bool {
        self.regs.read(regs::PSR, 4) & 0b10 != 0
    }

    pub fn set_carry(&mut self, c: bool) {
        let psr = self.regs.read(regs::PSR, 4);
        self.regs
            .write(regs::PSR, 4, (psr & !0b10) | ((c as u64) << 1));
    }

    /// Apply one instruction's outcome: raise anything that went wrong inside
    /// it, move the pc, and open a conditional block if it was an `if`.
    ///
    /// Shared by the three things that can execute an instruction — the
    /// generated p-code, [`semext`], and the one divergence with its own code
    /// — so that none of them can forget the block stack.
    fn finish(&mut self, insn: &Insn, flow: Flow, next: u32) -> Result<(), Trap> {
        if let Some(t) = self.pending.take() {
            return Err(t);
        }
        if let Some(fault) = self.mem.take_fault() {
            return Err(Trap::Memory {
                addr: insn.addr,
                fault,
            });
        }

        let new_pc = match flow {
            Flow::Next => next.wrapping_add(self.delay_bytes),
            Flow::Goto(a) | Flow::Call(a) | Flow::Return(a) => a,
            Flow::Unimplemented => {
                return Err(Trap::Unimplemented {
                    addr: insn.addr,
                    form: insn.spec_src(),
                });
            }
        };

        // A conditional block opens *after* its `if` has set `cres`.
        if opens_block(insn.mnemonic()) {
            let hw1 = insn.halfwords()[1];
            let then_left = (((hw1 >> 14) & 0b11) + 1) as u32;
            let else_left = ((hw1 >> 12) & 0b11) as u32;
            self.blocks.push(Block {
                then_left,
                else_left,
                cres: self.regs.read(regs::CRES, 4) != 0,
                in_else: false,
            });
        }

        self.regs.set_pc(new_pc);
        Ok(())
    }

    /// Run until something stops it. Always returns the reason.
    pub fn run(&mut self) -> Trap {
        loop {
            if let Err(t) = self.step() {
                return t;
            }
        }
    }

    /// Account for one instruction against the open blocks, and say whether
    /// it should be skipped.
    ///
    /// Every open block counts this instruction, not just the innermost: a
    /// nested `if` and the instructions in its branches are all part of the
    /// enclosing branch's count. An instruction is skipped when *any* open
    /// block is in a branch that lost.
    fn block_advance(&mut self) -> bool {
        if self.blocks.is_empty() {
            return false;
        }
        let skip = self
            .blocks
            .iter()
            .any(|b| if b.in_else { b.cres } else { !b.cres });

        // Decrement outermost first, so that a malformed stream whose outer
        // block ends inside an inner one drops the inner ones with it rather
        // than leaving them open forever.
        let mut retire_at = None;
        for (i, b) in self.blocks.iter_mut().enumerate() {
            if !b.in_else {
                b.then_left = b.then_left.saturating_sub(1);
                if b.then_left == 0 {
                    if b.else_left > 0 {
                        b.in_else = true;
                    } else {
                        retire_at = Some(i);
                        break;
                    }
                }
            } else {
                b.else_left = b.else_left.saturating_sub(1);
                if b.else_left == 0 {
                    retire_at = Some(i);
                    break;
                }
            }
        }
        if let Some(i) = retire_at {
            self.blocks.truncate(i);
        }
        skip
    }

    /// `rep` — run the bytes that follow it, N times.
    ///
    /// Two encodings, and the counter is the only difference:
    ///
    /// ```text
    /// group 0:  rep nwords, rA      N = rA           (progflow.sinc:735)
    /// group 4:  rep #nbytes, #iter  N = imm0812 + 1  (progflow.sinc:747)
    /// ```
    ///
    /// Both compute the body's length as `(imm0407 << 1) + 2` bytes.
    ///
    /// The p-code models one iteration: it decrements `rA`, guards against
    /// zero, and declares a delay slot the length of the body. The hardware
    /// re-enters the instruction, which is what makes it a loop. So the body
    /// runs N times and the counter ends at zero — the fixed point of what the
    /// p-code says happens each time round.
    fn run_repeat(&mut self, insn: &Insn) -> Result<(), Trap> {
        if self.depth >= MAX_DEPTH {
            return Err(Trap::TooDeep { addr: insn.addr });
        }
        let hw0 = insn.halfwords()[0];
        let body_len = (((hw0 >> 4) & 0xf) as u32) * 2 + 2;
        let body_start = insn.next_addr();
        let body_end = body_start.wrapping_add(body_len);

        let (iters, counter) = if insn.group.index == 0 {
            let ra = (hw0 & 0xf) as u32;
            (self.regs.gpr(ra), Some(ra))
        } else {
            (((hw0 >> 8) & 0x1f) as u32 + 1, None)
        };

        self.regs.write(regs::REP_COUNT, 4, iters as u64);
        self.depth += 1;
        let mut left = iters;
        let result = (|| -> Result<(), Trap> {
            while left > 0 {
                self.regs.set_pc(body_start);
                while self.regs.pc() >= body_start && self.regs.pc() < body_end {
                    self.step()?;
                }
                left -= 1;
                self.regs.write(regs::REP_COUNT, 4, left as u64);
                if let Some(ra) = counter {
                    self.regs.set_gpr(ra, left);
                }
                // The body branched out of itself: the loop is over.
                if (self.regs.pc() < body_start || self.regs.pc() >= body_end)
                    && self.regs.pc() != body_end
                {
                    self.depth -= 1;
                    return Ok(());
                }
            }
            self.regs.set_pc(body_end);
            Ok(())
        })();
        self.depth = self.depth.saturating_sub(1);
        result
    }

    /// Execute the one instruction at `addr`, returning the address after it.
    /// Used for delay slots, where the slot is not reached through the pc.
    fn exec_at(&mut self, addr: u32) -> Result<u32, Trap> {
        let saved_pc = self.regs.pc();
        let saved_delay_from = self.delay_from;
        let saved_delay_bytes = self.delay_bytes;
        self.regs.set_pc(addr);
        let r = self.step();
        let after = self.regs.pc();
        self.regs.set_pc(saved_pc);
        self.delay_from = saved_delay_from;
        self.delay_bytes = saved_delay_bytes;
        r.map(|()| after)
    }
}

/// Mnemonics that open a conditional block — `pi32v2_ins_ifthenelse.sinc`
/// spells all of them `if` or `ifs`. The same test the disassembler's stream
/// state machine uses.
fn opens_block(mnemonic: &str) -> bool {
    matches!(mnemonic, "if" | "ifs")
}

impl Machine for Emu {
    fn reg_read(&mut self, off: u32, size: u8) -> u64 {
        self.regs.read(off, size)
    }

    fn reg_write(&mut self, off: u32, size: u8, value: u64) {
        self.regs.write(off, size, value);
    }

    fn mem_read(&mut self, addr: u32, size: u8) -> u64 {
        let v = self.mem.read(addr, size);
        self.report_access(false, addr, size, v);
        v
    }

    fn mem_write(&mut self, addr: u32, size: u8, value: u64) {
        self.mem.write(addr, size, value);
        self.report_access(true, addr, size, value);
    }

    fn packed_imm(&mut self, spec: u64, vendor: u64) -> u64 {
        if self.faithful { spec } else { vendor }
    }

    fn userop(&mut self, name: &'static str, args: &[u64]) {
        self.userops.push((name, args.to_vec()));
        if self.trap_on_userop && self.pending.is_none() {
            self.pending = Some(Trap::Userop {
                addr: self.regs.pc(),
                name,
            });
        }
    }

    fn delay_slot(&mut self, n: u32) {
        if self.depth >= MAX_DEPTH {
            if self.pending.is_none() {
                self.pending = Some(Trap::TooDeep {
                    addr: self.delay_from,
                });
            }
            return;
        }
        self.depth += 1;
        let mut at = self.delay_from.wrapping_add(self.delay_bytes);
        for _ in 0..n {
            match self.exec_at(at) {
                Ok(after) => {
                    self.delay_bytes = self.delay_bytes.wrapping_add(after.wrapping_sub(at));
                    at = after;
                }
                Err(t) => {
                    if self.pending.is_none() {
                        self.pending = Some(t);
                    }
                    break;
                }
            }
        }
        self.depth -= 1;
    }
}

#[cfg(test)]
mod tests;
