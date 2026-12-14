// SPDX-License-Identifier: BlueOak-1.0.0
//! The declarative IR that `sleigh-mini` extracts and the decoder generator
//! consumes.
//!
//! This is deliberately *not* a faithful model of SLEIGH. It models the
//! subset a disassembler needs — which bits must match, which bits are
//! operands, how operands are computed, and how the result is printed — and
//! discards the p-code semantics entirely. See `ROADMAP.md` §1.3.

use crate::sem::{Macro, Stmt};
use serde::{Deserialize, Serialize};

/// Where in the upstream spec something came from, so every generated line
/// can be traced back to the SLEIGH that produced it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SrcRef {
    pub file: String,
    pub line: usize,
}

impl std::fmt::Display for SrcRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

/// Provenance of the whole extraction. Committed alongside the IR so the
/// generated decoder's lineage is auditable without a network fetch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Provenance {
    /// Upstream repository the spec was read from.
    pub upstream: String,
    /// Pinned upstream commit.
    pub commit: String,
    /// SHA-256 of each source file, in read order.
    pub sources: Vec<SourceDigest>,
    /// Version of sleigh-mini that produced this IR.
    pub extractor_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceDigest {
    pub file: String,
    pub sha256: String,
    pub bytes: usize,
}

/// A `define token` declaration. pi32v2 has exactly three, each 16 bits:
/// `instr`, `instr2`, `instr3` — the first, second and third halfword of an
/// instruction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Token {
    pub name: String,
    pub bits: u32,
    pub src: SrcRef,
}

/// A bitfield within a token (or within the context register).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    /// Index into `Isa::tokens`, or `None` for a context-register field.
    pub token: Option<usize>,
    pub lo: u32,
    pub hi: u32,
    pub signed: bool,
    /// `noflow` on a context field: does not propagate to the next
    /// instruction.
    #[serde(default)]
    pub noflow: bool,
    pub src: SrcRef,
}

impl Field {
    pub fn width(&self) -> u32 {
        self.hi - self.lo + 1
    }
    pub fn mask(&self) -> u64 {
        if self.width() >= 64 {
            u64::MAX
        } else {
            ((1u64 << self.width()) - 1) << self.lo
        }
    }
}

/// An `attach variables [fields] [names]` statement: the field's integer
/// value indexes this name list to produce a register name.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attach {
    pub fields: Vec<String>,
    pub names: Vec<String>,
    pub src: SrcRef,
}

/// One `define register offset=N size=M [ a b c ]` declaration.
///
/// A register is a window into a register space, not a slot in a list, and
/// that is load-bearing: `r0_r1` is declared at the same offset as `r0` with
/// twice the size, so writing the pair and reading the halves agree without
/// anything being kept in sync. An emulator that modelled registers as named
/// fields would have to special-case every pair in the ISA; one that models
/// the space gets them all for nothing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterBlock {
    /// Byte offset of the first register in the register space.
    pub offset: u32,
    /// Size of each register in bytes.
    pub size: u8,
    /// Names in order; an underscore means the slot is reserved and unnamed.
    pub names: Vec<String>,
    pub src: SrcRef,
}

/// Comparison used in a pattern constraint.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// One `field <cmp> value` term of a pattern.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Constraint {
    pub field: String,
    pub cmp: Cmp,
    pub value: i64,
}

/// What appears at one halfword position of a pattern: the constraints that
/// must hold there, the fields merely referenced (operands), and any
/// subtables invoked.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Segment {
    pub constraints: Vec<Constraint>,
    /// Fields referenced without a comparison — these are operands.
    pub operands: Vec<String>,
    /// Subtable names invoked at this position.
    pub subtables: Vec<String>,
}

/// The expression language used in disassembly-action blocks, e.g.
/// `[ imm8 = (imm0305s << 5) | imm0812; ]`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Expr {
    /// An integer literal.
    Int(i64),
    /// A token field, context field, or previously-assigned action variable.
    Var(String),
    /// `inst_start` / `inst_next` — resolved by the decoder at run time.
    InstStart,
    InstNext,
    Unary {
        op: UnOp,
        rhs: Box<Expr>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Shl,
    Shr,
    And,
    Or,
    Xor,
}

/// One assignment in a disassembly-action block. These run in order and may
/// read earlier results.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Action {
    pub target: String,
    pub expr: Expr,
    /// True for `globalset(inst_next, x)` — context that flows forward to
    /// the *next* instruction rather than affecting this one.
    #[serde(default)]
    pub global: bool,
}

/// One piece of an instruction's display form.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Display {
    /// Printed verbatim: punctuation, brackets, fixed register names.
    Literal(String),
    /// Printed by resolving an operand: a field, an action result, or a
    /// subtable's own display.
    Operand(String),
}

/// A complete instruction form (a SLEIGH line beginning with `:`) or a
/// subtable production.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Form {
    /// The mnemonic, for grouping and for the generated enum. Empty for
    /// subtable productions whose display starts with an operand.
    pub mnemonic: String,
    /// Full display form including the mnemonic.
    pub display: Vec<Display>,
    /// One entry per halfword consumed. `segments.len() * 2` is the
    /// instruction length in bytes, before subtable expansion.
    pub segments: Vec<Segment>,
    pub actions: Vec<Action>,
    /// SLEIGH's `...` operator: constraints bind left, remaining halfwords
    /// are supplied by a subtable. Only 3 forms use this.
    #[serde(default)]
    pub ellipsis: bool,
    /// The p-code semantic block, verbatim, without its outer braces.
    ///
    /// Kept as source text alongside the parsed [Form::semantics] so that a
    /// reader of the IR can check the parse against what the specification
    /// actually says. An emulator generated from a misparsed body is wrong in
    /// a way no test of the generated code would reveal.
    #[serde(default)]
    pub semantics_src: String,
    /// The same block, parsed. Empty for a form with no semantics, which is
    /// legal: `{}` means the instruction has no effect SLEIGH models.
    #[serde(default)]
    pub semantics: Vec<Stmt>,
    pub src: SrcRef,
}

impl Form {
    /// Length in bytes from this form's own segments. Forms invoking
    /// multi-halfword subtables need those resolved first; see
    /// `Isa::resolved_len`.
    pub fn own_len(&self) -> usize {
        self.segments.len() * 2
    }
}

/// A named subtable: several alternative productions, chosen by constraint.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subtable {
    pub name: String,
    pub productions: Vec<Form>,
}

/// Everything the generator needs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Isa {
    pub provenance: Provenance,
    pub tokens: Vec<Token>,
    pub fields: Vec<Field>,
    pub context_fields: Vec<Field>,
    pub attaches: Vec<Attach>,
    pub forms: Vec<Form>,
    pub subtables: Vec<Subtable>,
    /// The register space layout, in declaration order. Blocks may overlap:
    /// see [RegisterBlock].
    #[serde(default)]
    pub registers: Vec<RegisterBlock>,
    /// `macro` definitions, in declaration order. Kept in the IR rather than
    /// expanded away so that a reader can see what a body was expanded from;
    /// the bodies in [Form::semantics] are already expanded.
    #[serde(default)]
    pub macros: Vec<Macro>,
    /// Constructs encountered and deliberately not modelled, with the reason.
    /// Non-empty is normal; unexpected entries are a signal that upstream
    /// changed.
    pub skipped: Vec<Skipped>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Skipped {
    pub kind: String,
    pub detail: String,
    pub src: SrcRef,
}

impl Isa {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields
            .iter()
            .chain(self.context_fields.iter())
            .find(|f| f.name == name)
    }

    pub fn subtable(&self, name: &str) -> Option<&Subtable> {
        self.subtables.iter().find(|s| s.name == name)
    }

    /// The register-name list a field attaches to, if any.
    pub fn attached(&self, field: &str) -> Option<&[String]> {
        self.attaches
            .iter()
            .find(|a| a.fields.iter().any(|f| f == field))
            .map(|a| a.names.as_slice())
    }

    /// Instruction length in bytes, accounting for halfwords contributed by
    /// invoked subtables.
    ///
    /// This is the correctness-critical quantity. The cross-check compares
    /// instruction *boundaries*, so a wrong length here does not produce one
    /// bad line — it desynchronises every line after it. A subtable invoked
    /// at segment `i` whose productions span `n` halfwords extends the form
    /// to at least `i + n`.
    pub fn resolved_len(&self, form: &Form) -> usize {
        self.resolved_len_guarded(form, &mut Vec::new())
    }

    /// The recursion needs a guard: SLEIGH expresses register-list expansion
    /// as a *self-referential* subtable, so `pshmapregs` invokes
    /// `pshmapregs`. Following that naively does not terminate.
    ///
    /// A recursive production cannot widen the instruction — the recursion
    /// walks a bitmap within halfwords the pattern already claims — so
    /// re-entering a subtable contributes nothing and is cut off.
    fn resolved_len_guarded(&self, form: &Form, active: &mut Vec<String>) -> usize {
        let mut halfwords = form.segments.len();
        for (i, seg) in form.segments.iter().enumerate() {
            for name in &seg.subtables {
                if active.iter().any(|a| a == name) {
                    continue;
                }
                let Some(st) = self.subtable(name) else {
                    continue;
                };
                active.push(name.clone());
                let span = st
                    .productions
                    .iter()
                    .map(|p| self.resolved_len_guarded(p, active) / 2)
                    .max()
                    .unwrap_or(1);
                active.pop();
                halfwords = halfwords.max(i + span);
            }
        }
        halfwords * 2
    }
}
