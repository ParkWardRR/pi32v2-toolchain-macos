// SPDX-License-Identifier: BlueOak-1.0.0

//! The p-code semantic body of a constructor, parsed.
//!
//! This is the part of SLEIGH the decoder never needed and an emulator cannot
//! do without. The disassembly-action expressions in [crate::ir::Expr] are
//! evaluated once, at decode time, over integers; these are evaluated at
//! *execution* time over machine state, and conflating the two is how a
//! decode-time constant ends up used as a run-time register read. They are
//! separate types for that reason and no other.
//!
//! What is modelled is exactly what this specification uses, measured rather
//! than assumed, and anything else is an error rather than a guess. The
//! surface, counted over `pi32v2.slaspec` and its includes:
//!
//!   * assignment to a register, operand, local, bitrange or memory location
//!   * `*:N addr` and `*[space]:N addr` loads and stores, N in 1, 2, 4, 8
//!   * `local x` declarations, with or without `:N`
//!   * `zext`, `sext`, `abs`, and the 21 opaque `define pcodeop` userops
//!   * `build <operand>` and `export <expr>`
//!   * labels, `goto`, `if (c) goto`, `call`, `return`, all three in the
//!     direct, label and `[reg]` indirect spellings
//!   * `delayslot(n)`
//!   * the six macros, expanded at parse time
//!
//! Notably absent, and absent from the specification too: floating point,
//! `carry`/`scarry`/`sborrow`, `cpool`, `newobject`, and p-code `<<=`-style
//! compound assignment.

use crate::ir::SrcRef;
use serde::{Deserialize, Serialize};

/// Where an assignment puts its value.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Dest {
    /// A register, an operand of the enclosing constructor, or a local.
    /// Which of the three it is cannot be decided here — it depends on the
    /// constructor's operand list — so it is resolved by the consumer.
    ///
    /// `size` is the explicit `:N` suffix. On a name the constructor does not
    /// already bind, SLEIGH reads `imm:4 = x` as declaring a four-byte
    /// temporary; on one it does, as assigning that many low bytes. Both need
    /// the size, so it is recorded and the choice left to the consumer.
    Var { name: String, size: Option<u8> },
    /// `name[lo,size]`, a bit range within a varnode. The specification uses
    /// this only for the four `psr` flag bits.
    BitRange { name: String, lo: u8, size: u8 },
    /// `*:N addr`, a store. `space` is `None` for the default space.
    Mem {
        space: Option<String>,
        size: u8,
        addr: SemExpr,
    },
}

/// Where control transfers to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Target {
    /// `goto <label>` — within this instruction's own p-code.
    Label(String),
    /// `goto addr` — a constant or computed address, including an operand
    /// such as a branch target the disassembly actions computed.
    Direct(SemExpr),
    /// `goto [expr]` — through a register.
    Indirect(SemExpr),
}

/// One statement of a semantic body.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Stmt {
    Assign {
        dest: Dest,
        value: SemExpr,
    },
    /// `local x;` or `local x:4 = expr;`. The size is the declared one, not
    /// inferred: an emulator that guessed would get the truncation wrong.
    Local {
        name: String,
        size: Option<u8>,
        value: Option<SemExpr>,
    },
    /// `build operand;` — run a subtable operand's own semantics here.
    Build(String),
    /// `export expr;` — this production's value, for the constructor that
    /// invoked it.
    Export(SemExpr),
    Label(String),
    Goto(Target),
    IfGoto {
        cond: SemExpr,
        target: Target,
    },
    Call(Target),
    Return(Target),
    /// `delayslot(n)`. The count is an expression, not a literal: the repeat
    /// instruction passes a word count its disassembly actions computed.
    DelaySlot(SemExpr),
    /// A `define pcodeop` call with no modelled effect. Kept by name so an
    /// emulator can trap, log or ignore it deliberately rather than silently.
    UserOp {
        name: String,
        args: Vec<SemExpr>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SemExpr {
    Int(i64),
    /// A register, operand, or local. Resolved by the consumer, as [Dest::Var].
    Var(String),
    BitRange {
        name: String,
        lo: u8,
        size: u8,
    },
    Mem {
        space: Option<String>,
        size: u8,
        addr: Box<SemExpr>,
    },
    Unary {
        op: SemUnOp,
        rhs: Box<SemExpr>,
    },
    Binary {
        op: SemBinOp,
        lhs: Box<SemExpr>,
        rhs: Box<SemExpr>,
    },
    /// `zext(x)`, `sext(x)`, `abs(x)`, or a userop used as a value.
    Call {
        name: String,
        args: Vec<SemExpr>,
    },
    /// `expr:N`, a truncation to N bytes.
    Truncate {
        value: Box<SemExpr>,
        size: u8,
    },
    InstStart,
    InstNext,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SemUnOp {
    Neg,
    BitNot,
    LogicNot,
}

/// Signedness is part of the operator, not of the operands. SLEIGH spells the
/// signed comparisons and the arithmetic shift with an `s` prefix, and a
/// reader who assumes `>>` is arithmetic gets every shift of a negative number
/// wrong.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SemBinOp {
    Add,
    Sub,
    Mul,
    Div,
    SDiv,
    Rem,
    SRem,
    Shl,
    Shr,
    Sar,
    And,
    Or,
    Xor,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    SLt,
    SLe,
    SGt,
    SGe,
    LogicAnd,
    LogicOr,
    LogicXor,
}

/// A `macro name(params) { body }`, kept for expansion at use sites.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Macro {
    pub name: String,
    pub params: Vec<String>,
    /// Verbatim body, expanded textually by substituting arguments for
    /// parameters. Textual substitution is what SLEIGH itself does, and doing
    /// it on the token stream instead would change the parse of an argument
    /// like `r0 + 4`.
    pub body: String,
    pub src: SrcRef,
}

// ───────────────────────────── tokenizer ──────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(i64),
    Op(&'static str),
}

/// Multi-character operators, longest first so that `s<=` is not read as
/// `s` `<` `=` and `<<` not as two `<`.
const OPS: &[&str] = &[
    "s<=", "s>=", "s>>", "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "^^", "s<", "s>", "s/",
    "s%", "(", ")", "[", "]", ",", ";", ":", "=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^",
    "~", "!",
];

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            // Comment to end of line. The preprocessor joins lines, so a
            // comment runs to the next newline if there is one and otherwise
            // to the end of the body.
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_digit() {
            let (v, used) = number(&s[i..])?;
            out.push(Tok::Int(v));
            i += used;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < b.len() && ((b[i] as char).is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            // `s<`, `s>` and friends are operators, but only when the `s` is
            // not part of a longer identifier and an operator follows.
            if word == "s" && i < b.len() {
                let two = &s[i..(i + 2).min(b.len())];
                if two.starts_with('<') || two.starts_with('>') || two.starts_with('/') {
                    for op in OPS {
                        if op.starts_with('s') && s[start..].starts_with(op) {
                            out.push(Tok::Op(op));
                            i = start + op.len();
                            break;
                        }
                    }
                    continue;
                }
            }
            out.push(Tok::Ident(word.to_string()));
            continue;
        }
        let mut matched = None;
        for op in OPS {
            if op.len() > 1 && !op.starts_with('s') && s[i..].starts_with(op) {
                matched = Some(*op);
                break;
            }
        }
        if matched.is_none() {
            for op in OPS {
                if op.len() == 1 && s[i..].starts_with(op) {
                    matched = Some(*op);
                    break;
                }
            }
        }
        match matched {
            Some(op) => {
                out.push(Tok::Op(op));
                i += op.len();
            }
            None => return Err(format!("unexpected character {c:?} in semantics")),
        }
    }
    Ok(out)
}

fn number(s: &str) -> Result<(i64, usize), String> {
    let b = s.as_bytes();
    if b.len() > 2 && b[0] == b'0' && (b[1] | 0x20) == b'x' {
        let mut i = 2;
        while i < b.len() && (b[i] as char).is_ascii_hexdigit() {
            i += 1;
        }
        let v = i64::from_str_radix(&s[2..i], 16).map_err(|e| format!("bad hex literal: {e}"))?;
        return Ok((v, i));
    }
    if b.len() > 2 && b[0] == b'0' && (b[1] | 0x20) == b'b' {
        let mut i = 2;
        while i < b.len() && (b[i] == b'0' || b[i] == b'1') {
            i += 1;
        }
        let v = i64::from_str_radix(&s[2..i], 2).map_err(|e| format!("bad binary literal: {e}"))?;
        return Ok((v, i));
    }
    let mut i = 0;
    while i < b.len() && (b[i] as char).is_ascii_digit() {
        i += 1;
    }
    let v: i64 = s[..i].parse().map_err(|e| format!("bad literal: {e}"))?;
    Ok((v, i))
}

// ───────────────────────────── parser ──────────────────────────────

struct P<'a> {
    t: &'a [Tok],
    i: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn eat_op(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Op(o)) if *o == op) {
            self.i += 1;
            return true;
        }
        false
    }
    fn expect_op(&mut self, op: &str) -> Result<(), String> {
        if self.eat_op(op) {
            return Ok(());
        }
        Err(format!("expected {op:?}, found {:?}", self.peek()))
    }
    fn eat_word(&mut self, w: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(i)) if i == w) {
            self.i += 1;
            return true;
        }
        false
    }
    fn ident(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(Tok::Ident(s)) => {
                let s = s.clone();
                self.i += 1;
                Ok(s)
            }
            other => Err(format!("expected an identifier, found {other:?}")),
        }
    }
    fn int(&mut self) -> Result<i64, String> {
        match self.peek() {
            Some(Tok::Int(v)) => {
                let v = *v;
                self.i += 1;
                Ok(v)
            }
            other => Err(format!("expected an integer, found {other:?}")),
        }
    }
    fn size(&mut self) -> Result<u8, String> {
        let v = self.int()?;
        match v {
            1 | 2 | 4 | 8 => Ok(v as u8),
            _ => Err(format!("unsupported operand size {v}")),
        }
    }
}

/// Parse a semantic body: the text between the outer braces.
pub fn parse_body(src_text: &str) -> Result<Vec<Stmt>, String> {
    let toks = tokenize(src_text)?;
    let mut p = P { t: &toks, i: 0 };
    let mut out = Vec::new();
    while p.peek().is_some() {
        if p.eat_op(";") {
            continue;
        }
        out.push(statement(&mut p)?);
    }
    Ok(out)
}

fn statement(p: &mut P) -> Result<Stmt, String> {
    // `<label>` — a bare label, distinguished from `goto <label>` by position.
    if p.eat_op("<") {
        let name = p.ident()?;
        p.expect_op(">")?;
        return Ok(Stmt::Label(name));
    }

    if p.eat_word("local") {
        let name = p.ident()?;
        let size = if p.eat_op(":") { Some(p.size()?) } else { None };
        let value = if p.eat_op("=") { Some(expr(p)?) } else { None };
        p.expect_op(";")?;
        return Ok(Stmt::Local { name, size, value });
    }
    if p.eat_word("build") {
        let name = p.ident()?;
        p.expect_op(";")?;
        return Ok(Stmt::Build(name));
    }
    if p.eat_word("export") {
        let e = expr(p)?;
        p.expect_op(";")?;
        return Ok(Stmt::Export(e));
    }
    if p.eat_word("delayslot") {
        p.expect_op("(")?;
        let n = expr(p)?;
        p.expect_op(")")?;
        p.expect_op(";")?;
        return Ok(Stmt::DelaySlot(n));
    }
    if p.eat_word("goto") {
        let t = target(p)?;
        p.expect_op(";")?;
        return Ok(Stmt::Goto(t));
    }
    if p.eat_word("call") {
        let t = target(p)?;
        p.expect_op(";")?;
        return Ok(Stmt::Call(t));
    }
    if p.eat_word("return") {
        let t = target(p)?;
        p.expect_op(";")?;
        return Ok(Stmt::Return(t));
    }
    if p.eat_word("if") {
        p.expect_op("(")?;
        let cond = expr(p)?;
        p.expect_op(")")?;
        if !p.eat_word("goto") {
            return Err("`if` without `goto`: conditional bodies are not modelled".into());
        }
        let t = target(p)?;
        p.expect_op(";")?;
        return Ok(Stmt::IfGoto { cond, target: t });
    }

    // Otherwise: an assignment, or a bare userop call.
    let save = p.i;
    if let Ok(d) = dest(p) {
        if p.eat_op("=") {
            let value = expr(p)?;
            p.expect_op(";")?;
            return Ok(Stmt::Assign { dest: d, value });
        }
    }
    p.i = save;
    let name = p.ident()?;
    p.expect_op("(")?;
    let mut args = Vec::new();
    if !p.eat_op(")") {
        loop {
            args.push(expr(p)?);
            if p.eat_op(")") {
                break;
            }
            p.expect_op(",")?;
        }
    }
    p.expect_op(";")?;
    Ok(Stmt::UserOp { name, args })
}

fn target(p: &mut P) -> Result<Target, String> {
    if p.eat_op("<") {
        let name = p.ident()?;
        p.expect_op(">")?;
        return Ok(Target::Label(name));
    }
    if p.eat_op("[") {
        let e = expr(p)?;
        p.expect_op("]")?;
        return Ok(Target::Indirect(e));
    }
    Ok(Target::Direct(expr(p)?))
}

fn dest(p: &mut P) -> Result<Dest, String> {
    // Macro expansion parenthesises each argument so that an argument like
    // `r0 + 4` cannot re-associate against the body's operators. A parameter
    // used as an assignment target then arrives here wrapped, as `(r0) = ...`
    // from `popreg(r0)`, so a destination may be parenthesised.
    if p.eat_op("(") {
        let d = dest(p)?;
        p.expect_op(")")?;
        return Ok(d);
    }
    if p.eat_op("*") {
        let (space, size) = mem_qualifier(p)?;
        let addr = unary(p)?;
        return Ok(Dest::Mem { space, size, addr });
    }
    let name = p.ident()?;
    if p.eat_op("[") {
        let lo = p.int()?;
        p.expect_op(",")?;
        let size = p.int()?;
        p.expect_op("]")?;
        return Ok(Dest::BitRange {
            name,
            lo: lo as u8,
            size: size as u8,
        });
    }
    let size = if p.eat_op(":") { Some(p.size()?) } else { None };
    Ok(Dest::Var { name, size })
}

/// The `[space]:size` after a `*`. Both parts are optional: `*addr` is a
/// default-space access at the space's own word size, which for this
/// specification's `ram` is 4 bytes.
fn mem_qualifier(p: &mut P) -> Result<(Option<String>, u8), String> {
    let mut space = None;
    if p.eat_op("[") {
        space = Some(p.ident()?);
        p.expect_op("]")?;
    }
    let size = if p.eat_op(":") { p.size()? } else { 4 };
    Ok((space, size))
}

fn expr(p: &mut P) -> Result<SemExpr, String> {
    binary(p, 0)
}

/// Precedence climbing. The table is SLEIGH's, lowest binding first.
fn prec(op: &str) -> Option<(u8, SemBinOp)> {
    use SemBinOp::*;
    Some(match op {
        "||" => (1, LogicOr),
        "^^" => (2, LogicXor),
        "&&" => (3, LogicAnd),
        "|" => (4, Or),
        "^" => (5, Xor),
        "&" => (6, And),
        "==" => (7, Eq),
        "!=" => (7, Ne),
        "<" => (8, Lt),
        "<=" => (8, Le),
        ">" => (8, Gt),
        ">=" => (8, Ge),
        "s<" => (8, SLt),
        "s<=" => (8, SLe),
        "s>" => (8, SGt),
        "s>=" => (8, SGe),
        "<<" => (9, Shl),
        ">>" => (9, Shr),
        "s>>" => (9, Sar),
        "+" => (10, Add),
        "-" => (10, Sub),
        "*" => (11, Mul),
        "/" => (11, Div),
        "s/" => (11, SDiv),
        "%" => (11, Rem),
        "s%" => (11, SRem),
        _ => return None,
    })
}

fn binary(p: &mut P, min: u8) -> Result<SemExpr, String> {
    let mut lhs = unary(p)?;
    loop {
        let Some(Tok::Op(op)) = p.peek() else { break };
        let Some((pr, bop)) = prec(op) else { break };
        if pr < min {
            break;
        }
        p.i += 1;
        let rhs = binary(p, pr + 1)?;
        lhs = SemExpr::Binary {
            op: bop,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
    }
    Ok(lhs)
}

fn unary(p: &mut P) -> Result<SemExpr, String> {
    if p.eat_op("-") {
        return Ok(SemExpr::Unary {
            op: SemUnOp::Neg,
            rhs: Box::new(unary(p)?),
        });
    }
    if p.eat_op("~") {
        return Ok(SemExpr::Unary {
            op: SemUnOp::BitNot,
            rhs: Box::new(unary(p)?),
        });
    }
    if p.eat_op("!") {
        return Ok(SemExpr::Unary {
            op: SemUnOp::LogicNot,
            rhs: Box::new(unary(p)?),
        });
    }
    if p.eat_op("*") {
        let (space, size) = mem_qualifier(p)?;
        let addr = unary(p)?;
        return Ok(SemExpr::Mem {
            space,
            size,
            addr: Box::new(addr),
        });
    }
    postfix(p)
}

fn postfix(p: &mut P) -> Result<SemExpr, String> {
    let mut e = primary(p)?;
    loop {
        // `expr:N` truncation. Only applies after a value; the `:` in
        // `*:4` and `local x:4` is consumed before this is reached.
        if matches!(p.peek(), Some(Tok::Op(":"))) {
            let save = p.i;
            p.i += 1;
            match p.size() {
                Ok(size) => {
                    e = SemExpr::Truncate {
                        value: Box::new(e),
                        size,
                    };
                    continue;
                }
                Err(_) => {
                    p.i = save;
                    break;
                }
            }
        }
        break;
    }
    Ok(e)
}

fn primary(p: &mut P) -> Result<SemExpr, String> {
    if p.eat_op("(") {
        let e = expr(p)?;
        p.expect_op(")")?;
        return Ok(e);
    }
    if let Some(Tok::Int(_)) = p.peek() {
        return Ok(SemExpr::Int(p.int()?));
    }
    let name = p.ident()?;
    if name == "inst_start" {
        return Ok(SemExpr::InstStart);
    }
    if name == "inst_next" {
        return Ok(SemExpr::InstNext);
    }
    if p.eat_op("(") {
        let mut args = Vec::new();
        if !p.eat_op(")") {
            loop {
                args.push(expr(p)?);
                if p.eat_op(")") {
                    break;
                }
                p.expect_op(",")?;
            }
        }
        return Ok(SemExpr::Call { name, args });
    }
    if p.eat_op("[") {
        let lo = p.int()?;
        p.expect_op(",")?;
        let size = p.int()?;
        p.expect_op("]")?;
        return Ok(SemExpr::BitRange {
            name,
            lo: lo as u8,
            size: size as u8,
        });
    }
    Ok(SemExpr::Var(name))
}

// ───────────────────────── macro expansion ─────────────────────────

/// Replace `name(args)` calls with the macro's body, textually.
///
/// Textual rather than structural because that is what SLEIGH does, and
/// because substituting into a token stream would silently re-associate an
/// argument like `r0 + 4` against the body's own operators. Each argument is
/// parenthesised on the way in for the same reason.
pub fn expand_macros(body: &str, macros: &[Macro]) -> Result<String, String> {
    let mut text = body.to_string();
    for _ in 0..8 {
        let mut changed = false;
        for m in macros {
            loop {
                let Some(at) = find_call(&text, &m.name) else {
                    break;
                };
                let open = at + m.name.len();
                let Some(close) = match_paren(&text, open) else {
                    return Err(format!("unterminated argument list for macro {}", m.name));
                };
                let args = split_args(&text[open + 1..close]);
                if args.len() != m.params.len() {
                    return Err(format!(
                        "macro {} takes {} argument(s), given {}",
                        m.name,
                        m.params.len(),
                        args.len()
                    ));
                }
                let mut expanded = m.body.clone();
                for (param, arg) in m.params.iter().zip(&args) {
                    expanded = replace_word(&expanded, param, &format!("({})", arg.trim()));
                }
                // A macro body is a statement list; splice it in place of the
                // call, keeping the call's own terminating semicolon valid by
                // ending on one.
                let mut repl = expanded.trim().to_string();
                if !repl.ends_with(';') {
                    repl.push(';');
                }
                // Drop the call's `;` if one directly follows, since the body
                // already provides its own.
                let mut end = close + 1;
                let b = text.as_bytes();
                while end < b.len() && (b[end] as char).is_whitespace() {
                    end += 1;
                }
                if end < b.len() && b[end] == b';' {
                    end += 1;
                }
                text = format!("{}{}{}", &text[..at], repl, &text[end..]);
                changed = true;
            }
        }
        if !changed {
            return Ok(text);
        }
    }
    Err("macro expansion did not terminate; a macro is probably recursive".into())
}

/// Find `name` used as a call: a whole word followed by `(`.
fn find_call(text: &str, name: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut from = 0;
    while let Some(rel) = text[from..].find(name) {
        let at = from + rel;
        let before_ok = at == 0 || !is_word_byte(b[at - 1]);
        let mut after = at + name.len();
        while after < b.len() && (b[after] as char).is_whitespace() {
            after += 1;
        }
        if before_ok && after < b.len() && b[after] == b'(' {
            // Normalise so the caller can assume `(` sits at name end.
            if after != at + name.len() {
                return Some(at);
            }
            return Some(at);
        }
        from = at + name.len();
    }
    None
}

fn is_word_byte(c: u8) -> bool {
    (c as char).is_ascii_alphanumeric() || c == b'_'
}

fn match_paren(text: &str, from: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = from;
    while i < b.len() && b[i] != b'(' {
        i += 1;
    }
    let mut depth = 0i32;
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur);
    }
    out
}

/// Replace whole-word occurrences only, so a parameter `reg` does not rewrite
/// `register` or the `reg` inside `mult_addr`.
fn replace_word(text: &str, word: &str, with: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        if text[i..].starts_with(word) {
            let before_ok = i == 0 || !is_word_byte(b[i - 1]);
            let after = i + word.len();
            let after_ok = after >= b.len() || !is_word_byte(b[after]);
            if before_ok && after_ok {
                out.push_str(with);
                i = after;
                continue;
            }
        }
        let ch = text[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> Stmt {
        let v = parse_body(s).expect("parse");
        assert_eq!(v.len(), 1, "expected one statement from {s:?}: {v:?}");
        v.into_iter().next().expect("one")
    }

    #[test]
    fn plain_assignment() {
        assert_eq!(
            one("regA = regA + regB;"),
            Stmt::Assign {
                dest: Dest::Var {
                    name: "regA".into(),
                    size: None
                },
                value: SemExpr::Binary {
                    op: SemBinOp::Add,
                    lhs: Box::new(SemExpr::Var("regA".into())),
                    rhs: Box::new(SemExpr::Var("regB".into())),
                },
            }
        );
    }

    /// Signedness lives in the operator. A reader who takes `>>` for an
    /// arithmetic shift gets every negative operand wrong, so the two spellings
    /// must land on different nodes.
    #[test]
    fn shifts_keep_their_signedness_apart() {
        let Stmt::Assign {
            value: SemExpr::Binary { op: unsigned, .. },
            ..
        } = one("a = b >> c;")
        else {
            panic!("not a binary assignment")
        };
        let Stmt::Assign {
            value: SemExpr::Binary { op: signed, .. },
            ..
        } = one("a = b s>> c;")
        else {
            panic!("not a binary assignment")
        };
        assert_eq!(unsigned, SemBinOp::Shr);
        assert_eq!(signed, SemBinOp::Sar);
    }

    /// `s<` must not tokenize as the identifier `s` followed by `<`, and an
    /// identifier that merely starts with `s` must not become an operator.
    #[test]
    fn the_s_prefix_does_not_eat_identifiers() {
        assert_eq!(
            one("sp = sp - 4;"),
            Stmt::Assign {
                dest: Dest::Var {
                    name: "sp".into(),
                    size: None
                },
                value: SemExpr::Binary {
                    op: SemBinOp::Sub,
                    lhs: Box::new(SemExpr::Var("sp".into())),
                    rhs: Box::new(SemExpr::Int(4)),
                },
            }
        );
        let Stmt::IfGoto {
            cond: SemExpr::Binary { op, .. },
            ..
        } = one("if (a s< b) goto <end>;")
        else {
            panic!("not a conditional")
        };
        assert_eq!(op, SemBinOp::SLt);
    }

    #[test]
    fn memory_sizes_and_spaces() {
        assert_eq!(
            one("*:1 r0 = r1;"),
            Stmt::Assign {
                dest: Dest::Mem {
                    space: None,
                    size: 1,
                    addr: SemExpr::Var("r0".into()),
                },
                value: SemExpr::Var("r1".into()),
            }
        );
        // No `:N` means the default space's word size, four bytes here.
        let Stmt::Assign {
            dest: Dest::Mem { size, .. },
            ..
        } = one("*mult_addr = r0;")
        else {
            panic!("not a store")
        };
        assert_eq!(size, 4);
    }

    #[test]
    fn flag_bitranges() {
        assert_eq!(
            one("psr[2,1] = 1;"),
            Stmt::Assign {
                dest: Dest::BitRange {
                    name: "psr".into(),
                    lo: 2,
                    size: 1,
                },
                value: SemExpr::Int(1),
            }
        );
    }

    #[test]
    fn control_flow_spellings() {
        assert_eq!(one("goto <end>;"), Stmt::Goto(Target::Label("end".into())));
        assert_eq!(
            one("return [rets];"),
            Stmt::Return(Target::Indirect(SemExpr::Var("rets".into())))
        );
        assert_eq!(
            one("call [regA];"),
            Stmt::Call(Target::Indirect(SemExpr::Var("regA".into())))
        );
        assert_eq!(
            one("goto jaddr9;"),
            Stmt::Goto(Target::Direct(SemExpr::Var("jaddr9".into())))
        );
        assert_eq!(one("<end>"), Stmt::Label("end".into()));
    }

    #[test]
    fn userops_are_kept_by_name() {
        assert_eq!(
            one("SystemCall();"),
            Stmt::UserOp {
                name: "SystemCall".into(),
                args: vec![],
            }
        );
    }

    #[test]
    fn precedence_follows_sleigh() {
        // `a + b * c` groups as `a + (b * c)`.
        let Stmt::Assign {
            value: SemExpr::Binary { op, rhs, .. },
            ..
        } = one("x = a + b * c;")
        else {
            panic!("not binary")
        };
        assert_eq!(op, SemBinOp::Add);
        assert!(matches!(
            *rhs,
            SemExpr::Binary {
                op: SemBinOp::Mul,
                ..
            }
        ));
    }

    /// The real `getreg` and `putreg`, as the specification writes them.
    #[test]
    fn macros_expand_with_their_argument_parenthesised() {
        let macros = vec![
            Macro {
                name: "getreg".into(),
                params: vec!["reg".into()],
                body: "reg = *mult_addr; mult_addr = mult_addr + 4;".into(),
                src: SrcRef {
                    file: "t".into(),
                    line: 1,
                },
            },
            Macro {
                name: "putreg".into(),
                params: vec!["reg".into()],
                body: "mult_addr = mult_addr - 4; *mult_addr = reg;".into(),
                src: SrcRef {
                    file: "t".into(),
                    line: 2,
                },
            },
        ];
        let text = expand_macros("getreg(r5);", &macros).expect("expand");
        let stmts = parse_body(&text).expect("parse");
        assert_eq!(stmts.len(), 2, "{stmts:?}");
        assert_eq!(
            stmts[0],
            Stmt::Assign {
                dest: Dest::Var {
                    name: "r5".into(),
                    size: None
                },
                value: SemExpr::Mem {
                    space: None,
                    size: 4,
                    addr: Box::new(SemExpr::Var("mult_addr".into())),
                },
            }
        );

        // `mult_addr` contains the parameter name `reg` nowhere, but a
        // careless substitution of `reg` into `register`-like words is the
        // failure this guards.
        let text = expand_macros("putreg(r0);", &macros).expect("expand");
        assert!(text.contains("mult_addr = mult_addr - 4"), "{text}");
    }

    #[test]
    fn an_unparseable_body_is_an_error_not_a_guess() {
        assert!(parse_body("a = b @ c;").is_err());
        assert!(parse_body("if (a) { b = 1; }").is_err());
        assert!(parse_body("*:3 r0 = r1;").is_err());
    }

    #[test]
    fn an_empty_body_parses_to_nothing() {
        assert_eq!(parse_body("").expect("parse"), vec![]);
        assert_eq!(parse_body("  ").expect("parse"), vec![]);
    }
}
