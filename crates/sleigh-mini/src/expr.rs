// SPDX-License-Identifier: BlueOak-1.0.0
//! The small integer expression language used in SLEIGH disassembly-action
//! blocks.
//!
//! These blocks compute an instruction's printed operands from its raw
//! fields, and they are where most of pi32v2's encoding cleverness lives:
//!
//! ```text
//! [ imm8  = (imm0305s << 5) | imm0812; ]
//! [ imm32 = imm1631 | (imm3247 << 16); ]
//! [ res   = ((imm0005s << 17) | (imm1631 << 1)) + inst_next; ]
//! [ imm14 = -(((imm1627 | (imm0405<<12))^0x3fff)+1); ]
//! ```
//!
//! A recursive-descent parser with SLEIGH's precedence. 88 of the 326
//! instruction forms have one of these blocks, so getting the precedence
//! right is not optional — `a | b << c` must parse as `a | (b << c)`.

use crate::ir::{Action, BinOp, Expr, SrcRef, UnOp};
use crate::parse::{is_ident, parse_int};

/// Parse a whole action block body: `a = expr; b = expr;`
pub fn parse_actions(src_text: &str, src: &SrcRef) -> Result<Vec<Action>, String> {
    let mut out = Vec::new();
    for stmt in src_text.split(';') {
        let stmt = stmt.trim();
        if stmt.is_empty() {
            continue;
        }

        // `globalset(inst_next, thenbranch)` marks context that flows to the
        // following instruction. We record it so the decoder's state machine
        // knows which context fields propagate, and carry no expression.
        if let Some(args) = stmt.strip_prefix("globalset") {
            let inner = args.trim().trim_start_matches('(').trim_end_matches(')');
            let target = inner
                .split(',')
                .nth(1)
                .map(|s| s.trim().to_string())
                .ok_or_else(|| format!("{src}: globalset wants two arguments: {stmt}"))?;
            out.push(Action {
                target,
                expr: Expr::Int(0),
                global: true,
            });
            continue;
        }

        let Some((lhs, rhs)) = stmt.split_once('=') else {
            return Err(format!("{src}: action is not an assignment: {stmt}"));
        };
        let target = lhs.trim().to_string();
        if !is_ident(&target) {
            return Err(format!(
                "{src}: action target is not an identifier: {target}"
            ));
        }
        let expr = parse_expr(rhs, src)?;
        out.push(Action {
            target,
            expr,
            global: false,
        });
    }
    Ok(out)
}

pub fn parse_expr(s: &str, src: &SrcRef) -> Result<Expr, String> {
    let toks = lex(s, src)?;
    let mut p = P { toks, pos: 0, src };
    let e = p.expr(0)?;
    if p.pos != p.toks.len() {
        return Err(format!(
            "{src}: trailing input in expression at token {}: {s}",
            p.pos
        ));
    }
    Ok(e)
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Int(i64),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
}

fn lex(s: &str, src: &SrcRef) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '<' if b.get(i + 1) == Some(&'<') => {
                out.push(Tok::Op("<<"));
                i += 2;
            }
            '>' if b.get(i + 1) == Some(&'>') => {
                out.push(Tok::Op(">>"));
                i += 2;
            }
            '+' | '-' | '*' | '/' | '|' | '&' | '^' | '~' => {
                let op: &'static str = match c {
                    '+' => "+",
                    '-' => "-",
                    '*' => "*",
                    '/' => "/",
                    '|' => "|",
                    '&' => "&",
                    '^' => "^",
                    '~' => "~",
                    _ => unreachable!(),
                };
                out.push(Tok::Op(op));
                i += 1;
            }
            c if c.is_ascii_digit() => {
                let start = i;
                // Consume 0x / 0b prefixed literals whole.
                if c == '0' && matches!(b.get(i + 1), Some('x' | 'X' | 'b' | 'B')) {
                    i += 2;
                }
                while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                let text: String = b[start..i].iter().collect();
                let v =
                    parse_int(&text).ok_or_else(|| format!("{src}: bad integer literal {text}"))?;
                out.push(Tok::Int(v));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                    i += 1;
                }
                out.push(Tok::Ident(b[start..i].iter().collect()));
            }
            _ => return Err(format!("{src}: unexpected character {c:?} in expression")),
        }
    }
    Ok(out)
}

struct P<'a> {
    toks: Vec<Tok>,
    pos: usize,
    src: &'a SrcRef,
}

/// SLEIGH's binary precedence, loosest first. Matches the C-like ordering
/// the spec relies on.
fn precedence(op: &str) -> Option<(u8, BinOp)> {
    Some(match op {
        "|" => (1, BinOp::Or),
        "^" => (2, BinOp::Xor),
        "&" => (3, BinOp::And),
        "<<" => (4, BinOp::Shl),
        ">>" => (4, BinOp::Shr),
        "+" => (5, BinOp::Add),
        "-" => (5, BinOp::Sub),
        "*" => (6, BinOp::Mul),
        "/" => (6, BinOp::Div),
        _ => return None,
    })
}

impl P<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn expr(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.unary()?;
        while let Some(Tok::Op(op)) = self.peek() {
            let Some((prec, bop)) = precedence(op) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.pos += 1;
            // Left-associative: the right side binds tighter by one level.
            let rhs = self.expr(prec + 1)?;
            lhs = Expr::Binary {
                op: bop,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(Tok::Op("-")) => {
                self.pos += 1;
                Ok(Expr::Unary {
                    op: UnOp::Neg,
                    rhs: Box::new(self.unary()?),
                })
            }
            Some(Tok::Op("~")) => {
                self.pos += 1;
                Ok(Expr::Unary {
                    op: UnOp::Not,
                    rhs: Box::new(self.unary()?),
                })
            }
            _ => self.atom(),
        }
    }

    fn atom(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(Tok::Int(v)) => {
                self.pos += 1;
                Ok(Expr::Int(v))
            }
            Some(Tok::Ident(name)) => {
                self.pos += 1;
                Ok(match name.as_str() {
                    "inst_start" => Expr::InstStart,
                    "inst_next" => Expr::InstNext,
                    _ => Expr::Var(name),
                })
            }
            Some(Tok::LParen) => {
                self.pos += 1;
                let e = self.expr(0)?;
                if self.peek() != Some(&Tok::RParen) {
                    return Err(format!("{}: unclosed parenthesis", self.src));
                }
                self.pos += 1;
                Ok(e)
            }
            other => Err(format!(
                "{}: expected a value in expression, found {other:?}",
                self.src
            )),
        }
    }
}

/// Evaluate an expression against a field-value lookup. Used by the
/// reference decoder and by tests; the generated decoder emits straight-line
/// Rust for the same expressions instead.
pub fn eval(
    e: &Expr,
    inst_start: i64,
    inst_next: i64,
    lookup: &impl Fn(&str) -> Option<i64>,
) -> Option<i64> {
    Some(match e {
        Expr::Int(v) => *v,
        Expr::Var(n) => lookup(n)?,
        Expr::InstStart => inst_start,
        Expr::InstNext => inst_next,
        Expr::Unary { op, rhs } => {
            let r = eval(rhs, inst_start, inst_next, lookup)?;
            match op {
                UnOp::Neg => r.wrapping_neg(),
                UnOp::Not => !r,
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let a = eval(lhs, inst_start, inst_next, lookup)?;
            let b = eval(rhs, inst_start, inst_next, lookup)?;
            match op {
                BinOp::Add => a.wrapping_add(b),
                BinOp::Sub => a.wrapping_sub(b),
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::Div => {
                    if b == 0 {
                        return None;
                    }
                    a.wrapping_div(b)
                }
                // Shifts are masked to 63 to match the generated decoder's
                // wrapping behaviour rather than panicking on a wide shift.
                BinOp::Shl => a.wrapping_shl((b & 63) as u32),
                BinOp::Shr => a.wrapping_shr((b & 63) as u32),
                BinOp::And => a & b,
                BinOp::Or => a | b,
                BinOp::Xor => a ^ b,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn src() -> SrcRef {
        SrcRef {
            file: "t".into(),
            line: 1,
        }
    }

    fn ev(text: &str, vars: &[(&str, i64)]) -> i64 {
        let map: HashMap<String, i64> = vars.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        let e = parse_expr(text, &src()).expect("parses");
        eval(&e, 0, 0, &|n| map.get(n).copied()).expect("evaluates")
    }

    #[test]
    fn shift_binds_tighter_than_or() {
        // The single most important precedence rule in this spec: the
        // `(hi << n) | lo` immediate-assembly idiom appears 40+ times.
        assert_eq!(ev("a | b << 4", &[("a", 0b1), ("b", 0b11)]), 0b110001);
    }

    #[test]
    fn real_imm8_assembly_from_arithops() {
        // :add regAl, #imm8 ... [ imm8 = (imm0305s << 5) | imm0812; ]
        assert_eq!(
            ev(
                "(imm0305s << 5) | imm0812",
                &[("imm0305s", 1), ("imm0812", 3)]
            ),
            35
        );
    }

    #[test]
    fn real_imm32_assembly_from_loadimm() {
        // :mov regA, #imm32 ... [ imm32 = imm1631 | (imm3247 << 16); ]
        assert_eq!(
            ev(
                "imm1631 | (imm3247 << 16)",
                &[("imm1631", 0x8000), ("imm3247", 0x01C0)]
            ),
            0x01C0_8000
        );
    }

    #[test]
    fn real_negative_imm14_from_arithops() {
        // [ imm14 = -(((imm1627 | (imm0405<<12))^0x3fff)+1); ]
        // Two's-complement of a 14-bit field: 0x3FFF -> -1.
        assert_eq!(
            ev(
                "-(((imm1627 | (imm0405<<12))^0x3fff)+1)",
                &[("imm1627", 0xFFF), ("imm0405", 0x3)]
            ),
            -1
        );
    }

    #[test]
    fn real_movs_sign_extension_from_loadimm() {
        // [ imm8 = -(((0xe0 | imm0812) ^ 0xff) + 1); ]
        assert_eq!(
            ev("-(((0xe0 | imm0812) ^ 0xff) + 1)", &[("imm0812", 0x1F)]),
            -1
        );
        assert_eq!(
            ev("-(((0xe0 | imm0812) ^ 0xff) + 1)", &[("imm0812", 0x00)]),
            -32
        );
    }

    #[test]
    fn pc_relative_targets_use_inst_next() {
        // jaddr9: [ res = ((imm0406s << 6) | (imm0812 << 1)) + inst_next; ]
        let e = parse_expr("((imm0406s << 6) | (imm0812 << 1)) + inst_next", &src()).unwrap();
        let map: HashMap<&str, i64> = [("imm0406s", 0), ("imm0812", 8)].into_iter().collect();
        let got = eval(&e, 0x30, 0x32, &|n| map.get(n).copied()).unwrap();
        assert_eq!(got, 0x32 + 16);
    }

    #[test]
    fn subtraction_is_left_associative() {
        assert_eq!(ev("10 - 3 - 2", &[]), 5);
    }

    #[test]
    fn unary_minus_before_parenthesised_group() {
        assert_eq!(ev("-(2 + 3)", &[]), -5);
    }

    #[test]
    fn xor_sits_between_or_and_and() {
        // a | b ^ c & d  ==  a | (b ^ (c & d))
        assert_eq!(
            ev(
                "a | b ^ c & d",
                &[("a", 0), ("b", 0b110), ("c", 0b011), ("d", 0b001)]
            ),
            0b111
        );
    }

    #[test]
    fn packedimm12_replication_idiom() {
        // packedimm12: [ res = (imm1623 << 24) | (imm1623 << 16) | (imm1623 << 8) | imm1623; ]
        assert_eq!(
            ev(
                "(imm1623 << 24) | (imm1623 << 16) | (imm1623 << 8) | imm1623",
                &[("imm1623", 0xAB)]
            ),
            0xABAB_ABAB_u32 as i64
        );
    }

    #[test]
    fn globalset_is_recorded_as_forward_context() {
        let acts = parse_actions(
            "thenbranch=ifcnt+1; globalset(inst_next, thenbranch); ifblock=1;",
            &src(),
        )
        .unwrap();
        assert_eq!(acts.len(), 3);
        assert!(!acts[0].global);
        assert!(acts[1].global);
        assert_eq!(acts[1].target, "thenbranch");
        assert!(!acts[2].global);
    }

    #[test]
    fn rejects_a_non_assignment_action() {
        assert!(parse_actions("imm8 << 2;", &src()).is_err());
    }

    #[test]
    fn rejects_unclosed_parenthesis() {
        assert!(parse_expr("(1 + 2", &src()).is_err());
    }
}
