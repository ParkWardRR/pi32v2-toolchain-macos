// SPDX-License-Identifier: BlueOak-1.0.0
//! `sleigh-mini` — parse the disassembly-relevant subset of Ghidra's SLEIGH
//! into a declarative IR.
//!
//! # Why this exists
//!
//! The pi32v2 ISA has no public documentation, but Quarkslab's `ghidra-jieli`
//! writes it down: ~105 KB of SLEIGH source describing 326 instruction forms.
//! A disassembler needs three of the four parts of each SLEIGH definition —
//! the bit constraints, the field extraction, and the display form — and can
//! discard the p-code semantics entirely:
//!
//! ```text
//! :add regAl, #imm8 is group=1 & ins0607=3 & regAl & imm0305s & imm0812
//!  └── display ──┘     └──────────── constraints + operands ─────────┘
//! [ imm8 = (imm0305s << 5) | imm0812; ]        <- disassembly action
//! { regAl = regAl + imm8; }                    <- p-code: not needed
//! ```
//!
//! That makes the ISA *mechanically portable*. This crate does the extraction
//! so the decoder can be generated rather than hand-transliterated, which
//! keeps it honest: it is derived from the spec, and it can be regenerated
//! when upstream changes.
//!
//! # Scope, and failing loudly
//!
//! This is not a SLEIGH implementation. It models what it needs and records
//! everything else in [`ir::Isa::skipped`] with a reason. That list is
//! expected to be non-empty — p-code bodies, address spaces and macros all
//! land there by design — but it is checked into the repository alongside the
//! IR, so an upstream change that introduces a construct we do not model
//! shows up as a reviewable diff instead of as instructions that silently
//! stopped decoding.
//!
//! Four constructs are recognised but implemented by hand in the decoder
//! rather than generated, because SLEIGH expresses them through its context
//! register and recursive subtables where an imperative language says them
//! far more directly: push/pop register-list bitmaps, `if/then/else` block
//! brackets, repeat blocks, and the parallel-execution prefix. See
//! `ROADMAP.md` §3.

pub mod expr;
pub mod ir;
pub mod parse;
pub mod preprocess;
pub mod sem;

pub use ir::Isa;

use std::path::Path;

/// Parse a SLEIGH root file and everything it `@include`s.
pub fn extract(root: &Path) -> Result<(Isa, Vec<std::path::PathBuf>), String> {
    let pre = preprocess::preprocess(root)?;
    let mut parser = parse::Parser::new();
    parser.run(&pre.lines)?;
    Ok((parser.isa, pre.files))
}

/// A short human-readable summary of an extraction, for the build log and
/// for `pi32v2ctl spec status`.
pub fn summarize(isa: &Isa) -> String {
    use std::collections::BTreeMap;
    let mut by_len: BTreeMap<usize, usize> = BTreeMap::new();
    for f in &isa.forms {
        *by_len.entry(isa.resolved_len(f)).or_default() += 1;
    }
    let mut skipped_by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &isa.skipped {
        *skipped_by_kind.entry(s.kind.as_str()).or_default() += 1;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "tokens {}  fields {}  context fields {}  attaches {}\n",
        isa.tokens.len(),
        isa.fields.len(),
        isa.context_fields.len(),
        isa.attaches.len()
    ));
    out.push_str(&format!(
        "forms {}  subtables {} ({} productions)\n",
        isa.forms.len(),
        isa.subtables.len(),
        isa.subtables
            .iter()
            .map(|s| s.productions.len())
            .sum::<usize>()
    ));
    out.push_str("instruction length distribution:\n");
    for (len, n) in &by_len {
        out.push_str(&format!("  {len} bytes  {n} forms\n"));
    }
    out.push_str("skipped (by design unless unexpected):\n");
    for (kind, n) in &skipped_by_kind {
        out.push_str(&format!("  {kind}: {n}\n"));
    }
    out
}
