// SPDX-License-Identifier: BlueOak-1.0.0
//! SLEIGH preprocessing: `@include`, `@define`, comment stripping, and
//! joining the physical lines of a definition into one logical line.
//!
//! Done as a separate pass so the parser only ever sees one complete
//! definition at a time with its original file and line still attached.

use crate::ir::SrcRef;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A logical line: one complete SLEIGH statement, with the source location
/// of its first physical line.
#[derive(Clone, Debug)]
pub struct Line {
    pub text: String,
    pub src: SrcRef,
}

#[derive(Debug)]
pub struct Preprocessed {
    pub lines: Vec<Line>,
    /// Files read, in order, for provenance.
    pub files: Vec<PathBuf>,
    /// `@define NAME "value"` macros, already substituted but kept for the
    /// record.
    pub defines: HashMap<String, String>,
}

pub fn preprocess(root: &Path) -> Result<Preprocessed, String> {
    let mut out = Preprocessed {
        lines: Vec::new(),
        files: Vec::new(),
        defines: HashMap::new(),
    };
    read_file(root, &mut out)?;
    Ok(out)
}

fn read_file(path: &Path, out: &mut Preprocessed) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    out.files.push(path.to_path_buf());
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    // Accumulator for a definition spread over several physical lines.
    let mut pending: Option<Line> = None;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let stripped = strip_comment(raw);
        let trimmed = stripped.trim();

        // Blank lines and whole-line comments never terminate a definition:
        // `define context` and the `if/then/else` forms both contain both.
        // A definition ends only when `complete()` says so.
        if trimmed.is_empty() {
            continue;
        }

        // Directives are always on their own physical line.
        if trimmed.starts_with('@') {
            if let Some(p) = pending.take() {
                out.lines.push(p);
            }
            handle_directive(trimmed, path, out, &fname, lineno)?;
            continue;
        }

        match &mut pending {
            Some(p) => {
                p.text.push(' ');
                p.text.push_str(trimmed);
                if is_complete(&p.text) {
                    out.lines.push(pending.take().expect("just matched Some"));
                }
            }
            None => {
                let line = Line {
                    text: trimmed.to_string(),
                    src: SrcRef {
                        file: fname.clone(),
                        line: lineno,
                    },
                };
                if is_complete(&line.text) {
                    out.lines.push(line);
                } else {
                    pending = Some(line);
                }
            }
        }
    }
    if let Some(p) = pending {
        out.lines.push(p);
    }

    // Substitute `$(NAME)` macro references now that we have the defines.
    let defines = out.defines.clone();
    for line in &mut out.lines {
        if line.text.contains("$(") {
            for (k, v) in &defines {
                line.text = line.text.replace(&format!("$({k})"), v);
            }
        }
    }
    Ok(())
}

fn handle_directive(
    line: &str,
    path: &Path,
    out: &mut Preprocessed,
    fname: &str,
    lineno: usize,
) -> Result<(), String> {
    if let Some(rest) = line.strip_prefix("@include") {
        let inc = rest.trim().trim_matches('"');
        let dir = path.parent().unwrap_or(Path::new("."));
        return read_file(&dir.join(inc), out);
    }
    if let Some(rest) = line.strip_prefix("@define") {
        let rest = rest.trim();
        let (name, value) = match rest.split_once(char::is_whitespace) {
            Some((n, v)) => (n, v.trim().trim_matches('"').to_string()),
            None => (rest, String::new()),
        };
        out.defines.insert(name.to_string(), value);
        return Ok(());
    }
    // @ifdef / @endif etc. are not used by this spec. Record and move on
    // rather than guessing.
    let _ = SrcRef {
        file: fname.to_string(),
        line: lineno,
    };
    Ok(())
}

/// Strip `#` comments, respecting string literals and the immediate marker.
///
/// `#` is overloaded in SLEIGH: it starts a comment, but it is also the
/// immediate prefix inside a display section (`mov rA, #imm8`). Two rules
/// separate them, and together they cover every line in this spec:
///
/// 1. A `#` that is the first non-whitespace character of the line is always
///    a comment — every comment in the spec is a whole-line comment.
/// 2. Otherwise `#` is an immediate marker only when immediately followed by
///    an identifier character or `-`; a trailing `# like this` has a space.
fn strip_comment(line: &str) -> String {
    if line.trim_start().starts_with('#') {
        return String::new();
    }
    let mut out = String::with_capacity(line.len());
    let mut in_str = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_str = !in_str;
                out.push(c);
            }
            '#' if !in_str => match chars.peek() {
                Some(&n) if n.is_alphanumeric() || n == '_' || n == '-' => out.push(c),
                _ => break,
            },
            _ => out.push(c),
        }
    }
    out
}

/// Is this accumulated text one complete SLEIGH statement?
///
/// Counting braces naively does not work, and getting this wrong is not a
/// cosmetic failure: a statement judged complete too early or too late makes
/// the parser swallow the *following* definitions, silently dropping
/// instructions from the decoder.
///
/// The trap is that a display section may contain an unbalanced literal
/// brace. All 25 `if/then/else` forms do:
///
/// ```text
/// :if (regA == #imm1627s) { is group=7 & ins0411=0x83 & regA ; ...
/// //                      ^ printed literally, never closed
/// { if (regA != imm1627s) goto <else>; ... }
/// // ^ the actual semantic body
/// ```
///
/// So braces are only counted from the start of the *semantic body*, which
/// begins at the first `{` after the statement's top-level ` is `. Strings
/// and the `[...]` action block are skipped, and parenthesised pattern
/// groups do not confuse the search.
fn is_complete(text: &str) -> bool {
    // An open `[` or `(` means the statement cannot have ended yet. This
    // guard matters most for the multi-line disassembly-action blocks: their
    // contents are full of `;`, and without it the `;` rule below fires in
    // the middle of one.
    let (paren, brack) = open_depths(text);
    if paren > 0 || brack > 0 {
        return false;
    }

    let body_search_from = top_level_is(text).unwrap_or(0);

    if let Some(open) = find_body_open(&text[body_search_from..]) {
        let from = body_search_from + open;
        let mut depth = 0i32;
        let mut in_str = false;
        for c in text[from..].chars() {
            match c {
                '"' => in_str = !in_str,
                _ if in_str => {}
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
        return false;
    }

    // No semantic body yet: a plain declaration, complete at its `;`.
    text.trim_end().ends_with(';')
}

/// Net unclosed `(` and `[` depth, ignoring string literals.
fn open_depths(s: &str) -> (i32, i32) {
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut in_str = false;
    for c in s.chars() {
        match c {
            '"' => in_str = !in_str,
            _ if in_str => {}
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => brack += 1,
            ']' => brack -= 1,
            _ => {}
        }
    }
    (paren.max(0), brack.max(0))
}

/// Byte index just past a top-level ` is ` separator, if present.
fn top_level_is(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut in_str = false;
    for i in 0..b.len() {
        match b[i] {
            b'"' => in_str = !in_str,
            _ if in_str => {}
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => brack += 1,
            b']' => brack -= 1,
            b' ' | b'\t' if paren == 0 && brack == 0 => {
                let rest = s[i..].trim_start();
                if let Some(after) = rest.strip_prefix("is") {
                    if after.starts_with([' ', '\t']) {
                        return Some(s.len() - after.len());
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Index of the `{` that opens a semantic body, skipping strings and the
/// `[...]` disassembly-action block.
fn find_body_open(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut in_str = false;
    let mut brack = 0i32;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'"' => in_str = !in_str,
            _ if in_str => {}
            b'[' => brack += 1,
            b']' => brack -= 1,
            b'{' if brack == 0 => return Some(i),
            _ => {}
        }
    }
    None
}
