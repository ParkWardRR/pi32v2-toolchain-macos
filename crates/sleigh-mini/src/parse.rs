// SPDX-License-Identifier: BlueOak-1.0.0
//! Parse preprocessed SLEIGH statements into the IR.
//!
//! The parser is deliberately strict about the constructs it claims to
//! understand and deliberately loud about the rest: anything it does not
//! model lands in `Isa::skipped` with a reason, so an upstream spec change
//! shows up as a diff in the extraction report rather than as a decoder that
//! quietly stopped covering some instructions.

use crate::expr;
use crate::ir::*;
use crate::preprocess::Line;

pub struct Parser {
    pub isa: Isa,
}

impl Parser {
    pub fn new() -> Self {
        Self {
            isa: Isa::default(),
        }
    }

    pub fn run(&mut self, lines: &[Line]) -> Result<(), String> {
        for line in lines {
            self.statement(line)?;
        }
        self.resolve_pattern_subtables();
        self.resolve_display_operands();
        Ok(())
    }

    /// Split each segment's bare identifiers into operand *fields* and
    /// invoked *subtables*.
    ///
    /// Done as a post-pass because patterns reference subtables defined
    /// later in the file, so the full name set is not known while parsing.
    ///
    /// This matters for instruction length, not just tidiness. A subtable
    /// spanning two halfwords extends the form that invokes it, and the only
    /// forms in this spec that rely on that are the two using SLEIGH's `...`
    /// operator:
    ///
    /// ```text
    /// :call jaddr23 is (group=7 & ins0612=0x2A) ... & jaddr23
    /// :goto jaddr23 is (group=7 & ins0612=0x2B) ... & jaddr23
    /// ```
    ///
    /// Every other form states its halfwords explicitly with `;`. Leaving
    /// `jaddr23` classified as a field made those two four-byte branches
    /// decode as two bytes, which desynchronises the listing after every
    /// long call or jump.
    fn resolve_pattern_subtables(&mut self) {
        let subtable_names: Vec<String> =
            self.isa.subtables.iter().map(|s| s.name.clone()).collect();
        let is_field = |n: &str| {
            self.isa
                .fields
                .iter()
                .chain(self.isa.context_fields.iter())
                .any(|f| f.name == n)
        };

        let split = |form: &mut Form| {
            for seg in &mut form.segments {
                let mut fields = Vec::new();
                for name in std::mem::take(&mut seg.operands) {
                    if !is_field(&name) && subtable_names.contains(&name) {
                        seg.subtables.push(name);
                    } else {
                        fields.push(name);
                    }
                }
                seg.operands = fields;
            }
        };

        for form in &mut self.isa.forms {
            split(form);
        }
        // Subtable productions can invoke subtables too, and their spans
        // feed the same length calculation.
        let mut tables = std::mem::take(&mut self.isa.subtables);
        for st in &mut tables {
            for form in &mut st.productions {
                split(form);
            }
        }
        self.isa.subtables = tables;
    }

    fn skip(&mut self, kind: &str, detail: impl Into<String>, src: &SrcRef) {
        self.isa.skipped.push(Skipped {
            kind: kind.to_string(),
            detail: detail.into(),
            src: src.clone(),
        });
    }

    fn statement(&mut self, line: &Line) -> Result<(), String> {
        let t = line.text.trim();

        // ── declarations we model ──────────────────────────────────────
        if t.starts_with("define token") {
            return self.define_token(t, &line.src);
        }
        if t.starts_with("define context") {
            return self.define_context(t, &line.src);
        }
        if t.starts_with("attach variables") {
            return self.attach_variables(t, &line.src);
        }
        if t.starts_with("macro ") {
            return self.define_macro(t, &line.src);
        }
        if t.starts_with("define register") {
            return self.define_register(t, &line.src);
        }

        // ── declarations a disassembler does not need ──────────────────
        for (prefix, why) in [
            ("define endian", "decoder is little-endian by construction"),
            ("define alignment", "alignment is not a decode constraint"),
            ("define space", "address spaces are a p-code concern"),
            // The 21 userops are opaque by definition: `define pcodeop` says
            // only that a name exists. Call sites are kept as
            // [crate::sem::Stmt::UserOp] so a consumer can trap on them, which
            // is all that can honestly be done with them.
            (
                "define pcodeop",
                "an opaque userop; call sites are kept by name",
            ),
            ("define bitrange", "unused by this spec"),
            ("attach names", "unused by this spec"),
            ("attach values", "unused by this spec"),
            ("with ", "unused by this spec"),
        ] {
            if t.starts_with(prefix) {
                self.skip("declaration", format!("{prefix}: {why}"), &line.src);
                return Ok(());
            }
        }

        // ── an instruction form, or a subtable production ──────────────
        if let Some(rest) = t.strip_prefix(':') {
            // `:display is pattern ...` — a root instruction.
            // A `None` here is not an error: the form was recorded as
            // skipped, with its reason, by `form`.
            if let Some(f) = self.form(rest, &line.src)? {
                self.isa.forms.push(f);
            }
            return Ok(());
        }

        // `name: display is pattern ...` — a subtable production.
        if let Some((name, rest)) = split_subtable_head(t) {
            if let Some(f) = self.form(rest, &line.src)? {
                match self.isa.subtables.iter_mut().find(|s| s.name == name) {
                    Some(st) => st.productions.push(f),
                    None => self.isa.subtables.push(Subtable {
                        name: name.to_string(),
                        productions: vec![f],
                    }),
                }
            }
            return Ok(());
        }

        self.skip(
            "unrecognised statement",
            t.chars().take(90).collect::<String>(),
            &line.src,
        );
        Ok(())
    }

    // ───────────────────────── declarations ───────────────────────────

    /// `define token instr(16) prefix = (13,15) imm0001s = (0,1) signed ... ;`
    fn define_token(&mut self, t: &str, src: &SrcRef) -> Result<(), String> {
        let body = t
            .strip_prefix("define token")
            .and_then(|s| s.strip_suffix(';'))
            .ok_or_else(|| format!("{src}: malformed define token"))?
            .trim();
        let (head, fields) = body
            .split_once(')')
            .ok_or_else(|| format!("{src}: define token has no (bits)"))?;
        let (name, bits) = head
            .split_once('(')
            .ok_or_else(|| format!("{src}: define token has no (bits)"))?;
        let name = name.trim().to_string();
        let bits: u32 = bits
            .trim()
            .parse()
            .map_err(|_| format!("{src}: token width is not a number: {bits}"))?;

        let token_index = self.isa.tokens.len();
        self.isa.tokens.push(Token {
            name,
            bits,
            src: src.clone(),
        });
        for f in parse_field_list(fields, Some(token_index), src)? {
            self.isa.fields.push(f);
        }
        Ok(())
    }

    /// `define context contextreg ifblock = (0,0) closebracket = (1,1) noflow ... ;`
    fn define_context(&mut self, t: &str, src: &SrcRef) -> Result<(), String> {
        let body = t
            .strip_prefix("define context")
            .and_then(|s| s.strip_suffix(';'))
            .ok_or_else(|| format!("{src}: malformed define context"))?
            .trim();
        // Drop the context register's name, keep the field list.
        let fields = body
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest)
            .unwrap_or("");
        for f in parse_field_list(fields, None, src)? {
            self.isa.context_fields.push(f);
        }
        Ok(())
    }

    /// `attach variables [ regA regB ] [ r0 r1 ... ];`
    fn attach_variables(&mut self, t: &str, src: &SrcRef) -> Result<(), String> {
        let body = t
            .strip_prefix("attach variables")
            .and_then(|s| s.strip_suffix(';'))
            .ok_or_else(|| format!("{src}: malformed attach variables"))?;
        let groups = bracket_groups(body);
        if groups.len() != 2 {
            return Err(format!(
                "{src}: attach variables wants two [..] groups, found {}",
                groups.len()
            ));
        }
        self.isa.attaches.push(Attach {
            fields: groups[0].split_whitespace().map(str::to_string).collect(),
            names: groups[1].split_whitespace().map(str::to_string).collect(),
            src: src.clone(),
        });
        Ok(())
    }

    /// Parse `define register offset=N size=M [ a b c ]`.
    ///
    /// `offset` and `size` may appear in either order and `size` may be
    /// omitted, defaulting to the space's word size of four bytes.
    fn define_register(&mut self, t: &str, src: &SrcRef) -> Result<(), String> {
        let head = t
            .strip_prefix("define register")
            .ok_or_else(|| format!("{src}: malformed define register"))?;
        let bracket = head
            .find('[')
            .ok_or_else(|| format!("{src}: define register without a name list"))?;
        let mut offset = None;
        let mut size = 4u8;
        for kv in head[..bracket].split_whitespace() {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let n = parse_int(v).ok_or_else(|| format!("{src}: bad {k} value {v:?}"))?;
            match k {
                "offset" => offset = Some(n as u32),
                "size" => size = n as u8,
                other => return Err(format!("{src}: unknown define register key {other:?}")),
            }
        }
        let offset = offset.ok_or_else(|| format!("{src}: define register without an offset"))?;
        let groups = bracket_groups(&head[bracket..]);
        if groups.len() != 1 {
            return Err(format!(
                "{src}: define register wants one [..] group, found {}",
                groups.len()
            ));
        }
        self.isa.registers.push(RegisterBlock {
            offset,
            size,
            names: groups[0].split_whitespace().map(str::to_string).collect(),
            src: src.clone(),
        });
        Ok(())
    }

    /// Parse `macro name(p1, p2) { body }`.
    ///
    /// Order matters: a macro must be defined before its call sites are
    /// parsed, which the specification's include order guarantees and which
    /// this relies on rather than checking, since a forward reference would
    /// surface as an unparseable call rather than as silence.
    fn define_macro(&mut self, t: &str, src: &SrcRef) -> Result<(), String> {
        let rest = t
            .strip_prefix("macro ")
            .ok_or_else(|| format!("{src}: malformed macro"))?;
        let open = rest
            .find('(')
            .ok_or_else(|| format!("{src}: macro without a parameter list"))?;
        let close = rest
            .find(')')
            .ok_or_else(|| format!("{src}: macro parameter list is not closed"))?;
        let name = rest[..open].trim().to_string();
        let params: Vec<String> = rest[open + 1..close]
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        let body = body_after(&rest[close + 1..]);
        // Macros may call earlier macros -- `push` calls `putreg` -- so expand
        // the body now, against what is already defined.
        let body = crate::sem::expand_macros(&body, &self.isa.macros)
            .map_err(|e| format!("{src}: in macro {name}: {e}"))?;
        self.isa.macros.push(crate::sem::Macro {
            name,
            params,
            body,
            src: src.clone(),
        });
        Ok(())
    }

    // ───────────────────────────── forms ──────────────────────────────

    /// Parse `<display> is <pattern> [<actions>] { <semantics> }`.
    ///
    /// Returns `Ok(None)` when the form is recognised but deliberately not
    /// modelled (recorded in `skipped`).
    fn form(&mut self, rest: &str, src: &SrcRef) -> Result<Option<Form>, String> {
        let Some((display_src, after)) = split_is(rest) else {
            self.skip(
                "form without ' is '",
                rest.chars().take(90).collect::<String>(),
                src,
            );
            return Ok(None);
        };

        let (pattern_src, action_src, semantics_src) = split_pattern_actions(after);

        // Patterns built on `epsilon` match no bits at all; they exist purely
        // to run a context side effect. The decoder implements those four
        // (next/prev/mregread/msregread) by hand — see ROADMAP.md §3.
        if pattern_src.split_whitespace().any(|w| w == "epsilon") {
            self.skip("epsilon pattern", pattern_src.trim(), src);
            return Ok(None);
        }

        let ellipsis = pattern_src.contains("...");
        let pattern_src = pattern_src.replace("...", " ");

        let mut segments = Vec::new();
        for seg_src in split_top_level(&pattern_src, ';') {
            segments.push(self.segment(&seg_src, src)?);
        }
        if segments.is_empty() {
            self.skip("empty pattern", pattern_src.trim(), src);
            return Ok(None);
        }

        let actions = match action_src {
            Some(a) => expr::parse_actions(&a, src)?,
            None => Vec::new(),
        };

        let (mnemonic, display) = parse_display(display_src);

        // The semantic body is parsed after macro expansion, since the macros
        // are statement lists and a call site is a statement position.
        let expanded = crate::sem::expand_macros(&semantics_src, &self.isa.macros)
            .map_err(|e| format!("{}:{}: {e}", src.file, src.line))?;
        let semantics = crate::sem::parse_body(&expanded)
            .map_err(|e| format!("{}:{}: {e}", src.file, src.line))?;

        Ok(Some(Form {
            mnemonic,
            display,
            segments,
            actions,
            ellipsis,
            semantics_src,
            semantics,
            src: src.clone(),
        }))
    }

    /// One `;`-separated halfword position of a pattern.
    fn segment(&mut self, s: &str, src: &SrcRef) -> Result<Segment, String> {
        let mut seg = Segment::default();
        // `&` and `|` both appear; for a *decoder* we need the conjunction of
        // equality constraints. The only disjunctions in this spec are inside
        // subtable productions that the decoder hand-implements, so treat `|`
        // as a term separator and record it.
        if s.contains('|') {
            self.skip("disjunctive pattern", s.trim(), src);
        }
        for term in s.split(['&', '|']) {
            let term = term.trim().trim_matches(|c| c == '(' || c == ')').trim();
            if term.is_empty() {
                continue;
            }
            match parse_constraint(term) {
                Some(c) => seg.constraints.push(c),
                None => {
                    // A bare identifier: an operand field, or a subtable.
                    if is_ident(term) {
                        seg.operands.push(term.to_string());
                    } else {
                        self.skip("pattern term", term, src);
                    }
                }
            }
        }
        Ok(seg)
    }

    /// Classify every bare identifier in each form's display as either a
    /// literal or an operand reference. Done after parsing, because it needs
    /// the complete field, action and subtable name sets.
    fn resolve_display_operands(&mut self) {
        let field_names: Vec<String> = self
            .isa
            .fields
            .iter()
            .chain(self.isa.context_fields.iter())
            .map(|f| f.name.clone())
            .collect();
        let subtable_names: Vec<String> =
            self.isa.subtables.iter().map(|s| s.name.clone()).collect();

        // `is_instruction` distinguishes a constructor of the root table,
        // whose first identifier is its mnemonic, from a subtable production,
        // whose display may begin with an operand and has no mnemonic at all.
        let fixup = |form: &mut Form, is_instruction: bool| {
            let action_targets: Vec<String> =
                form.actions.iter().map(|a| a.target.clone()).collect();
            let mut past_mnemonic = !is_instruction;
            for d in &mut form.display {
                let Display::Literal(text) = d else {
                    past_mnemonic = true;
                    continue;
                };
                if !is_ident(text) {
                    continue;
                }
                let at_mnemonic = !past_mnemonic && *text == form.mnemonic;
                past_mnemonic = true;
                // A mnemonic is printed text, not an operand, even when the
                // specification happens to have a *field* of the same name --
                // `bitset` is both an instruction and a context variable here,
                // and resolving the mnemonic to the variable printed the
                // instruction with no mnemonic at all.
                //
                // A mnemonic that names a *subtable* is the exception, and is
                // SLEIGH's way of making one constructor stand for a whole
                // table: `parainst` and `cdtinst` really do render their
                // subtable's text in the mnemonic's place.
                if at_mnemonic && !subtable_names.contains(text) {
                    continue;
                }
                if field_names.contains(text)
                    || subtable_names.contains(text)
                    || action_targets.contains(text)
                {
                    *d = Display::Operand(text.clone());
                }
            }
        };

        for form in &mut self.isa.forms {
            fixup(form, true);
        }
        for st in &mut self.isa.subtables {
            for form in &mut st.productions {
                fixup(form, false);
            }
        }
    }
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

// ───────────────────────────── helpers ────────────────────────────────

/// `ins0012 = (0,12)` / `imm0001s = (0,1) signed` / `closebracket = (1,1) noflow`
fn parse_field_list(s: &str, token: Option<usize>, src: &SrcRef) -> Result<Vec<Field>, String> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while let Some(eq) = rest.find('=') {
        let name = rest[..eq].trim();
        // A field name is the last whitespace-separated word before `=`.
        let name = name.split_whitespace().last().unwrap_or(name).to_string();
        let after = &rest[eq + 1..];
        let open = after
            .find('(')
            .ok_or_else(|| format!("{src}: field {name} has no (lo,hi)"))?;
        let close = after
            .find(')')
            .ok_or_else(|| format!("{src}: field {name} has no closing paren"))?;
        let (lo, hi) = after[open + 1..close]
            .split_once(',')
            .ok_or_else(|| format!("{src}: field {name} range is not lo,hi"))?;
        let lo: u32 = lo
            .trim()
            .parse()
            .map_err(|_| format!("{src}: field {name} lo is not a number"))?;
        let hi: u32 = hi
            .trim()
            .parse()
            .map_err(|_| format!("{src}: field {name} hi is not a number"))?;

        // Attributes (`signed`, `noflow`) run until the next field's name.
        //
        // Finding that boundary needs care: stopping at the next `=` would
        // leave the following field's name inside this field's attribute
        // text, and an attribute must not leak forward — `imm0001s = (0,1)
        // signed` followed by `ins0012 = (0,12)` must not mark `ins0012`
        // signed. So from the next `=`, walk back over whitespace and then
        // over that field's identifier.
        let tail = &after[close + 1..];
        let attr_end = match tail.find('=') {
            Some(eq) => {
                let bytes = tail.as_bytes();
                let mut j = eq;
                while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
                while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
                    j -= 1;
                }
                j
            }
            None => tail.len(),
        };
        let attrs = &tail[..attr_end];

        out.push(Field {
            name,
            token,
            lo: lo.min(hi),
            hi: hi.max(lo),
            signed: attrs.split_whitespace().any(|w| w == "signed"),
            noflow: attrs.split_whitespace().any(|w| w == "noflow"),
            src: src.clone(),
        });
        rest = &tail[attr_end..];
    }
    Ok(out)
}

/// Contents of each top-level `[...]` group.
fn bracket_groups(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '[' => {
                depth += 1;
                if depth == 1 {
                    cur.clear();
                }
            }
            ']' => {
                depth -= 1;
                if depth == 0 {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ if depth >= 1 => cur.push(c),
            _ => {}
        }
    }
    out
}

/// Split `name: rest` for a subtable production. Returns `None` when the
/// leading token is not a bare identifier followed by `:`.
fn split_subtable_head(t: &str) -> Option<(&str, &str)> {
    let colon = t.find(':')?;
    let name = &t[..colon];
    if name.is_empty() || !is_ident(name) {
        return None;
    }
    Some((name, &t[colon + 1..]))
}

/// Split a form on its top-level ` is `, which separates display from
/// pattern.
///
/// The display section can legitimately contain unbalanced braces — the
/// `if/then/else` forms display a literal `{` — so braces are *not* tracked
/// here. Parentheses, brackets and string literals are.
fn split_is(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut in_str = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => in_str = !in_str,
            _ if in_str => {}
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => brack += 1,
            b']' => brack -= 1,
            b' ' | b'\t' if paren == 0 && brack == 0 => {
                let rest = &s[i..];
                let trimmed = rest.trim_start();
                if let Some(after) = trimmed.strip_prefix("is") {
                    if after.starts_with([' ', '\t']) {
                        // Hand back the pattern without its leading space so
                        // callers do not each have to remember to trim.
                        return Some((&s[..i], after.trim_start()));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split the text after ` is ` into the pattern and the optional
/// disassembly-action block, discarding the `{...}` semantics.
fn split_pattern_actions(s: &str) -> (String, Option<String>, String) {
    let b = s.as_bytes();
    let mut paren = 0i32;
    let mut in_str = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'"' => in_str = !in_str,
            _ if in_str => {}
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' if paren == 0 => {
                // Actions run to the matching `]`, and the semantics follow.
                let mut depth = 0i32;
                for (j, &d) in b[i..].iter().enumerate() {
                    match d {
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return (
                                    s[..i].to_string(),
                                    Some(s[i + 1..i + j].to_string()),
                                    body_after(&s[i + j + 1..]),
                                );
                            }
                        }
                        _ => {}
                    }
                }
                return (
                    s[..i].to_string(),
                    Some(s[i + 1..].to_string()),
                    String::new(),
                );
            }
            b'{' if paren == 0 => {
                return (s[..i].to_string(), None, body_after(&s[i..]));
            }
            _ => {}
        }
    }
    (s.to_string(), None, String::new())
}

/// The contents of the first brace-delimited block in `s`, without its outer
/// braces.
///
/// Braces nest: a semantic body contains none in this specification, but
/// nesting is cheap to handle and getting it wrong would silently truncate a
/// body at its first inner `}`.
fn body_after(s: &str) -> String {
    let b = s.as_bytes();
    let Some(open) = b.iter().position(|&c| c == b'{') else {
        return String::new();
    };
    let mut depth = 0i32;
    for (i, &c) in b[open..].iter().enumerate() {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return s[open + 1..open + i].to_string();
                }
            }
            _ => {}
        }
    }
    s[open + 1..].to_string()
}

/// Split on a separator at paren/bracket/string depth zero.
fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '"' => {
                in_str = !in_str;
                cur.push(c);
            }
            _ if in_str => cur.push(c),
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            c if c == sep && depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

/// `group=7`, `ins0411!=0x10`, `thenbranch>1`, `prefix<6`.
fn parse_constraint(term: &str) -> Option<Constraint> {
    for (sym, cmp) in [
        ("!=", Cmp::Ne),
        ("<=", Cmp::Le),
        (">=", Cmp::Ge),
        ("=", Cmp::Eq),
        ("<", Cmp::Lt),
        (">", Cmp::Gt),
    ] {
        if let Some((lhs, rhs)) = term.split_once(sym) {
            let lhs = lhs.trim();
            let rhs = rhs.trim();
            if !is_ident(lhs) {
                return None;
            }
            let value = parse_int(rhs)?;
            return Some(Constraint {
                field: lhs.to_string(),
                cmp,
                value,
            });
        }
    }
    None
}

/// SLEIGH integers: decimal, `0x` hex, `0b` binary.
pub fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()?
    } else if let Some(bn) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        i64::from_str_radix(bn, 2).ok()?
    } else {
        s.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

pub fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Break a display section into literals and candidate operands.
///
/// Candidates are resolved to real operands later, once all field and
/// subtable names are known (`resolve_display_operands`).
fn parse_display(s: &str) -> (String, Vec<Display>) {
    let mut out: Vec<Display> = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();

    let flush_literal = |out: &mut Vec<Display>, cur: &mut String| {
        if !cur.is_empty() {
            out.push(Display::Literal(std::mem::take(cur)));
        }
    };

    while let Some(c) = chars.next() {
        match c {
            // A quoted string is always a literal, braces and all.
            '"' => {
                flush_literal(&mut out, &mut cur);
                let mut lit = String::new();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n == '"' {
                        break;
                    }
                    lit.push(n);
                }
                out.push(Display::Literal(lit));
            }
            // `^` is SLEIGH's concatenation operator: it joins without a
            // separator and is not itself printed.
            '^' => flush_literal(&mut out, &mut cur),
            c if c.is_ascii_alphanumeric() || c == '_' => {
                // Accumulate a full identifier so `imm0812` is not split.
                let mut id = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n.is_ascii_alphanumeric() || n == '_' {
                        id.push(n);
                        chars.next();
                    } else {
                        break;
                    }
                }
                flush_literal(&mut out, &mut cur);
                out.push(Display::Literal(id));
            }
            _ => cur.push(c),
        }
    }
    flush_literal(&mut out, &mut cur);

    // Collapse the leading whitespace SLEIGH uses between mnemonic and
    // operands, and take the first identifier-ish chunk as the mnemonic.
    let mnemonic = out
        .iter()
        .find_map(|d| match d {
            Display::Literal(t) if is_ident(t) => Some(t.clone()),
            _ => None,
        })
        .unwrap_or_default();

    (mnemonic, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> SrcRef {
        SrcRef {
            file: "t".into(),
            line: 1,
        }
    }

    #[test]
    fn splits_is_past_display_brackets() {
        let (d, p) = split_is(r#"testset "b"[regA] is group=0 & ins0412=0x00B & regA"#).unwrap();
        assert_eq!(d.trim(), r#"testset "b"[regA]"#);
        assert!(p.starts_with("group=0"));
    }

    #[test]
    fn splits_is_past_unbalanced_display_brace() {
        // The if/then/else forms display a literal `{` before ` is `.
        let (d, p) = split_is("if (regA == #imm1627s) { is group=7 & ins0411=0x83 & regA").unwrap();
        assert_eq!(d.trim(), "if (regA == #imm1627s) {");
        assert!(p.starts_with("group=7"));
    }

    #[test]
    fn splits_is_not_inside_an_identifier() {
        // A display word merely containing "is" must not split.
        assert!(split_is("list regA").is_none());
    }

    #[test]
    fn separates_pattern_from_actions_and_semantics() {
        let (pat, act, sem) =
            split_pattern_actions("group=1 & ins0607=3 & regAl [ imm8 = (imm0305s << 5); ] { x }");
        assert!(pat.contains("ins0607=3"));
        assert_eq!(act.unwrap().trim(), "imm8 = (imm0305s << 5);");
        assert_eq!(sem.trim(), "x");
    }

    #[test]
    fn pattern_with_no_actions_still_yields_its_semantics() {
        let (pat, act, sem) = split_pattern_actions("group=0 & ins0012=0x0000 { nop(); }");
        assert_eq!(pat.trim(), "group=0 & ins0012=0x0000");
        assert!(act.is_none());
        assert_eq!(sem.trim(), "nop();");
    }

    /// The display section can contain a literal `{` -- the if/then/else forms
    /// print one -- so the body must be found after the pattern, not by
    /// scanning the whole constructor for the first brace.
    #[test]
    fn a_literal_brace_in_the_display_is_not_mistaken_for_the_body() {
        let (_, _, sem) = split_pattern_actions("group=7 & ins0411=0xa1 { cres = 1; }");
        assert_eq!(sem.trim(), "cres = 1;");
    }

    /// A body is delimited by its own braces, not by the first `}` seen.
    #[test]
    fn body_extraction_respects_nesting() {
        assert_eq!(body_after(" { a; { b; } c; } tail"), " a; { b; } c; ");
        assert_eq!(body_after("no braces"), "");
    }

    #[test]
    fn counts_halfword_segments() {
        // Three segments => a 6-byte instruction.
        let segs = split_top_level("group=7 & ins0412=0x1FC & regA ; imm1631 ; imm3247", ';');
        assert_eq!(segs.len(), 3);
    }

    #[test]
    fn parses_constraints_and_radixes() {
        assert_eq!(parse_int("0x1FC"), Some(0x1FC));
        assert_eq!(parse_int("0b10"), Some(2));
        assert_eq!(parse_int("-2"), Some(-2));
        let c = parse_constraint("ins1112!=0b10").unwrap();
        assert_eq!(c.cmp, Cmp::Ne);
        assert_eq!(c.value, 2);
        let c = parse_constraint("thenbranch>1").unwrap();
        assert_eq!(c.cmp, Cmp::Gt);
    }

    #[test]
    fn parses_token_fields_with_attributes() {
        let fields = parse_field_list(
            "prefix = (13,15) imm0001s = (0,1) signed ins0012 = (0,12)",
            Some(0),
            &src(),
        )
        .unwrap();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "prefix");
        assert_eq!((fields[0].lo, fields[0].hi), (13, 15));
        assert!(!fields[0].signed);
        assert!(fields[1].signed, "imm0001s is declared signed");
        assert!(!fields[2].signed, "signed must not leak to the next field");
        assert_eq!(fields[2].name, "ins0012");
    }

    #[test]
    fn parses_noflow_context_attribute() {
        let fields = parse_field_list(
            "ifblock = (0,0) closebracket = (1,1) noflow thenbranch = (2,4)",
            None,
            &src(),
        )
        .unwrap();
        assert!(!fields[0].noflow);
        assert!(fields[1].noflow);
        assert!(!fields[2].noflow, "noflow must not leak forward");
        assert_eq!(fields[2].name, "thenbranch");
    }

    #[test]
    fn field_mask_is_positioned() {
        let f = Field {
            name: "prefix".into(),
            token: Some(0),
            lo: 13,
            hi: 15,
            signed: false,
            noflow: false,
            src: src(),
        };
        assert_eq!(f.width(), 3);
        assert_eq!(f.mask(), 0xE000);
    }

    #[test]
    fn takes_two_bracket_groups_for_attach() {
        let g = bracket_groups(" [ regAl regBl ] [ r0 r1 r2 ] ");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].split_whitespace().count(), 2);
        assert_eq!(g[1].split_whitespace().count(), 3);
    }

    #[test]
    fn display_keeps_immediate_marker_and_separators() {
        let (mnem, disp) = parse_display("add regAl, #imm8");
        assert_eq!(mnem, "add");
        let flat: String = disp
            .iter()
            .map(|d| match d {
                Display::Literal(t) | Display::Operand(t) => t.clone(),
            })
            .collect();
        assert_eq!(flat, "add regAl, #imm8");
    }

    #[test]
    fn subtable_head_split() {
        assert_eq!(
            split_subtable_head("packedimm12: imm1623 is imm1623"),
            Some(("packedimm12", " imm1623 is imm1623"))
        );
        assert!(split_subtable_head(":add regA").is_none());
    }
}
