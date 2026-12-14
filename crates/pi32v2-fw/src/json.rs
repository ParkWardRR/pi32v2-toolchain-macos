// SPDX-License-Identifier: BlueOak-1.0.0
//! Just enough JSON to emit the shapes this crate emits.
//!
//! Every other crate in this workspace has no runtime dependencies, and the
//! reason is in `README.md`'s supply-chain section rather than in taste: a
//! tool whose job is to tell you what is in an untrusted firmware image is a
//! poor place to add transitive dependencies. Serialising six fixed record
//! types is less code than vendoring a serialiser, so here it is.
//!
//! This is a *writer*, not a format: there is no parser, no `Value` type and
//! no reflection. A caller builds objects and arrays by pushing fields.
//! Strings are escaped per RFC 8259 — the control-character and `\u00XX`
//! cases included, because firmware strings contain raw bytes and a region
//! map that emits invalid JSON on a stray `0x01` is worse than no JSON.
//!
//! Floating-point fields are written through [`Writer::f64_field`], which
//! rounds to four decimal places. Scores in this crate are measurements with
//! two or three significant figures of meaning; printing them to seventeen
//! would be dressing a heuristic up as a constant of nature.

/// Builds a JSON document.
#[derive(Default)]
pub struct Writer {
    out: String,
    /// Whether the current container already has a member, per nesting level.
    stack: Vec<bool>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    /// The finished document.
    pub fn finish(self) -> String {
        self.out
    }

    fn comma(&mut self) {
        if let Some(seen) = self.stack.last_mut() {
            if *seen {
                self.out.push(',');
            } else {
                *seen = true;
            }
        }
    }

    fn key(&mut self, k: &str) {
        self.comma();
        escape(k, &mut self.out);
        self.out.push(':');
    }

    pub fn begin_object(&mut self) {
        self.comma();
        self.out.push('{');
        self.stack.push(false);
    }
    pub fn end_object(&mut self) {
        self.out.push('}');
        self.stack.pop();
    }
    pub fn begin_array(&mut self) {
        self.comma();
        self.out.push('[');
        self.stack.push(false);
    }
    pub fn end_array(&mut self) {
        self.out.push(']');
        self.stack.pop();
    }

    /// Start an object that is a named member of the enclosing object.
    pub fn object_field(&mut self, k: &str) {
        self.key(k);
        self.out.push('{');
        self.stack.push(false);
    }
    /// Start an array that is a named member of the enclosing object.
    pub fn array_field(&mut self, k: &str) {
        self.key(k);
        self.out.push('[');
        self.stack.push(false);
    }

    pub fn str_field(&mut self, k: &str, v: &str) {
        self.key(k);
        escape(v, &mut self.out);
    }
    pub fn u64_field(&mut self, k: &str, v: u64) {
        self.key(k);
        self.out.push_str(&v.to_string());
    }
    pub fn i64_field(&mut self, k: &str, v: i64) {
        self.key(k);
        self.out.push_str(&v.to_string());
    }
    pub fn bool_field(&mut self, k: &str, v: bool) {
        self.key(k);
        self.out.push_str(if v { "true" } else { "false" });
    }
    /// A float, rounded to four decimals. A non-finite value is written as
    /// `null`, because JSON has no spelling for it and emitting `NaN` would
    /// produce a document nothing can read.
    pub fn f64_field(&mut self, k: &str, v: f64) {
        self.key(k);
        if v.is_finite() {
            self.out.push_str(&format!("{:.4}", v));
        } else {
            self.out.push_str("null");
        }
    }
    /// An address, as a `0x`-prefixed string.
    ///
    /// A string rather than a number on purpose: a 32-bit address is exact in
    /// a JSON number, but every consumer of this output is reading it beside
    /// a disassembly listing, and `"0x02000120"` greps.
    pub fn addr_field(&mut self, k: &str, v: u32) {
        self.key(k);
        escape(&format!("{v:#010x}"), &mut self.out);
    }

    pub fn str_item(&mut self, v: &str) {
        self.comma();
        escape(v, &mut self.out);
    }
    pub fn u64_item(&mut self, v: u64) {
        self.comma();
        self.out.push_str(&v.to_string());
    }
    pub fn addr_item(&mut self, v: u32) {
        self.comma();
        escape(&format!("{v:#010x}"), &mut self.out);
    }
}

/// Write `s` as a JSON string literal, quotes included.
pub fn escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commas_land_between_members_and_nowhere_else() {
        let mut w = Writer::new();
        w.begin_object();
        w.str_field("a", "1");
        w.u64_field("b", 2);
        w.array_field("c");
        w.u64_item(3);
        w.u64_item(4);
        w.end_array();
        w.object_field("d");
        w.bool_field("e", true);
        w.end_object();
        w.end_object();
        assert_eq!(w.finish(), r#"{"a":"1","b":2,"c":[3,4],"d":{"e":true}}"#);
    }

    #[test]
    fn an_empty_container_is_still_valid() {
        let mut w = Writer::new();
        w.begin_object();
        w.array_field("empty");
        w.end_array();
        w.object_field("also");
        w.end_object();
        w.end_object();
        assert_eq!(w.finish(), r#"{"empty":[],"also":{}}"#);
    }

    #[test]
    fn control_bytes_from_a_firmware_string_do_not_produce_invalid_json() {
        let mut s = String::new();
        escape("bell\u{7}nul-ish\u{1}\"quoted\"\\back", &mut s);
        assert_eq!(s, r#""bell\u0007nul-ish\u0001\"quoted\"\\back""#);
    }

    #[test]
    fn the_usual_escapes_use_their_short_forms() {
        let mut s = String::new();
        escape("a\nb\tc\rd\u{8}e\u{c}f", &mut s);
        assert_eq!(s, r#""a\nb\tc\rd\be\ff""#);
    }

    #[test]
    fn floats_are_rounded_and_non_finite_becomes_null() {
        let mut w = Writer::new();
        w.begin_object();
        w.f64_field("lift", 1.333333333);
        w.f64_field("nan", f64::NAN);
        w.f64_field("inf", f64::INFINITY);
        w.end_object();
        assert_eq!(w.finish(), r#"{"lift":1.3333,"nan":null,"inf":null}"#);
    }

    #[test]
    fn addresses_are_zero_padded_strings() {
        let mut w = Writer::new();
        w.begin_object();
        w.addr_field("at", 0x0200_0120);
        w.array_field("targets");
        w.addr_item(0x12);
        w.end_array();
        w.end_object();
        assert_eq!(
            w.finish(),
            r#"{"at":"0x02000120","targets":["0x00000012"]}"#
        );
    }
}
