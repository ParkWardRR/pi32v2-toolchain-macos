// SPDX-License-Identifier: BlueOak-1.0.0
//! Generate the pi32v2 decode tables from the committed IR.
//!
//! Two artefacts come out of this, and the split is deliberate:
//!
//! * **matching is data** — a `FORMS` table of (mask, value) pairs per
//!   halfword plus a 256-way bucket index per group, so selecting a form is
//!   a handful of compares with no generated control flow to audit;
//! * **rendering is code** — one match arm per form, each carrying the
//!   SLEIGH file and line it came from in a comment, so any printed operand
//!   can be traced back to the spec line that specifies it.
//!
//! Running as a build script rather than a committed generator means the
//! tables cannot drift from the IR they claim to be derived from.

use sleigh_mini::ir::{BinOp, Cmp, Display, Expr, Form, Isa, UnOp};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// The bucket index uses halfword-0 bits 4..=11. Measured against the real
/// spec this keeps group 7's 215 forms down to at most 13 candidates per
/// bucket (mean 1.3), which is what makes a linear scan inside a bucket the
/// right answer.
const BUCKET_LO: u32 = 4;
const BUCKET_BITS: u32 = 8;
const BUCKET_COUNT: usize = 1 << BUCKET_BITS;

fn main() {
    let isa_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("isa/pi32v2.isa.json");
    println!("cargo:rerun-if-changed={}", isa_path.display());
    println!("cargo:rerun-if-changed=build.rs");

    let text = std::fs::read_to_string(&isa_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", isa_path.display()));
    let isa: Isa = serde_json::from_str(&text).expect("IR does not match the current ir.rs schema");

    let generator = Generator::new(&isa);
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("decode_tables.rs");
    std::fs::write(&out, generator.emit()).expect("cannot write decode_tables.rs");
}

/// A form reduced to what the decoder needs at run time.
struct Compiled<'a> {
    id: usize,
    form: &'a Form,
    group: u8,
    len: usize,
    masks: [u16; 3],
    values: [u16; 3],
    /// Non-equality constraints (`>`, `>=`, …). Only six exist in the whole
    /// spec, all on token fields in the stack and move categories.
    extra: Vec<(String, Cmp, i64)>,
    specificity: u32,
    /// One guard per invoked subtable: the form matches only if at least one
    /// of the subtable's productions can match.
    guards: Vec<Guard>,
}

/// A subtable's alternatives, as (mask, value) per halfword.
///
/// Without these the decoder is too permissive, and silently so. A form
/// whose only constraint on a halfword comes from a subtable — for instance
/// `or [eregA+offset], #packedimm12`, whose halfword-1 bits are entirely
/// described by `packedimm12` — would match any halfword at all, including
/// ones for which the subtable has no production. SLEIGH rejects the form in
/// that case; so must we. Observed consequence of getting this wrong: the
/// encoding `0c ff 3f 02` decoded as a 4-byte `or` that Ghidra does not
/// recognise at all, desynchronising the listing after it.
struct Guard {
    name: String,
    alternatives: Vec<([u16; 3], [u16; 3])>,
}

impl Compiled<'_> {
    fn len_u8(&self) -> u8 {
        self.len as u8
    }
}

struct Generator<'a> {
    isa: &'a Isa,
    compiled: Vec<Compiled<'a>>,
    /// Register-name lists, deduplicated: `attach variables` groups.
    attach_tables: Vec<Vec<String>>,
    attach_of_field: BTreeMap<String, usize>,
}

impl<'a> Generator<'a> {
    fn new(isa: &'a Isa) -> Self {
        // Deduplicate the attach tables; eight groups share far fewer
        // distinct name lists.
        let mut attach_tables: Vec<Vec<String>> = Vec::new();
        let mut attach_of_field = BTreeMap::new();
        for a in &isa.attaches {
            let idx = match attach_tables.iter().position(|t| *t == a.names) {
                Some(i) => i,
                None => {
                    attach_tables.push(a.names.clone());
                    attach_tables.len() - 1
                }
            };
            for f in &a.fields {
                attach_of_field.insert(f.clone(), idx);
            }
        }

        let mut compiled = Vec::new();
        for form in &isa.forms {
            // The four dispatch roots (`:^parainst`, `:^cdtinst`) constrain
            // only context, never bits. They are the instruction-stream
            // state machine, hand-written in pi32v2-dis; see ROADMAP.md §3.
            let Some(group) = form_group(form) else {
                continue;
            };

            let mut masks = [0u16; 3];
            let mut values = [0u16; 3];
            let mut extra = Vec::new();
            let mut ok = true;

            for (seg_idx, seg) in form.segments.iter().enumerate() {
                if seg_idx >= 3 {
                    ok = false;
                    break;
                }
                for c in &seg.constraints {
                    let Some(field) = isa.field(&c.field) else {
                        continue;
                    };
                    // Context fields are not bits in the instruction.
                    let Some(tok) = field.token else { continue };
                    if tok >= 3 {
                        ok = false;
                        break;
                    }
                    match c.cmp {
                        Cmp::Eq => {
                            let m = field.mask() as u16;
                            masks[tok] |= m;
                            values[tok] |= ((c.value as u64) << field.lo) as u16 & m;
                        }
                        other => extra.push((c.field.clone(), other, c.value)),
                    }
                }
            }
            if !ok {
                continue;
            }

            // Subtable guards. A form's own constraints are often not enough
            // to reject an encoding: `or [eregA+offset], #packedimm12`
            // constrains halfword 1 only *through* the `packedimm12`
            // subtable, which has no production for every bit pattern. A
            // guard is the disjunction of that subtable's productions; if
            // none of them match, SLEIGH does not recognise the encoding
            // and neither do we.
            let mut guards = Vec::new();
            for seg in form.segments.iter() {
                for name in &seg.subtables {
                    let Some(st) = isa.subtable(name) else {
                        continue;
                    };
                    let mut alternatives = Vec::new();
                    let mut trivial = false;
                    for prod in &st.productions {
                        let mut pm = [0u16; 3];
                        let mut pv = [0u16; 3];
                        for pseg in &prod.segments {
                            for c in &pseg.constraints {
                                if c.cmp != Cmp::Eq {
                                    continue;
                                }
                                let Some(field) = isa.field(&c.field) else {
                                    continue;
                                };
                                // Only token bits constrain an encoding;
                                // context fields are carried by the stream.
                                let Some(tok) = field.token else { continue };
                                // No shift by the invocation segment: SLEIGH
                                // field names already name their token, and
                                // `instr2` *is* halfword 1. `packedimm12`
                                // constrains `imm2427`, declared in `instr2`,
                                // so it applies to halfword 1 however the
                                // subtable is reached.
                                if tok >= 3 {
                                    continue;
                                }
                                let m = field.mask() as u16;
                                pm[tok] |= m;
                                pv[tok] |= ((c.value as u64) << field.lo) as u16 & m;
                            }
                        }
                        if pm == [0, 0, 0] {
                            // A production with no bit constraints always
                            // matches, so the guard cannot reject anything.
                            trivial = true;
                            break;
                        }
                        alternatives.push((pm, pv));
                    }
                    if !trivial && !alternatives.is_empty() {
                        guards.push(Guard {
                            name: name.clone(),
                            alternatives,
                        });
                    }
                }
            }

            let specificity = masks.iter().map(|m| m.count_ones()).sum::<u32>()
                // A form with explicit range checks or subtable guards is
                // more specific than an otherwise identical one without.
                + extra.len() as u32
                + guards.len() as u32;

            compiled.push(Compiled {
                id: compiled.len(),
                form,
                group,
                len: isa.resolved_len(form),
                masks,
                values,
                extra,
                specificity,
                guards,
            });
        }

        // Most-specific-first, so a linear scan within a bucket reproduces
        // SLEIGH's "most constrained pattern wins" rule. Ties break on
        // source order, which is how SLEIGH itself resolves them.
        compiled.sort_by(|a, b| {
            b.specificity
                .cmp(&a.specificity)
                .then_with(|| a.id.cmp(&b.id))
        });
        for (i, c) in compiled.iter_mut().enumerate() {
            c.id = i;
        }

        Self {
            isa,
            compiled,
            attach_tables,
            attach_of_field,
        }
    }

    fn emit(&self) -> String {
        let mut s = String::with_capacity(1 << 20);
        s.push_str(&self.emit_header());
        s.push_str(&self.emit_attach_tables());
        s.push_str(&self.emit_forms());
        s.push_str(&self.emit_buckets());
        s.push_str(&self.emit_len_hints());
        s.push_str(&self.emit_render());
        s
    }

    /// A length hint keyed on the *high byte* of halfword 0.
    ///
    /// The high byte carries the `prefix` field (bits 13..=15) and the top
    /// half of the bucket index, which between them pin the length for all
    /// but two of the 256 possible values. That makes instruction length
    /// computable by a single table lookup for ~99 % of encodings, which is
    /// what the NEON bulk path in `pi32v2-dis::bulk` vectorises: sixteen
    /// lookups per `vqtbl1q_u8`.
    ///
    /// `0` means genuinely ambiguous — two forms with different lengths
    /// share this high byte — and the caller must fall back to a full
    /// decode. Measured against the real spec: 220 values resolved by a
    /// matching form, 34 with no candidate at all (length 2, an unknown
    /// encoding), 2 ambiguous.
    fn emit_len_hints(&self) -> String {
        let mut table = [0u8; 256];
        let mut resolved = 0usize;
        let mut none = 0usize;
        let mut ambiguous = 0usize;

        for (h, slot) in table.iter_mut().enumerate() {
            let prefix = (h >> 5) as u8;
            let group = match prefix {
                0..=5 => prefix,
                6 => 0,
                _ => 7,
            };
            // Which forms stay consistent with bits 8..=15 of halfword 0?
            let mut lens = Vec::new();
            for c in self.compiled.iter().filter(|c| c.group == group) {
                let known_mask = ((c.masks[0] >> 8) & 0xFF) as usize;
                let known_val = ((c.values[0] >> 8) & 0xFF) as usize;
                if known_mask & (known_val ^ h) != 0 {
                    continue;
                }
                if !lens.contains(&c.len) {
                    lens.push(c.len);
                }
            }
            match lens.len() {
                // No form can match: an unknown encoding, which the decoder
                // reports as two bytes so a sweep realigns.
                0 => {
                    *slot = 2;
                    none += 1;
                }
                1 => {
                    *slot = lens[0] as u8;
                    resolved += 1;
                }
                _ => {
                    *slot = 0;
                    ambiguous += 1;
                }
            }
        }

        // A length is only *sound* from the high byte alone when two things
        // hold: every consistent form has the same length, and at least one
        // of them is guaranteed to match whatever the remaining bits are.
        // Without the second condition the table is wrong exactly where it
        // matters — an encoding no form matches decodes as two bytes
        // (unknown), not as the length its neighbours would have had.
        //
        // Measured: that leaves 20 high bytes resolved by a form plus 34
        // with no candidate at all, so 54 of 256. A length-only prefilter
        // therefore cannot replace decoding, and this table is not used to
        // compute boundaries. It is kept because it describes the ISA's
        // shape and is what the GPU sweep uses for coarse classification.
        let mut sound = [0u8; 256];
        let mut sound_count = 0usize;
        for (h, slot) in sound.iter_mut().enumerate() {
            let prefix = (h >> 5) as u8;
            let group = match prefix {
                0..=5 => prefix,
                6 => 0,
                _ => 7,
            };
            let consistent: Vec<&Compiled> = self
                .compiled
                .iter()
                .filter(|c| c.group == group)
                .filter(|c| {
                    let km = ((c.masks[0] >> 8) & 0xFF) as usize;
                    let kv = ((c.values[0] >> 8) & 0xFF) as usize;
                    km & (kv ^ h) == 0
                })
                .collect();

            let mut lens: Vec<u8> = Vec::new();
            for c in &consistent {
                if !lens.contains(&c.len_u8()) {
                    lens.push(c.len_u8());
                }
            }
            // Unconditional given the high byte: constrains nothing else.
            let has_unconditional = consistent.iter().any(|c| {
                c.masks[0] & 0x00FF == 0 && c.masks[1] == 0 && c.masks[2] == 0 && c.extra.is_empty()
            });

            if consistent.is_empty() {
                *slot = 2;
                sound_count += 1;
            } else if lens.len() == 1 && has_unconditional {
                *slot = lens[0];
                sound_count += 1;
            } else {
                *slot = 0;
            }
        }

        let mut s = String::new();
        let _ = writeln!(
            s,
            "/// Instruction length implied by the *high byte* of halfword 0,\n\
             /// where that implication is provably sound; `0` means a full decode\n\
             /// is required.\n\
             ///\n\
             /// Soundness needs more than \"all candidate forms agree on a length\":\n\
             /// it also needs some form to be guaranteed to match, because an\n\
             /// encoding that matches nothing is two bytes (unknown) regardless of\n\
             /// what its neighbours decode to. Dropping that second condition gives\n\
             /// {resolved} apparently-resolved entries of which many are wrong.\n\
             ///\n\
             /// With it: {sound_count} of 256 sound ({none} because no form can match at\n\
             /// all, {ambiguous} ambiguous even on length). That is too few to skip\n\
             /// decoding, so boundaries are always computed by the real decoder;\n\
             /// see `pi32v2-dis::bulk`."
        );
        s.push_str("pub static LEN_BY_HIGH_BYTE: [u8; 256] = [");
        for (i, v) in sound.iter().enumerate() {
            if i % 32 == 0 {
                s.push_str("\n    ");
            }
            let _ = write!(s, "{v},");
        }
        s.push_str("\n];\n\n");
        let _ = writeln!(
            s,
            "/// How many high bytes imply a length soundly. See [`LEN_BY_HIGH_BYTE`].\n\
             pub const LEN_SOUND: usize = {sound_count};\n"
        );
        let _ = writeln!(
            s,
            "/// How many would be resolved by the unsound \"all forms agree\" rule.\n\
             /// Recorded so the gap stays visible: {resolved} against {sound_count}.\n\
             pub const LEN_RESOLVED_UNSOUND: usize = {resolved};\n"
        );
        s
    }

    fn emit_header(&self) -> String {
        let p = &self.isa.provenance;
        let mut s = String::new();
        s.push_str("// @generated by pi32v2-isa/build.rs — DO NOT EDIT.\n");
        s.push_str("//\n// Derived from the pi32v2 SLEIGH specification:\n");
        let _ = writeln!(s, "//   upstream {}", p.upstream);
        let _ = writeln!(s, "//   commit   {}", p.commit);
        let _ = writeln!(
            s,
            "//   sources  {} files, {} bytes",
            p.sources.len(),
            p.sources.iter().map(|x| x.bytes).sum::<usize>()
        );
        s.push_str("//\n// ghidra-jieli is Apache-2.0; see NOTICE.md.\n\n");
        let _ = writeln!(s, "pub const SPEC_COMMIT: &str = {:?};", p.commit);
        // The per-file hashes, as data rather than as a comment. They let a
        // Ghidra installation be checked against the exact specification
        // these tables were generated from, with no network and no clone.
        //
        // This matters more than it looks. Every three-way comparison
        // against Ghidra rests on the premise that Ghidra is reading the
        // same specification; without these the premise is assumed. It was
        // assumed once here, and the module turned out to be installed from
        // an unrecorded revision -- byte-identical as it happened, but
        // nobody had checked.
        s.push_str(
            "\n/// A specification source file these tables were generated from.\n\
             #[derive(Clone, Copy, Debug)]\n\
             pub struct SpecSource {\n\
             \x20   pub file: &'static str,\n\
             \x20   pub sha256: &'static str,\n\
             \x20   pub bytes: usize,\n\
             }\n\n",
        );
        let _ = writeln!(
            s,
            "pub static SPEC_SOURCES: [SpecSource; {}] = [",
            p.sources.len()
        );
        for src in &p.sources {
            let _ = writeln!(
                s,
                "    SpecSource {{ file: {:?}, sha256: {:?}, bytes: {} }},",
                src.file, src.sha256, src.bytes
            );
        }
        s.push_str("];\n\n");
        let _ = writeln!(s, "pub const BUCKET_LO: u32 = {BUCKET_LO};");
        let _ = writeln!(s, "pub const BUCKET_BITS: u32 = {BUCKET_BITS};");
        let _ = writeln!(s, "pub const BUCKET_COUNT: usize = {BUCKET_COUNT};\n");
        s
    }

    fn emit_attach_tables(&self) -> String {
        let mut s = String::new();
        s.push_str("/// Register-name lists from `attach variables`, deduplicated.\n");
        let _ = writeln!(
            s,
            "pub static ATTACH: [&[&str]; {}] = [",
            self.attach_tables.len()
        );
        for t in &self.attach_tables {
            let names: Vec<String> = t.iter().map(|n| format!("{n:?}")).collect();
            let _ = writeln!(s, "    &[{}],", names.join(", "));
        }
        s.push_str("];\n\n");
        s
    }

    fn emit_forms(&self) -> String {
        let mut s = String::new();
        s.push_str(
            "/// One decodable instruction form. `masks`/`values` are per halfword;\n\
             /// a form matches when `(hw[i] & masks[i]) == values[i]` for every\n\
             /// halfword it covers, and every `Extra` predicate holds.\n",
        );
        s.push_str(
            "#[derive(Clone, Copy, Debug)]\npub struct FormDef {\n    \
             pub mnemonic: &'static str,\n    \
             pub len: u8,\n    \
             pub masks: [u16; 3],\n    \
             pub values: [u16; 3],\n    \
             pub specificity: u16,\n    \
             pub extra: &'static [Extra],\n    \
             /// One entry per invoked subtable. The form matches only if every\n    \
             /// entry has at least one matching alternative.\n    \
             pub guards: &'static [Guard],\n    \
             pub src: &'static str,\n}\n\n",
        );
        s.push_str(
            "/// A non-equality range check. Six of these exist in the whole spec.\n\
             #[derive(Clone, Copy, Debug)]\npub struct Extra {\n    \
             pub token: u8,\n    pub lo: u8,\n    pub hi: u8,\n    \
             pub signed: bool,\n    pub cmp: ExtraCmp,\n    pub value: i64,\n}\n\n",
        );
        s.push_str(
            "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum ExtraCmp { Ne, Lt, Le, Gt, Ge }\n\n",
        );
        s.push_str(
            "/// An invoked subtable's alternatives. At least one must match, or the\n\
             /// enclosing form does not match either -- SLEIGH will not select a form\n\
             /// whose subtable has no applicable production.\n\
             #[derive(Clone, Copy, Debug)]\npub struct Guard {\n    \
             pub name: &'static str,\n    \
             pub alternatives: &'static [([u16; 3], [u16; 3])],\n}\n\n",
        );

        let _ = writeln!(
            s,
            "pub static FORMS: [FormDef; {}] = [",
            self.compiled.len()
        );
        for c in &self.compiled {
            let extras: Vec<String> = c
                .extra
                .iter()
                .filter_map(|(name, cmp, val)| {
                    let f = self.isa.field(name)?;
                    let tok = f.token?;
                    let cmp = match cmp {
                        Cmp::Ne => "Ne",
                        Cmp::Lt => "Lt",
                        Cmp::Le => "Le",
                        Cmp::Gt => "Gt",
                        Cmp::Ge => "Ge",
                        Cmp::Eq => return None,
                    };
                    Some(format!(
                        "Extra {{ token: {tok}, lo: {}, hi: {}, signed: {}, cmp: ExtraCmp::{cmp}, value: {val} }}",
                        f.lo, f.hi, f.signed
                    ))
                })
                .collect();
            let guards: Vec<String> = c
                .guards
                .iter()
                .map(|g| {
                    let alts: Vec<String> = g
                        .alternatives
                        .iter()
                        .map(|(m, v)| {
                            format!(
                                "([{:#06x},{:#06x},{:#06x}],[{:#06x},{:#06x},{:#06x}])",
                                m[0], m[1], m[2], v[0], v[1], v[2]
                            )
                        })
                        .collect();
                    format!(
                        "Guard {{ name: {:?}, alternatives: &[{}] }}",
                        g.name,
                        alts.join(", ")
                    )
                })
                .collect();
            let _ = writeln!(s, "    // [{}] group {} — {}", c.id, c.group, c.form.src);
            let _ = writeln!(
                s,
                "    FormDef {{ mnemonic: {:?}, len: {}, masks: [{:#06x}, {:#06x}, {:#06x}], values: [{:#06x}, {:#06x}, {:#06x}], specificity: {}, extra: &[{}], guards: &[{}], src: {:?} }},",
                c.form.mnemonic,
                c.len,
                c.masks[0],
                c.masks[1],
                c.masks[2],
                c.values[0],
                c.values[1],
                c.values[2],
                c.specificity,
                extras.join(", "),
                guards.join(", "),
                c.form.src.to_string(),
            );
        }
        s.push_str("];\n\n");
        s
    }

    fn emit_buckets(&self) -> String {
        // For each group, for each value of halfword-0 bits 4..=11, the form
        // ids that could still match. Built by construction rather than
        // guessed, so a form can never be missed by the index.
        let mut per_group: Vec<Vec<Vec<u16>>> = vec![vec![Vec::new(); BUCKET_COUNT]; 8];
        let bucket_mask = ((1u16 << BUCKET_BITS) - 1) << BUCKET_LO;
        for c in &self.compiled {
            let bm = (c.masks[0] & bucket_mask) >> BUCKET_LO;
            let bv = (c.values[0] & bucket_mask) >> BUCKET_LO;
            // `idx` is the bucket's *value*, not merely its position: the
            // test is whether that value is consistent with the form's
            // halfword-0 constraint.
            for (idx, slot) in per_group[c.group as usize].iter_mut().enumerate() {
                if (idx as u16) & bm == bv {
                    slot.push(c.id as u16);
                }
            }
        }

        let mut s = String::new();
        s.push_str(
            "/// Candidate form ids per (group, halfword-0 bits 4..=11), ordered\n\
             /// most-specific-first so the first match wins.\n",
        );
        let _ = writeln!(s, "pub static BUCKETS: [[&[u16]; BUCKET_COUNT]; 8] = [");
        for (g, group) in per_group.iter().enumerate() {
            let _ = writeln!(s, "    // group {g}");
            s.push_str("    [");
            for ids in group.iter() {
                if ids.is_empty() {
                    s.push_str("&[],");
                } else {
                    let list: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
                    let _ = write!(s, "&[{}],", list.join(","));
                }
            }
            s.push_str("],\n");
        }
        s.push_str("];\n\n");

        // The same candidate lists again, but with each candidate's
        // halfword-0 mask and value stored *contiguously* rather than behind
        // an index into FORMS.
        //
        // This is what makes the inner match loop vectorisable: eight masks
        // and eight values load as two `uint16x8_t`, and one AND-and-compare
        // tests eight forms at once. Going through `FORMS[id]` would make
        // every candidate a dependent load and defeat it.
        let mut ids: Vec<u16> = Vec::new();
        let mut m0: Vec<u16> = Vec::new();
        let mut v0: Vec<u16> = Vec::new();
        let mut spans: Vec<(u32, u16)> = Vec::with_capacity(8 * BUCKET_COUNT);
        for group in per_group.iter() {
            for bucket in group.iter() {
                let start = ids.len() as u32;
                for &id in bucket {
                    let f = &self.compiled[id as usize];
                    ids.push(id);
                    m0.push(f.masks[0]);
                    v0.push(f.values[0]);
                }
                spans.push((start, bucket.len() as u16));
            }
        }

        s.push_str(
            "/// Flattened candidate lists: `(start, count)` into [`CAND_IDS`],\n\
             /// [`CAND_M0`] and [`CAND_V0`], indexed by `group * BUCKET_COUNT + bucket`.\n",
        );
        let _ = writeln!(
            s,
            "pub static CAND_SPANS: [(u32, u16); {}] = [",
            spans.len()
        );
        for (i, (st, n)) in spans.iter().enumerate() {
            if i % 8 == 0 {
                s.push_str("\n    ");
            }
            let _ = write!(s, "({st},{n}),");
        }
        s.push_str("\n];\n\n");

        for (name, data) in [("CAND_IDS", &ids), ("CAND_M0", &m0), ("CAND_V0", &v0)] {
            let _ = writeln!(s, "pub static {name}: [u16; {}] = [", data.len());
            for (i, v) in data.iter().enumerate() {
                if i % 16 == 0 {
                    s.push_str("\n    ");
                }
                let _ = write!(s, "{v:#06x},");
            }
            s.push_str("\n];\n\n");
        }

        s
    }

    // ───────────────────────── rendering ──────────────────────────────

    fn emit_render(&self) -> String {
        let mut s = String::new();
        s.push_str(
            "/// Render a matched form's operands.\n\
             ///\n\
             /// `hw` holds up to three halfwords; `next` is the address of the\n\
             /// following instruction, which pi32v2's pc-relative branch targets\n\
             /// are computed against. Subtable operands are delegated to\n\
             /// hand-written helpers in the `sub` module — see ROADMAP.md §3.\n",
        );
        s.push_str(
            "#[allow(unused_variables, unused_mut, clippy::identity_op, clippy::erasing_op)]\n\
             pub fn render(id: u16, hw: &[u16; 3], next: u32, out: &mut dyn crate::Sink) {\n    \
             match id {\n",
        );
        for c in &self.compiled {
            let _ = writeln!(s, "        // {} — {}", c.form.mnemonic, c.form.src);
            let _ = writeln!(s, "        {} => {{", c.id);
            s.push_str(&self.emit_form_body(c));
            s.push_str("        }\n");
        }
        s.push_str("        _ => {}\n    }\n}\n");
        s
    }

    fn emit_form_body(&self, c: &Compiled) -> String {
        let mut s = String::new();
        let ind = "            ";

        // 1. Bind every field this form references, so actions and display
        //    can both use them by name.
        let mut bound: BTreeMap<String, ()> = BTreeMap::new();
        for seg in &c.form.segments {
            for name in &seg.operands {
                self.bind_field(&mut s, ind, name, &mut bound);
            }
            // Fields used by actions may only appear in the action text.
            for c2 in &seg.constraints {
                self.bind_field(&mut s, ind, &c2.field, &mut bound);
            }
        }
        for a in &c.form.actions {
            self.collect_expr_vars(&a.expr, &mut |name| {
                self.bind_field(&mut s, ind, name, &mut bound);
            });
        }

        // 2. Run the disassembly actions in order.
        for a in &c.form.actions {
            if a.global {
                // Forward-flowing context; handled by the state machine, not
                // by operand rendering.
                continue;
            }
            let expr = self.emit_expr(&a.expr, &bound);
            let _ = writeln!(s, "{ind}let v_{} : i64 = {};", sanitize(&a.target), expr);
            bound.insert(a.target.clone(), ());
        }

        // 3. Emit the display.
        for d in &c.form.display {
            match d {
                Display::Literal(text) => {
                    if !text.is_empty() {
                        let _ = writeln!(s, "{ind}out.lit({text:?});");
                    }
                }
                Display::Operand(name) => {
                    s.push_str(&self.emit_operand(ind, name, &bound));
                }
            }
        }
        s
    }

    /// Emit a `let f_<name>` binding that extracts a field from `hw`.
    fn bind_field(&self, s: &mut String, ind: &str, name: &str, bound: &mut BTreeMap<String, ()>) {
        if bound.contains_key(name) {
            return;
        }
        let Some(f) = self.isa.field(name) else {
            return;
        };
        let Some(tok) = f.token else {
            // A context field: not derivable from the instruction's bits.
            return;
        };
        let width = f.width();
        let mask = (1u32 << width) - 1;
        let raw = format!("((hw[{tok}] as u32 >> {}) & {mask:#x})", f.lo);
        let value = if f.signed {
            // Sign-extend from `width` bits. `imm0001s` and friends are
            // declared signed in the spec and must not be read as unsigned.
            format!(
                "(((({raw} as i32) << {sh}) >> {sh}) as i64)",
                sh = 32 - width
            )
        } else {
            format!("({raw} as i64)")
        };
        let _ = writeln!(s, "{ind}let f_{} : i64 = {value};", sanitize(name));
        bound.insert(name.to_string(), ());
    }

    fn collect_expr_vars(&self, e: &Expr, f: &mut impl FnMut(&str)) {
        match e {
            Expr::Var(n) => f(n),
            Expr::Unary { rhs, .. } => self.collect_expr_vars(rhs, f),
            Expr::Binary { lhs, rhs, .. } => {
                self.collect_expr_vars(lhs, f);
                self.collect_expr_vars(rhs, f);
            }
            _ => {}
        }
    }

    fn emit_expr(&self, e: &Expr, bound: &BTreeMap<String, ()>) -> String {
        match e {
            Expr::Int(v) => format!("{v}i64"),
            Expr::InstStart => "(next as i64)".into(), // refined below
            Expr::InstNext => "(next as i64)".into(),
            Expr::Var(n) => {
                let san = sanitize(n);
                // An action result shadows a field of the same name.
                if self.isa.field(n).is_some() && !bound.contains_key(n) {
                    format!("f_{san}")
                } else if bound.contains_key(n) && self.isa.field(n).is_none() {
                    format!("v_{san}")
                } else if self.isa.field(n).is_some() {
                    format!("f_{san}")
                } else {
                    format!("v_{san}")
                }
            }
            Expr::Unary { op, rhs } => {
                let r = self.emit_expr(rhs, bound);
                match op {
                    UnOp::Neg => format!("({r}).wrapping_neg()"),
                    UnOp::Not => format!("!({r})"),
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let a = self.emit_expr(lhs, bound);
                let b = self.emit_expr(rhs, bound);
                match op {
                    BinOp::Add => format!("({a}).wrapping_add({b})"),
                    BinOp::Sub => format!("({a}).wrapping_sub({b})"),
                    BinOp::Mul => format!("({a}).wrapping_mul({b})"),
                    BinOp::Div => {
                        format!("(if ({b}) == 0 {{ 0 }} else {{ ({a}).wrapping_div({b}) }})")
                    }
                    BinOp::Shl => format!("({a}).wrapping_shl((({b}) & 63) as u32)"),
                    BinOp::Shr => format!("({a}).wrapping_shr((({b}) & 63) as u32)"),
                    BinOp::And => format!("(({a}) & ({b}))"),
                    BinOp::Or => format!("(({a}) | ({b}))"),
                    BinOp::Xor => format!("(({a}) ^ ({b}))"),
                }
            }
        }
    }

    fn emit_operand(&self, ind: &str, name: &str, bound: &BTreeMap<String, ()>) -> String {
        let mut s = String::new();
        // A subtable operand: delegate to a hand-written helper.
        if self.isa.subtable(name).is_some() && self.isa.field(name).is_none() {
            let _ = writeln!(s, "{ind}crate::sub::{}(hw, next, out);", sanitize(name));
            return s;
        }
        // A register field: print through its attach table.
        if let Some(attach) = self.attach_of_field.get(name) {
            let _ = writeln!(
                s,
                "{ind}out.reg(ATTACH[{attach}].get(f_{} as usize).copied().unwrap_or(\"?\"));",
                sanitize(name)
            );
            return s;
        }
        // A context-register field is not derivable from this instruction's
        // bits — it is carried by the stream state machine — so there is
        // nothing to print here. `bitset` reaches this point via the
        // register-list display sections, whose expansion is handled by the
        // hand-written helpers instead.
        let is_action_target = bound.contains_key(name) && self.isa.field(name).is_none();
        if !is_action_target {
            if let Some(f) = self.isa.field(name) {
                if f.token.is_none() {
                    let _ = writeln!(
                        s,
                        "{ind}// context field {name}: carried by the stream state"
                    );
                    return s;
                }
            }
        }

        // An action result or a plain immediate field.
        let is_action = is_action_target;
        let var = if is_action {
            format!("v_{}", sanitize(name))
        } else {
            format!("f_{}", sanitize(name))
        };
        let _ = writeln!(s, "{ind}out.imm({var});");
        s
    }
}

/// The `group` a form matches, from its `group=N` context constraint.
fn form_group(form: &Form) -> Option<u8> {
    for seg in &form.segments {
        for c in &seg.constraints {
            if c.field == "group" && c.cmp == Cmp::Eq {
                return u8::try_from(c.value).ok().filter(|g| *g < 8);
            }
        }
    }
    None
}

/// Make a SLEIGH identifier safe as a Rust identifier fragment.
fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}
