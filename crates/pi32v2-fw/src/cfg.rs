// SPDX-License-Identifier: BlueOak-1.0.0
//! Recovering functions, blocks and the call graph from a region of code.
//!
//! Recursive descent, not linear sweep. A linear sweep tells you what every
//! aligned halfword in a region decodes to, which on this ISA is nearly
//! always *something* ([`crate::class`] has the numbers); a descent from a
//! real entry point tells you what the processor would actually execute,
//! which is the question. The difference shows up immediately in the
//! fixture: the `tbb` table branch in `step_state` is followed by six bytes
//! of jump table that a sweep renders as three instructions and a descent
//! correctly never enters.
//!
//! ## Where the entries come from
//!
//! Three sources, kept apart in [`SeedKind`] because they are not equally
//! trustworthy:
//!
//! - **Given** — an address the operator supplied, or an ELF entry point.
//! - **Symbol** — a name from a symbol table, when there is one.
//! - **Call target** — found by a linear prepass over the region, collecting
//!   every direct `call`. This is how interrupt handlers and callbacks turn
//!   up: nothing reaches them from `main`, but something calls them. The
//!   prepass is a sweep, so a few of its targets are decoded out of data;
//!   those show up as functions with one block and no return, which is a
//!   shape worth filtering on rather than hiding.
//!
//! ## Where a walk stops, and what it admits
//!
//! A descent ends a block at a return, at an indirect transfer, or at the
//! edge of the region. The first two are honest dead ends: a `tbb` branches
//! through a table this pass has not read, and a `call r3` goes wherever a
//! register pointed. Rather than guess past them, a recovered [`Function`]
//! carries [`Function::indirect`] and [`Function::gap_bytes`] — how many
//! dead ends it hit, and how many bytes lie between its entry and the next
//! function's that no reachable block covers. A function with
//! `indirect > 0` and a large gap is not a recovery failure to be hidden; it
//! is the pass telling you exactly where to look next.
//!
//! ## Tail calls
//!
//! An unconditional `goto` to an address that is already a known function
//! entry is recorded as a call and not followed. Without that rule one
//! recovered function swallows every function reachable by a tail-call
//! chain, and on `-Os` output that chain can be most of the image. It is a
//! heuristic and it can be wrong in one direction: a function whose internal
//! loop happens to jump back to another function's first instruction would
//! be split. That has not been observed, and the alternative was observed
//! immediately.

use crate::xref::{Capture, Flow, flow_of};
use std::collections::{BTreeMap, BTreeSet};

/// Why an address was treated as a function entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeedKind {
    /// Supplied by the caller.
    Given,
    /// Named by a symbol table.
    Symbol,
    /// The target of a direct `call` found by the linear prepass.
    CallTarget,
}

impl SeedKind {
    pub fn name(self) -> &'static str {
        match self {
            SeedKind::Given => "given",
            SeedKind::Symbol => "symbol",
            SeedKind::CallTarget => "call-target",
        }
    }
}

/// A straight-line run of instructions ending in one transfer.
#[derive(Debug, Clone)]
pub struct Block {
    pub start: u32,
    /// Exclusive.
    pub end: u32,
    pub insns: u32,
    /// How the last instruction leaves.
    pub term: Flow,
    /// Addresses control can reach from here, in the order the walker found
    /// them: target first for a branch, then the fall-through.
    pub succs: Vec<u32>,
}

impl Block {
    pub fn len(&self) -> u32 {
        self.end.wrapping_sub(self.start)
    }
    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

/// A function, as far as a descent from its entry could see.
#[derive(Debug, Clone)]
pub struct Function {
    pub entry: u32,
    /// From a symbol table, when one was supplied.
    pub name: Option<String>,
    pub seed: SeedKind,
    /// Sorted by start address.
    pub blocks: Vec<Block>,
    /// Direct call targets, including tail calls, sorted and deduplicated.
    pub calls: Vec<u32>,
    pub insns: u32,
    /// Bytes covered by reachable blocks.
    pub covered: u32,
    /// Lowest and highest address any reachable block touches.
    pub extent: (u32, u32),
    /// Blocks that ended in a return.
    pub returns: u32,
    /// Blocks that ended in a transfer this pass could not follow.
    pub indirect: u32,
    /// Bytes between this function's entry and the next known entry that no
    /// reachable block covers. Filled in by [`Recovery`] once every function
    /// is known, so it is zero until then.
    pub gap_bytes: u32,
    /// A walk left the region, so this function is cut off rather than
    /// finished.
    pub truncated: bool,
}

impl Function {
    /// A function that returns and has no dead ends is one this pass is
    /// confident it saw all of.
    pub fn complete(&self) -> bool {
        self.returns > 0 && self.indirect == 0 && !self.truncated && self.gap_bytes == 0
    }
    /// A plausible name even without a symbol table.
    pub fn label(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("sub_{:08x}", self.entry),
        }
    }
}

/// Everything a recovery pass found.
#[derive(Debug, Clone, Default)]
pub struct Recovery {
    /// Sorted by entry address.
    pub functions: Vec<Function>,
    /// Call targets that fell outside the region: a call into ROM, into a
    /// region the map put elsewhere, or a sweep artefact. Reported rather
    /// than dropped, because a firmware image calling out of its own
    /// application region is a fact about the image.
    pub calls_out_of_region: Vec<(u32, u32)>,
    /// Entries the prepass proposed that turned out to decode to nothing.
    pub dead_seeds: Vec<u32>,
}

impl Recovery {
    /// Functions nothing in this region calls — the roots of the call graph.
    /// An entry point is one; so is an interrupt handler the hardware calls.
    pub fn roots(&self) -> Vec<&Function> {
        let called: BTreeSet<u32> = self
            .functions
            .iter()
            .flat_map(|f| f.calls.iter().copied())
            .collect();
        self.functions
            .iter()
            .filter(|f| !called.contains(&f.entry))
            .collect()
    }

    /// Functions that call nothing: the leaves.
    pub fn leaves(&self) -> Vec<&Function> {
        self.functions
            .iter()
            .filter(|f| f.calls.is_empty())
            .collect()
    }

    pub fn find(&self, entry: u32) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&entry, |f| f.entry)
            .ok()
            .map(|i| &self.functions[i])
    }

    /// The function containing an address, if a reachable block covers it.
    pub fn containing(&self, addr: u32) -> Option<&Function> {
        self.functions
            .iter()
            .find(|f| f.blocks.iter().any(|b| addr >= b.start && addr < b.end))
    }

    /// Total bytes covered by reachable blocks, counting each byte once even
    /// when two functions share it.
    pub fn covered_bytes(&self) -> u32 {
        let mut set: BTreeSet<u32> = BTreeSet::new();
        for f in &self.functions {
            for b in &f.blocks {
                for a in (b.start..b.end).step_by(2) {
                    set.insert(a);
                }
            }
        }
        (set.len() * 2) as u32
    }
}

/// Collect the targets of every direct `call` a linear sweep of the region
/// finds.
///
/// Deliberately a sweep and not a descent: the point is to find entries that
/// no descent reaches. Targets outside the region are returned too, paired
/// with where they were called from, so the caller can report them rather
/// than silently dropping a call into ROM.
pub fn call_targets(code: &[u8], base: u32) -> (Vec<u32>, Vec<(u32, u32)>) {
    let end = base.wrapping_add(code.len() as u32);
    let mut inside = BTreeSet::new();
    let mut outside = Vec::new();
    let mut cap = Capture::default();
    let mut off = 0usize;
    while off + 2 <= code.len() {
        let addr = base.wrapping_add(off as u32);
        let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
            break;
        };
        cap.clear();
        insn.render(&mut cap);
        if let Flow::Call(t) = flow_of(&insn, &cap) {
            if t >= base && (base > end || t < end) && t % 2 == 0 {
                inside.insert(t);
            } else {
                outside.push((addr, t));
            }
        }
        off += insn.len as usize;
    }
    (inside.into_iter().collect(), outside)
}

/// Walk a region of code, starting from `given`, and recover its functions.
///
/// `names` maps an address to a symbol name; pass an empty map when there is
/// no symbol table. Symbols are used as entries *and* as names, which is why
/// they are one argument.
pub fn recover(code: &[u8], base: u32, given: &[u32], names: &BTreeMap<u32, String>) -> Recovery {
    let (swept, calls_out) = call_targets(code, base);

    // Build the seed set, keeping the strongest provenance for an address
    // that more than one source proposes.
    let mut seeds: BTreeMap<u32, SeedKind> = BTreeMap::new();
    for t in &swept {
        seeds.insert(*t, SeedKind::CallTarget);
    }
    for a in names.keys() {
        if in_region(*a, base, code.len()) {
            seeds.insert(*a, SeedKind::Symbol);
        }
    }
    for a in given {
        if in_region(*a, base, code.len()) {
            seeds.insert(*a, SeedKind::Given);
        }
    }

    let entries: BTreeSet<u32> = seeds.keys().copied().collect();
    let mut out = Recovery {
        calls_out_of_region: calls_out,
        ..Default::default()
    };

    for (&entry, &seed) in &seeds {
        match walk(code, base, entry, &entries) {
            Some(mut f) => {
                f.seed = seed;
                f.name = names.get(&entry).cloned();
                out.functions.push(f);
            }
            None => out.dead_seeds.push(entry),
        }
    }
    out.functions.sort_by_key(|f| f.entry);
    fill_gaps(&mut out);
    out
}

fn in_region(addr: u32, base: u32, len: usize) -> bool {
    let Some(off) = addr.checked_sub(base) else {
        return false;
    };
    (off as usize) < len
}

/// Walk from one entry, in two phases.
///
/// Returns `None` when the entry does not decode at all, which is how a
/// prepass artefact is rejected.
///
/// The two phases exist because one does not work. A single pass that cuts a
/// block whenever it reaches an address it has already seen produces
/// *overlapping* blocks whenever a branch lands in the middle of a run that
/// was walked earlier: the earlier block already claims those bytes and
/// nothing goes back to split it. The fixture hits this on its first
/// function — `panel_init`'s loop back-edge lands inside the block that
/// reached it — so phase one finds the leaders (every address that is a
/// branch target or follows a terminator) and phase two builds each block
/// from a leader to the next one. Blocks are then non-overlapping by
/// construction rather than by repair.
fn walk(code: &[u8], base: u32, entry: u32, entries: &BTreeSet<u32>) -> Option<Function> {
    if !in_region(entry, base, code.len()) {
        return None;
    }
    let off = (entry - base) as usize;
    pi32v2_dis::decode(&code[off..], entry)?;

    let mut calls: BTreeSet<u32> = BTreeSet::new();
    let mut leaders: BTreeSet<u32> = BTreeSet::from([entry]);
    let mut executed: BTreeSet<u32> = BTreeSet::new();
    let mut truncated = false;
    let mut cap = Capture::default();

    // Phase one: reachability. Walk every path, recording which addresses are
    // instruction starts and which of them begin a block.
    let mut queue = vec![entry];
    while let Some(start) = queue.pop() {
        let mut addr = start;
        loop {
            if !in_region(addr, base, code.len()) {
                truncated = true;
                break;
            }
            if !executed.insert(addr) {
                break;
            }
            let o = (addr - base) as usize;
            let Some(insn) = pi32v2_dis::decode(&code[o..], addr) else {
                truncated = true;
                break;
            };
            cap.clear();
            insn.render(&mut cap);
            let flow = flow_of(&insn, &cap);
            let next = insn.next_addr();
            let mut follow = |a: u32, leaders: &mut BTreeSet<u32>, q: &mut Vec<u32>| {
                if in_region(a, base, code.len()) {
                    leaders.insert(a);
                    q.push(a);
                } else {
                    truncated = true;
                }
            };
            match flow {
                Flow::Call(t) => {
                    calls.insert(t);
                    addr = next;
                }
                Flow::Jump(t) => {
                    // A jump to a known entry is a tail call, not an edge.
                    if t != entry && entries.contains(&t) {
                        calls.insert(t);
                    } else {
                        follow(t, &mut leaders, &mut queue);
                    }
                    break;
                }
                Flow::Branch(t) => {
                    follow(t, &mut leaders, &mut queue);
                    follow(next, &mut leaders, &mut queue);
                    break;
                }
                Flow::Return | Flow::Indirect => break,
                Flow::Next | Flow::Trap => addr = next,
            }
        }
    }

    // Phase two: cut the executed addresses into blocks at the leaders.
    let mut blocks: BTreeMap<u32, Block> = BTreeMap::new();
    for &start in &leaders {
        if !executed.contains(&start) {
            continue;
        }
        let mut addr = start;
        let mut insns = 0u32;
        let (term, succs, end) = loop {
            let o = match addr.checked_sub(base) {
                Some(o) if (o as usize) < code.len() => o as usize,
                _ => break (Flow::Indirect, Vec::new(), addr),
            };
            let Some(insn) = pi32v2_dis::decode(&code[o..], addr) else {
                break (Flow::Indirect, Vec::new(), addr);
            };
            insns += 1;
            cap.clear();
            insn.render(&mut cap);
            let flow = flow_of(&insn, &cap);
            let next = insn.next_addr();
            let edges = |v: Vec<u32>| {
                v.into_iter()
                    .filter(|a| in_region(*a, base, code.len()))
                    .collect::<Vec<_>>()
            };
            match flow {
                Flow::Jump(t) => {
                    if t != entry && entries.contains(&t) {
                        // The tail call phase one recorded: this block ends
                        // here and control does not come back.
                        break (Flow::Return, Vec::new(), next);
                    }
                    break (flow, edges(vec![t]), next);
                }
                Flow::Branch(t) => break (flow, edges(vec![t, next]), next),
                Flow::Return | Flow::Indirect => break (flow, Vec::new(), next),
                Flow::Next | Flow::Call(_) | Flow::Trap => {
                    // Stop before an instruction that begins another block.
                    if leaders.contains(&next) {
                        break (Flow::Next, edges(vec![next]), next);
                    }
                    if !executed.contains(&next) {
                        // Phase one never ran this address, which means the
                        // path it was on left the region.
                        break (Flow::Indirect, Vec::new(), next);
                    }
                    addr = next;
                }
            }
        };
        blocks.insert(
            start,
            Block {
                start,
                end,
                insns,
                term,
                succs,
            },
        );
    }

    let blocks: Vec<Block> = blocks.into_values().collect();
    let insns = blocks.iter().map(|b| b.insns).sum();
    let covered = blocks.iter().map(|b| b.len()).sum();
    let lo = blocks.iter().map(|b| b.start).min().unwrap_or(entry);
    let hi = blocks.iter().map(|b| b.end).max().unwrap_or(entry);
    let returns = blocks
        .iter()
        .filter(|b| matches!(b.term, Flow::Return))
        .count() as u32;
    let indirect = blocks
        .iter()
        .filter(|b| matches!(b.term, Flow::Indirect))
        .count() as u32;

    Some(Function {
        entry,
        name: None,
        seed: SeedKind::CallTarget,
        blocks,
        calls: calls.into_iter().collect(),
        insns,
        covered,
        extent: (lo, hi),
        returns,
        indirect,
        gap_bytes: 0,
        truncated,
    })
}

/// Work out, for each function, how many bytes between its entry and the next
/// function's entry no reachable block covers.
///
/// This is the measurement that makes an indirect dead end legible. A
/// function whose blocks cover every byte up to the next entry was fully
/// recovered whatever else it hit; one with a 64-byte hole has 64 bytes the
/// descent never reached, and that is where a jump table's cases are.
fn fill_gaps(r: &mut Recovery) {
    let entries: Vec<u32> = r.functions.iter().map(|f| f.entry).collect();
    for i in 0..r.functions.len() {
        let next = entries.get(i + 1).copied();
        let f = &mut r.functions[i];
        let Some(next) = next else {
            // The last function has no following entry to bound it, so there
            // is no gap to measure rather than a gap of zero.
            continue;
        };
        if next <= f.entry {
            continue;
        }
        let span = next - f.entry;
        let mut covered = 0u32;
        for b in &f.blocks {
            let s = b.start.max(f.entry);
            let e = b.end.min(next);
            if e > s {
                covered += e - s;
            }
        }
        f.gap_bytes = span.saturating_sub(covered);
    }
}

/// The call graph as an adjacency list over function entries, including only
/// edges whose callee was recovered.
pub fn call_graph(r: &Recovery) -> Vec<(u32, Vec<u32>)> {
    let known: BTreeSet<u32> = r.functions.iter().map(|f| f.entry).collect();
    r.functions
        .iter()
        .map(|f| {
            (
                f.entry,
                f.calls
                    .iter()
                    .copied()
                    .filter(|c| known.contains(c))
                    .collect(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    /// The fixture's symbol table, as ground truth.
    fn symbols() -> BTreeMap<u32, String> {
        let elf = testdata::code_elf();
        pi32v2_emu::elf::symbols(&elf)
            .into_iter()
            // Functions only: the fixture's `.rodata` and `.bss` symbols are
            // in the table too and are not entries.
            .filter(|(_, v, _)| {
                *v >= testdata::CODE_BASE
                    && *v < testdata::CODE_BASE + testdata::code_region().len() as u32
            })
            .map(|(n, v, _)| (v, n))
            .collect()
    }

    #[test]
    fn the_fixture_has_a_symbol_table_to_score_against() {
        let s = symbols();
        assert!(
            s.len() >= 12,
            "only {} function symbols in the fixture: {s:?}",
            s.len()
        );
        assert!(s.values().any(|n| n == "panel_init"));
        assert!(s.values().any(|n| n == "wait_idle"), "statics too");
    }

    #[test]
    fn every_called_function_is_recovered_from_call_targets_alone() {
        // No symbols, no given entries beyond `main`: the prepass has to find
        // the rest. This is the case that matters on a stripped image.
        let code = testdata::code_region();
        let syms = symbols();
        let main = *syms
            .iter()
            .find(|(_, n)| *n == "main")
            .map(|(a, _)| a)
            .expect("the fixture has a main");

        let r = recover(&code, testdata::CODE_BASE, &[main], &BTreeMap::new());
        let found: BTreeSet<u32> = r.functions.iter().map(|f| f.entry).collect();
        let (called, _) = call_targets(&code, testdata::CODE_BASE);

        // A symbol this pass does not recover has to be one that nothing in
        // the region calls — not one it simply failed to follow. The fixture
        // has exactly one: `message` is external, so the compiler kept an
        // out-of-line copy and then inlined the only call to it, leaving a
        // function body with no caller anywhere in the image. A stripped
        // recovery cannot see that function, and no amount of walking would
        // find it; saying so is the honest result.
        for (addr, name) in &syms {
            if found.contains(addr) {
                continue;
            }
            assert!(
                !called.contains(addr),
                "{name} at {addr:#010x} is called but was not recovered"
            );
        }
        // And every address something does call must have become a function.
        for t in &called {
            assert!(found.contains(t), "call target {t:#010x} not recovered");
        }
        assert!(
            found.len() + 1 >= syms.len(),
            "recovered {} of {} symbols",
            found.len(),
            syms.len()
        );
    }

    #[test]
    fn recovery_invents_no_functions_the_symbol_table_does_not_have() {
        // The converse of the test above, and the one that catches a prepass
        // that treats data as a call target. A tolerance of one is allowed
        // for the jump table in `step_state`, whose bytes a sweep can read as
        // a call; the assertion names whatever it finds so a regression is
        // legible rather than just numeric.
        let code = testdata::code_region();
        let syms = symbols();
        let r = recover(&code, testdata::CODE_BASE, &[], &BTreeMap::new());
        let spurious: Vec<u32> = r
            .functions
            .iter()
            .map(|f| f.entry)
            .filter(|a| !syms.contains_key(a))
            .collect();
        assert!(
            spurious.len() <= 1,
            "{} entries with no symbol: {:?}",
            spurious.len(),
            spurious
                .iter()
                .map(|a| format!("{a:#010x}"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn names_come_through_and_unnamed_functions_get_a_label() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        let f = r
            .functions
            .iter()
            .find(|f| f.name.as_deref() == Some("crc16"))
            .expect("crc16 recovered and named");
        assert_eq!(f.label(), "crc16");
        assert_eq!(f.seed, SeedKind::Symbol);

        let anon = Function {
            entry: 0x0200_1234,
            name: None,
            ..f.clone()
        };
        assert_eq!(anon.label(), "sub_02001234");
    }

    #[test]
    fn a_leaf_function_is_complete_and_returns() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        // `checksum` is a counted loop with no calls and no table branch: if
        // anything is fully recoverable, it is.
        let f = r
            .functions
            .iter()
            .find(|f| f.name.as_deref() == Some("checksum"))
            .expect("checksum recovered");
        assert!(f.calls.is_empty(), "checksum calls {:?}", f.calls);
        assert!(f.returns > 0, "no return found in checksum");
        assert_eq!(f.indirect, 0);
        assert!(!f.truncated);
        assert!(
            f.complete(),
            "checksum not complete: gap {} bytes, {} blocks",
            f.gap_bytes,
            f.blocks.len()
        );
        assert!(f.blocks.len() >= 2, "a loop needs at least two blocks");
    }

    #[test]
    fn a_table_branch_is_reported_as_a_dead_end_rather_than_walked_through() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        let f = r
            .functions
            .iter()
            .find(|f| f.name.as_deref() == Some("step_state"))
            .expect("step_state recovered");
        assert!(
            f.indirect > 0,
            "the `tbb` in step_state should be an unfollowable transfer"
        );
        assert!(
            f.gap_bytes > 0,
            "the jump table's cases are unreachable, so there should be a gap"
        );
        assert!(!f.complete(), "a function with a dead end is not complete");
        // And the six bytes of jump table are not inside any block.
        let table = f.entry + 8;
        assert!(
            !f.blocks.iter().any(|b| table >= b.start && table < b.end),
            "a block covers the jump table at {table:#010x}"
        );
    }

    #[test]
    fn blocks_do_not_overlap_within_a_function() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        for f in &r.functions {
            for w in f.blocks.windows(2) {
                assert!(
                    w[0].end <= w[1].start,
                    "{}: block {:#x}..{:#x} overlaps {:#x}..{:#x}",
                    f.label(),
                    w[0].start,
                    w[0].end,
                    w[1].start,
                    w[1].end
                );
            }
        }
    }

    #[test]
    fn the_call_graph_has_the_shape_the_source_does() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        let by_name = |n: &str| {
            r.functions
                .iter()
                .find(|f| f.name.as_deref() == Some(n))
                .unwrap_or_else(|| panic!("{n} not recovered"))
        };
        let addr_of = |n: &str| by_name(n).entry;

        // panel_init calls wait_idle. That edge is in the source and it had
        // better be in the graph.
        assert!(
            by_name("panel_init").calls.contains(&addr_of("wait_idle")),
            "panel_init -> wait_idle missing; calls are {:?}",
            by_name("panel_init").calls
        );
        // verify_blob calls both checksum and crc16.
        let vb = &by_name("verify_blob").calls;
        assert!(vb.contains(&addr_of("crc16")), "verify_blob -> crc16");
        assert!(vb.contains(&addr_of("checksum")), "verify_blob -> checksum");
        // wait_idle calls nothing.
        assert!(by_name("wait_idle").calls.is_empty());
    }

    #[test]
    fn main_is_a_root_and_the_leaves_are_leaves() {
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        let roots: Vec<String> = r.roots().iter().map(|f| f.label()).collect();
        assert!(roots.iter().any(|n| n == "main"), "roots were {roots:?}");
        let leaves: Vec<String> = r.leaves().iter().map(|f| f.label()).collect();
        assert!(leaves.iter().any(|n| n == "wait_idle"), "leaves {leaves:?}");
        assert!(!leaves.iter().any(|n| n == "main"));
    }

    #[test]
    fn recovery_covers_most_of_a_region_that_is_all_code() {
        // The fixture is nothing but `.text`, so a descent that reaches only
        // half of it has missed something. The shortfall that is expected is
        // the jump table and whatever its cases are.
        let code = testdata::code_region();
        let r = recover(&code, testdata::CODE_BASE, &[], &symbols());
        let covered = r.covered_bytes() as usize;
        assert!(
            covered * 10 >= code.len() * 8,
            "only {covered} of {} bytes reachable",
            code.len()
        );
    }

    #[test]
    fn a_seed_that_decodes_to_nothing_is_reported_not_invented() {
        // An address past the end of the region is not a function.
        let code = testdata::code_region();
        let past = testdata::CODE_BASE + code.len() as u32 + 0x100;
        let r = recover(&code, testdata::CODE_BASE, &[past], &BTreeMap::new());
        assert!(r.functions.iter().all(|f| f.entry != past));
    }

    #[test]
    fn calls_out_of_the_region_are_kept() {
        // The back half of the fixture, which contains `main` and so contains
        // calls to the helpers in the half that was cut away. Those calls
        // must be reported rather than dropped: a region that calls out of
        // itself is a fact about where its boundary was drawn.
        let code = testdata::code_region();
        let cut = code.len() / 2;
        let back = &code[cut..];
        let back_base = testdata::CODE_BASE + cut as u32;
        let r = recover(back, back_base, &[], &BTreeMap::new());
        assert!(
            !r.calls_out_of_region.is_empty(),
            "the back half calls into the front half, so some calls are out of region"
        );
        for (from, to) in &r.calls_out_of_region {
            assert!(
                !in_region(*to, back_base, back.len()),
                "{to:#010x} called from {from:#010x} is inside the region after all"
            );
        }
    }

    #[test]
    fn walking_an_empty_region_finds_nothing_and_does_not_panic() {
        let r = recover(&[], 0x0200_0000, &[0x0200_0000], &BTreeMap::new());
        assert!(r.functions.is_empty());
        assert!(r.calls_out_of_region.is_empty());
    }
}
