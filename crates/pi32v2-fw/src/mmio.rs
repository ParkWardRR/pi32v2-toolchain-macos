// SPDX-License-Identifier: BlueOak-1.0.0
//! Which hardware does this firmware touch?
//!
//! There is no public register map for this family, and this module does not
//! invent one. What it does instead is find the windows the code itself
//! points at, which needs no datasheet: a driver materialises its peripheral
//! base as a 32-bit constant, and a constant that is not a pointer into the
//! image is a pointer out of it.
//!
//! ```text
//! mov r1, #0x1c08000      <- a device base, if 0x1c08000 is not in the image
//! sw  [r1+0], r0          <- and this is a register write
//! ```
//!
//! So [`discover`] collects the region's immediates, discards the ones that
//! land inside the image (those are data), and clusters the rest by page. The
//! output is a list of candidate windows with the instruction addresses that
//! name them. It is a *candidate* list: a large arithmetic constant lands in
//! it too, and the way to tell is that a real window is named from several
//! places and an arithmetic constant from one.
//!
//! ## What this deliberately does not do
//!
//! Resolve `[rX + off]` by tracking what `rX` holds. That would need to know
//! which register an instruction *writes*, and the specification's display
//! section — which is what [`crate::xref::Capture`] reads — gives operands in
//! render order without saying which is the destination. Recovering that from
//! the rendered text by position would work for `mov` and `lw` and break on
//! the forms that render a memory operand first, and a wrong answer here is
//! worse than none: it would attribute a register write to a peripheral that
//! is not there.
//!
//! The emulator already knows, because it executes the specification's p-code
//! rather than reading its display. So the precise answer — every access, its
//! width, its direction and its value — comes from `pi32emu --trace-mmio`,
//! and [`parse_trace`] reads that back for [`sequences`] to group into the
//! command/data runs a bus driver emits. Static discovery finds the window;
//! dynamic tracing says what was done to it.
//!
//! ## Names
//!
//! Supplied by the operator, through [`Map::parse`], in a three-column text
//! file. There is no built-in table because every entry in one would be a
//! guess, and a guessed register name is the kind of thing that gets quoted
//! back as fact six months later.

use crate::xref::Capture;
use std::collections::BTreeMap;

/// The page size windows are clustered to.
///
/// 4 KiB. Peripheral blocks on this family are addressed well inside one —
/// the device window this repository's own differential runner maps is
/// `0x1c08000` plus 0x1000 — so a page is a coarse enough unit that several
/// registers of one peripheral cluster together and a fine enough one that
/// two peripherals do not merge.
pub const PAGE: u32 = 0x1000;

/// The fewest distinct instructions that must name a page before [`discover`]
/// reports it as a likely window rather than a possible one.
pub const LIKELY_HITS: usize = 2;

/// A candidate peripheral window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Page-aligned base.
    pub page: u32,
    /// Lowest and highest constant seen in this page.
    pub span: (u32, u32),
    /// Instruction addresses that materialise a constant in this page, in
    /// address order.
    pub named_from: Vec<u32>,
    /// A name, if a [`Map`] supplied one.
    pub name: Option<String>,
}

impl Window {
    /// Whether several places name this page, which is what separates a
    /// peripheral base from a one-off arithmetic constant.
    pub fn likely(&self) -> bool {
        self.named_from.len() >= LIKELY_HITS
    }
    pub fn label(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("win_{:08x}", self.page),
        }
    }
}

/// Find candidate device windows in a region of code.
///
/// `image` is the address range the image itself occupies; constants inside
/// it are data pointers, not device addresses, and are excluded. Pass an
/// empty range when the image's extent is unknown — the result then includes
/// the region's own data pointers, which is worth knowing about rather than
/// being surprised by.
pub fn discover(code: &[u8], base: u32, image: core::ops::Range<u32>) -> Vec<Window> {
    let mut pages: BTreeMap<u32, Window> = BTreeMap::new();
    let mut cap = Capture::default();
    let mut off = 0usize;
    while off + 2 <= code.len() {
        let addr = base.wrapping_add(off as u32);
        let Some(insn) = pi32v2_dis::decode(&code[off..], addr) else {
            break;
        };
        cap.clear();
        insn.render(&mut cap);
        for v in &cap.imms {
            if *v < 0 || *v > u32::MAX as i64 {
                continue;
            }
            let v = *v as u32;
            // Below a page is a small constant, not an address.
            if v < PAGE {
                continue;
            }
            if image.contains(&v) {
                continue;
            }
            let page = v & !(PAGE - 1);
            let w = pages.entry(page).or_insert(Window {
                page,
                span: (v, v),
                named_from: Vec::new(),
                name: None,
            });
            w.span.0 = w.span.0.min(v);
            w.span.1 = w.span.1.max(v);
            if w.named_from.last() != Some(&addr) {
                w.named_from.push(addr);
            }
        }
        off += insn.len as usize;
    }
    let mut out: Vec<Window> = pages.into_values().collect();
    out.sort_by(|a, b| {
        b.named_from
            .len()
            .cmp(&a.named_from.len())
            .then(a.page.cmp(&b.page))
    });
    out
}

/// Operator-supplied names for address ranges.
#[derive(Debug, Clone, Default)]
pub struct Map {
    /// `(start, len, name)`, sorted by start.
    pub entries: Vec<(u32, u32, String)>,
}

impl Map {
    /// Parse a three-column text map: `<addr> <len> <name>`, `#` to end of
    /// line for comments, blank lines ignored.
    ///
    /// Addresses and lengths may be decimal or `0x`-prefixed. Returns the
    /// line number and a reason for the first line it cannot read, rather
    /// than skipping it: a typo in a register map is the kind of error that
    /// otherwise shows up as a missing annotation hours later.
    pub fn parse(text: &str) -> Result<Map, String> {
        let mut entries = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut f = line.split_whitespace();
            let (Some(a), Some(l)) = (f.next(), f.next()) else {
                return Err(format!("line {}: want `<addr> <len> <name>`", n + 1));
            };
            let name = f.collect::<Vec<_>>().join(" ");
            if name.is_empty() {
                return Err(format!("line {}: no name", n + 1));
            }
            let addr = num(a).ok_or_else(|| format!("line {}: `{a}` is not an address", n + 1))?;
            let len = num(l).ok_or_else(|| format!("line {}: `{l}` is not a length", n + 1))?;
            entries.push((addr, len, name));
        }
        entries.sort_by_key(|(a, _, _)| *a);
        Ok(Map { entries })
    }

    /// The name covering an address, and the offset into that entry.
    pub fn lookup(&self, addr: u32) -> Option<(&str, u32)> {
        self.entries
            .iter()
            .find(|(a, l, _)| addr >= *a && addr - *a < *l)
            .map(|(a, _, n)| (n.as_str(), addr - *a))
    }

    /// Apply names to discovered windows, in place.
    pub fn name_windows(&self, windows: &mut [Window]) {
        for w in windows.iter_mut() {
            if let Some((n, _)) = self.lookup(w.span.0) {
                w.name = Some(n.to_string());
            }
        }
    }
}

fn num(s: &str) -> Option<u32> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// One access, as `pi32emu --trace-mmio` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The instruction that made it.
    pub pc: u32,
    pub write: bool,
    pub addr: u32,
    /// 1, 2 or 4.
    pub width: u8,
    pub value: u32,
}

impl Access {
    pub fn direction(&self) -> &'static str {
        if self.write { "w" } else { "r" }
    }
}

/// The line format `pi32emu --trace-mmio` writes and this reads.
///
/// One access per line, fields separated by single spaces:
///
/// ```text
/// mmio <pc> <r|w> <addr> <width> <value>
/// ```
///
/// Fixed-width hex, so the file sorts and greps. Deliberately not JSON: a
/// trace of a frame push is hundreds of thousands of lines, and this one is
/// readable with `grep` and `awk` without a parser in the loop.
pub const TRACE_PREFIX: &str = "mmio";

/// Format one access as a trace line, without the newline.
pub fn format_access(a: &Access) -> String {
    format!(
        "{TRACE_PREFIX} {:08x} {} {:08x} {} {:08x}",
        a.pc,
        a.direction(),
        a.addr,
        a.width,
        a.value
    )
}

/// Read a trace back. Lines that are not accesses are ignored, so a trace
/// mixed into other output still parses.
pub fn parse_trace(text: &str) -> Vec<Access> {
    text.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<Access> {
    let mut f = line.split_whitespace();
    if f.next()? != TRACE_PREFIX {
        return None;
    }
    let pc = u32::from_str_radix(f.next()?, 16).ok()?;
    let write = match f.next()? {
        "w" => true,
        "r" => false,
        _ => return None,
    };
    let addr = u32::from_str_radix(f.next()?, 16).ok()?;
    let width = f.next()?.parse().ok()?;
    let value = u32::from_str_radix(f.next()?, 16).ok()?;
    Some(Access {
        pc,
        write,
        addr,
        width,
        value,
    })
}

/// A run of writes to one bus, split at the register that changed.
///
/// A display controller is driven by alternating a command register and a
/// data register: one write selects the command, then some number of writes
/// feed it bytes. Recovering that structure is the point of tracing at all —
/// the sequence is the driver's protocol, and it is what you need to port a
/// panel to anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequence {
    /// The register the command was written to.
    pub cmd_addr: u32,
    /// The command value.
    pub cmd: u32,
    /// The data written after it, in order.
    pub data: Vec<u32>,
    /// The instruction that issued the command.
    pub pc: u32,
}

/// Group a trace into command/data sequences.
///
/// `cmd_addr` is the register a command is written to and `data_addr` the
/// one its operands go to. Both have to be told to this function because
/// which is which is a property of the device, not of the trace — but once a
/// trace exists, finding the two candidates is usually a matter of looking at
/// which two addresses dominate the writes, which [`write_histogram`] gives.
///
/// Reads are ignored: a busy-wait poll contributes thousands of them and
/// none of them are protocol.
pub fn sequences(trace: &[Access], cmd_addr: u32, data_addr: u32) -> Vec<Sequence> {
    let mut out: Vec<Sequence> = Vec::new();
    for a in trace.iter().filter(|a| a.write) {
        if a.addr == cmd_addr {
            out.push(Sequence {
                cmd_addr,
                cmd: a.value,
                data: Vec::new(),
                pc: a.pc,
            });
        } else if a.addr == data_addr {
            if let Some(last) = out.last_mut() {
                last.data.push(a.value);
            }
            // Data before any command is not part of a sequence. Dropping it
            // is right: it is the tail of whatever the trace started inside.
        }
    }
    out
}

/// How many writes went to each address, most-written first.
///
/// The cheapest way to find which registers matter in a trace you know
/// nothing about.
pub fn write_histogram(trace: &[Access]) -> Vec<(u32, usize)> {
    let mut h: BTreeMap<u32, usize> = BTreeMap::new();
    for a in trace.iter().filter(|a| a.write) {
        *h.entry(a.addr).or_default() += 1;
    }
    let mut v: Vec<(u32, usize)> = h.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata;

    #[test]
    fn the_device_window_the_sample_uses_is_discovered() {
        // `samples/firmware-shaped.c` drives a bus at 0x1c08000 through
        // `send_cmd`, `send_data` and `wait_idle`. Three routines name it, so
        // it should come back as a likely window and not a possible one.
        let code = testdata::code_region();
        let image =
            testdata::CODE_BASE..testdata::CODE_BASE + testdata::linked_image().len() as u32;
        let w = discover(&code, testdata::CODE_BASE, image);
        let bus = w.iter().find(|w| w.page == 0x1c08000).unwrap_or_else(|| {
            panic!(
                "0x1c08000 not among {:?}",
                w.iter()
                    .map(|w| format!("{:08x}", w.page))
                    .collect::<Vec<_>>()
            )
        });
        assert!(
            bus.likely(),
            "the bus base is named from only {} place(s)",
            bus.named_from.len()
        );
        assert_eq!(bus.label(), "win_01c08000");
    }

    #[test]
    fn pointers_into_the_image_are_not_reported_as_devices() {
        let code = testdata::code_region();
        let img_len = testdata::linked_image().len() as u32;
        let image = testdata::CODE_BASE..testdata::CODE_BASE + img_len;
        let w = discover(&code, testdata::CODE_BASE, image.clone());
        for win in &w {
            assert!(
                !image.contains(&win.span.0),
                "{:08x} is inside the image and should have been excluded",
                win.span.0
            );
        }
        // With no image range given the .rodata pointers come back. They do
        // not add a *page* — `.text`, `.rodata` and `.bss` share one here —
        // so the difference shows in how many instructions name that page,
        // which is the thing the exclusion actually changes.
        let page = testdata::CODE_BASE & !(PAGE - 1);
        let named = |ws: &[Window]| {
            ws.iter()
                .find(|w| w.page == page)
                .map(|w| w.named_from.len())
                .unwrap_or(0)
        };
        let unfiltered = discover(&code, testdata::CODE_BASE, 0..0);
        assert!(
            named(&unfiltered) > named(&w),
            "excluding the image should drop some of the page's references: {} vs {}",
            named(&unfiltered),
            named(&w)
        );
    }

    #[test]
    fn the_bss_the_sample_uses_shows_up_as_a_window_which_is_correct() {
        // `.bss` is outside the flash image, so RAM addresses are device-like
        // by this test and will be reported. That is the honest answer: they
        // are addresses the code points at and the image does not contain.
        let code = testdata::code_region();
        let image =
            testdata::CODE_BASE..testdata::CODE_BASE + testdata::linked_image().len() as u32;
        let w = discover(&code, testdata::CODE_BASE, image);
        assert!(
            w.iter().any(|w| w.page == 0x0200_0000),
            "the .bss page should be reported too"
        );
    }

    #[test]
    fn a_map_names_windows_and_rejects_a_typo() {
        let m = Map::parse("# the bus\n0x1c08000 0x1000 bus\n0x02000600 0x100 sram  low\n\n")
            .expect("parses");
        assert_eq!(m.entries.len(), 2);
        assert_eq!(m.lookup(0x1c08004), Some(("bus", 4)));
        // Internal whitespace in a name is collapsed: the name is the
        // remaining fields joined by single spaces.
        assert_eq!(m.lookup(0x0200_0610), Some(("sram low", 0x10)));
        assert_eq!(m.lookup(0x3000_0000), None);

        assert!(Map::parse("0x1000").is_err(), "two columns is not three");
        assert!(Map::parse("0x1000 0x10").is_err(), "no name");
        assert!(Map::parse("nope 0x10 x").is_err(), "bad address");
        assert!(Map::parse("0x10 nope x").is_err(), "bad length");
    }

    #[test]
    fn names_reach_the_windows() {
        let code = testdata::code_region();
        let image =
            testdata::CODE_BASE..testdata::CODE_BASE + testdata::linked_image().len() as u32;
        let mut w = discover(&code, testdata::CODE_BASE, image);
        let m = Map::parse("0x1c08000 0x1000 panel_bus").unwrap();
        m.name_windows(&mut w);
        let bus = w.iter().find(|w| w.page == 0x1c08000).unwrap();
        assert_eq!(bus.label(), "panel_bus");
    }

    #[test]
    fn a_trace_line_round_trips() {
        let a = Access {
            pc: 0x0200_02f0,
            write: true,
            addr: 0x01c0_8004,
            width: 4,
            value: 0x13,
        };
        let line = format_access(&a);
        assert_eq!(line, "mmio 020002f0 w 01c08004 4 00000013");
        assert_eq!(parse_trace(&line), vec![a]);
    }

    #[test]
    fn a_trace_mixed_into_other_output_still_parses() {
        let text = "pi32emu: starting\nmmio 00000100 r 01c08008 4 00000000\nnot a trace line\n\
                    mmio 00000104 w 01c08000 1 00000004\ntrap: halted\n";
        let t = parse_trace(text);
        assert_eq!(t.len(), 2);
        assert!(!t[0].write);
        assert_eq!(t[0].addr, 0x01c0_8008);
        assert!(t[1].write);
        assert_eq!(t[1].width, 1);
    }

    #[test]
    fn a_malformed_line_is_skipped_not_guessed_at() {
        assert!(parse_trace("mmio zz w 01c08000 4 0").is_empty());
        assert!(parse_trace("mmio 00000100 x 01c08000 4 0").is_empty());
        assert!(parse_trace("mmio 00000100 w 01c08000").is_empty());
    }

    #[test]
    fn sequences_split_at_the_command_register() {
        let cmd = 0x01c0_8000;
        let dat = 0x01c0_8004;
        let busy = 0x01c0_8008;
        let mk = |w: bool, addr: u32, value: u32| Access {
            pc: 0,
            write: w,
            addr,
            width: 4,
            value,
        };
        let trace = vec![
            mk(false, busy, 0), // a poll, which is not protocol
            mk(true, cmd, 0x01),
            mk(true, dat, 0x07),
            mk(true, dat, 0x07),
            mk(false, busy, 0),
            mk(true, cmd, 0x13),
            mk(true, dat, 0xAA),
            mk(true, cmd, 0x12),
        ];
        let s = sequences(&trace, cmd, dat);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].cmd, 0x01);
        assert_eq!(s[0].data, vec![0x07, 0x07]);
        assert_eq!(s[1].cmd, 0x13);
        assert_eq!(s[1].data, vec![0xAA]);
        assert_eq!(s[2].cmd, 0x12);
        assert!(s[2].data.is_empty(), "a bare command has no data");
    }

    #[test]
    fn data_before_any_command_is_dropped() {
        let cmd = 0x1000;
        let dat = 0x1004;
        let trace = vec![
            Access {
                pc: 0,
                write: true,
                addr: dat,
                width: 1,
                value: 0xFF,
            },
            Access {
                pc: 2,
                write: true,
                addr: cmd,
                width: 1,
                value: 0x10,
            },
        ];
        let s = sequences(&trace, cmd, dat);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].cmd, 0x10);
        assert!(s[0].data.is_empty());
    }

    #[test]
    fn the_write_histogram_finds_the_busy_registers() {
        let trace: Vec<Access> = (0..10)
            .map(|i| Access {
                pc: i,
                write: true,
                addr: if i % 5 == 0 { 0x1000 } else { 0x1004 },
                width: 1,
                value: i,
            })
            .collect();
        let h = write_histogram(&trace);
        assert_eq!(h[0], (0x1004, 8));
        assert_eq!(h[1], (0x1000, 2));
    }
}

#[cfg(test)]
mod end_to_end {
    use super::*;
    use crate::testdata;
    use pi32v2_emu::{Emu, mem::Prot};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// The whole driver-recovery path, from the fixture's ELF to the bus
    /// protocol, with nothing told to it that a stripped image would not say.
    ///
    /// This is the test the module exists for. Static discovery proposes the
    /// windows; the emulator runs the routine with all of them mapped; the
    /// trace says which were actually touched; and the grouped result is
    /// compared against the table in `samples/firmware-shaped.c`. If the
    /// command sequence this recovers ever stops matching that table, either
    /// the emulator's semantics or this grouping has drifted, and the
    /// comparison says which byte.
    ///
    /// Note what is *not* done: picking the busiest window and calling it the
    /// bus. The `.bss` page is referenced more often than the bus page here,
    /// because RAM pointers outnumber device pointers in ordinary code, and a
    /// first version of this test asserted the opposite and failed. Mapping
    /// every candidate and letting the trace decide is both more honest and
    /// what a person does: you do not know which window is the peripheral
    /// until you watch the routine use it.
    #[test]
    fn the_panel_init_protocol_is_recovered_from_the_image() {
        // 1. Propose the windows, without being told any of them.
        let code = testdata::code_region();
        let image =
            testdata::CODE_BASE..testdata::CODE_BASE + testdata::linked_image().len() as u32;
        let windows: Vec<Window> = discover(&code, testdata::CODE_BASE, image)
            .into_iter()
            .filter(|w| w.likely())
            .collect();
        assert!(
            windows.iter().any(|w| w.page == 0x01c0_8000),
            "the bus page is not among the candidates: {:?}",
            windows
                .iter()
                .map(|w| format!("{:08x}", w.page))
                .collect::<Vec<_>>()
        );

        // 2. Run `panel_init` with every candidate mapped and watched.
        let elf = testdata::code_elf();
        let entry = pi32v2_emu::elf::symbols(&elf)
            .into_iter()
            .find(|(n, _, _)| n == "panel_init")
            .map(|(_, v, _)| v)
            .expect("panel_init is in the symbol table");

        let log: Rc<RefCell<Vec<Access>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = log.clone();
        let mut emu = Emu::new();
        emu.load_elf(&elf).expect("the fixture loads");
        for w in &windows {
            // Only what the ELF did not already bring: re-mapping a segment
            // the loader placed would zero it.
            if !emu.mem.is_mapped(w.page) {
                emu.mem.map(w.page, PAGE, Prot::ReadWrite);
            }
        }
        emu.map_stack(0x8_0000, 64 * 1024);
        emu.regs.set_pc(entry);
        emu.max_steps = 2_000_000;
        const DONE: u32 = 0xDEAD_0000;
        emu.regs.set_by_name("rets", DONE as u64);
        emu.halt_at = Some(DONE);
        emu.watch = windows.iter().map(|w| (w.page, PAGE)).collect();
        emu.watcher = Some(Box::new(move |a| {
            sink.borrow_mut().push(Access {
                pc: a.pc,
                write: a.write,
                addr: a.addr,
                width: a.size,
                value: a.value as u32,
            })
        }));
        let trap = emu.run();
        emu.watcher = None;
        let trace = Rc::try_unwrap(log).expect("watcher dropped").into_inner();
        assert!(!trace.is_empty(), "no bus accesses at all; trap was {trap}");

        // 3. The two busiest write addresses are the command and data
        //    registers. Found from the trace, not assumed.
        let hist = write_histogram(&trace);
        assert!(hist.len() >= 2, "only {} written addresses", hist.len());
        let (cmd_addr, data_addr) = (hist[0].0.min(hist[1].0), hist[0].0.max(hist[1].0));
        assert_eq!(cmd_addr, 0x01c0_8000);
        assert_eq!(data_addr, 0x01c0_8004);

        // 4. Group, and compare with the table in the sample.
        let seqs = sequences(&trace, cmd_addr, data_addr);
        let got: Vec<(u32, Vec<u32>)> = seqs.iter().map(|s| (s.cmd, s.data.clone())).collect();
        #[rustfmt::skip]
        let init_seq: [u32; 30] = [
            0x01, 0x07, 0x07, 0x3f, 0x3f, 0x00, 0x06, 0x17, 0x17, 0x17,
            0x04, 0x00, 0x61, 0x03, 0x20, 0x01, 0xe0, 0x15, 0x00, 0x50,
            0x11, 0x07, 0x60, 0x22, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut want: Vec<(u32, Vec<u32>)> =
            init_seq.chunks(2).map(|p| (p[0], vec![p[1]])).collect();
        // `panel_init` ends with a bare `send_cmd(0x04)` after the table.
        want.push((0x04, Vec::new()));
        assert_eq!(
            got, want,
            "recovered protocol does not match the sample's own table"
        );
    }
}
