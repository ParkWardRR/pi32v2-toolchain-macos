// SPDX-License-Identifier: BlueOak-1.0.0
//! `pi32fw` — what is in this firmware image, and where.
//!
//! `pi32d` decodes bytes you have already found and `pi32emu` runs code you
//! have already isolated. This is the tool for the step before both: a flash
//! dump arrives, and nothing in it is labelled.
//!
//! Every subcommand takes `--json`, because the point of a triage tool is to
//! be driven by something else.

use pi32v2_fw::{cfg, class::Class, container, diff, image::Image, json, loadaddr, mmio, strings};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
pi32fw — triage a pi32v2 firmware image

usage:
  pi32fw info <image>          what the image is made of, in one screen
  pi32fw base <image>          what address the image was linked at, worked
                               out from its own pointer tables
  pi32fw map <image>           every region, classified, with the evidence
  pi32fw strings <image>       printable runs, and what references them
  pi32fw funcs <image>         recover functions by walking the code
  pi32fw callgraph <image>     the call graph, as text or Graphviz
  pi32fw mmio <image>          candidate device windows the code points at,
                               and — with --trace — what a run did to them
  pi32fw diff <a> <b>          what changed between two images, matched by
                               function shape so a relink is not a rewrite
  pi32fw unpack <image>        look for a record table naming the payloads
                               inside, and with -o extract them
  pi32fw carve <image>         write each region out as its own file
  pi32fw dis <image>           disassemble one region, with symbols applied

  <image> may be `-` to read from stdin.

common options:
  --base <addr>                the address the first byte has (default 0)
  --region <off>:<len>         work on this slice of the image only. Offsets
                               are into the file; the address of the slice is
                               --base plus the offset.
  --json                       machine-readable output
  --help

map and info:
  --window <bytes>             classification window (default 1024). Regions
                               are reported at this granularity and no finer.
  --min-score <f>              override the score at which a region is called
                               code (default 0.60)

strings:
  --min <n>                    shortest run to report (default 4)
  --refs                       also find the instructions that materialise
                               each string's address. Needs a code region:
                               pass --code-region, or let it use the largest
                               region the map calls code.
  --code-region <off>:<len>    the region to search for references
  --ascii / --utf16            only this encoding

funcs and callgraph and dis:
  --entry <addr>               an entry point; repeatable. Without one, the
                               only seeds are the call targets a linear
                               prepass finds.
  --elf <file>                 take entry points and names from this ELF's
                               symbol table. The ELF is read for symbols
                               only; the bytes analysed are still the image's.
  --code-region <off>:<len>    the region to walk (default: the largest region
                               the map calls code)
  --incomplete                 list only functions with a dead end or a gap —
                               the ones worth looking at by hand
  --dot                        callgraph as Graphviz

base:
  --min-base <addr>            lowest candidate to consider (default 0x1000).
                               Zero lets a genuinely low-linked image be
                               found, at the cost of every small constant in
                               the region becoming a candidate.

unpack:
  -o <dir>                     extract the entries a reading describes. Without
                               it, the readings are only reported.
  --limit <bytes>              how far into the image to look for a table
                               (default 0x10000)

mmio:
  --map-file <file>            names for address ranges, `<addr> <len> <name>`
                               per line. There is no built-in register map:
                               every entry in one would be a guess.
  --trace <file>               a trace from `pi32emu --trace-mmio`. Summarises
                               it, and with --cmd/--data groups it into the
                               command/data sequences a bus driver emits.
  --cmd <addr>                 the command register
  --data <addr>                the data register
  --all                        include windows only one instruction names

carve:
  -o <dir>                     where to write (required)
  --only <class>               only regions of this class: code, text, data,
                               opaque, zero, erased

Region classes are measured, not read out of a header: see the documentation
for `pi32v2_fw::class`, which prints the measurements it is based on.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pi32fw: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Parsed command line.
struct Opts {
    cmd: String,
    path: Option<String>,
    /// The second image, for `diff`.
    path2: Option<String>,
    base: u32,
    region: Option<(usize, usize)>,
    code_region: Option<(usize, usize)>,
    window: usize,
    min_score: Option<f64>,
    min_base: Option<u32>,
    map_file: Option<String>,
    trace_file: Option<String>,
    cmd_reg: Option<u32>,
    data_reg: Option<u32>,
    all: bool,
    limit: Option<usize>,
    min_len: usize,
    refs: bool,
    encodings: Vec<strings::Encoding>,
    entries: Vec<u32>,
    elf: Option<String>,
    incomplete: bool,
    dot: bool,
    out_dir: Option<String>,
    only: Option<Class>,
    json: bool,
}

fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return Ok(());
    }
    let o = parse(args)?;
    // `diff` is the one command that takes two images, so it loads its own
    // and does not go through the single-image slicing below.
    if o.cmd == "diff" {
        return cmd_diff(&o);
    }
    let bytes = read_input(o.path.as_deref())?;
    let (bytes, base) = match o.region {
        Some((off, len)) => {
            if off > bytes.len() {
                return Err(format!(
                    "--region {off:#x} is past the end of a {:#x}-byte image",
                    bytes.len()
                ));
            }
            let end = (off + len).min(bytes.len());
            (bytes[off..end].to_vec(), o.base.wrapping_add(off as u32))
        }
        None => (bytes, o.base),
    };
    let img = Image::new(bytes, base);

    match o.cmd.as_str() {
        "info" => cmd_info(&img, &o),
        "base" => cmd_base(&img, &o),
        "map" => cmd_map(&img, &o),
        "strings" => cmd_strings(&img, &o),
        "funcs" => cmd_funcs(&img, &o),
        "callgraph" => cmd_callgraph(&img, &o),
        "mmio" => cmd_mmio(&img, &o),
        "unpack" => cmd_unpack(&img, &o),
        "carve" => cmd_carve(&img, &o),
        "dis" => cmd_dis(&img, &o),
        other => Err(format!("unknown command `{other}`; try --help")),
    }
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        cmd: String::new(),
        path: None,
        path2: None,
        base: 0,
        region: None,
        code_region: None,
        window: pi32v2_fw::image::DEFAULT_WINDOW,
        min_score: None,
        min_base: None,
        map_file: None,
        trace_file: None,
        cmd_reg: None,
        data_reg: None,
        all: false,
        limit: None,
        min_len: strings::DEFAULT_MIN,
        refs: false,
        encodings: Vec::new(),
        entries: Vec::new(),
        elf: None,
        incomplete: false,
        dot: false,
        out_dir: None,
        only: None,
        json: false,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut next = |what: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{what} needs a value"))
        };
        match a {
            "--base" => o.base = parse_u32(&next("--base")?)?,
            "--region" => o.region = Some(parse_span(&next("--region")?)?),
            "--code-region" => o.code_region = Some(parse_span(&next("--code-region")?)?),
            "--window" => {
                o.window = next("--window")?
                    .parse()
                    .map_err(|_| "--window wants a byte count".to_string())?
            }
            "--min-score" => {
                o.min_score = Some(
                    next("--min-score")?
                        .parse()
                        .map_err(|_| "--min-score wants a number".to_string())?,
                )
            }
            "--min-base" => o.min_base = Some(parse_u32(&next("--min-base")?)?),
            "--min" => {
                o.min_len = next("--min")?
                    .parse()
                    .map_err(|_| "--min wants a length".to_string())?
            }
            "--map-file" => o.map_file = Some(next("--map-file")?),
            "--trace" => o.trace_file = Some(next("--trace")?),
            "--cmd" => o.cmd_reg = Some(parse_u32(&next("--cmd")?)?),
            "--data" => o.data_reg = Some(parse_u32(&next("--data")?)?),
            "--all" => o.all = true,
            "--limit" => {
                o.limit = Some(
                    parse_u32(&next("--limit")?).map_err(|e| format!("--limit: {e}"))? as usize,
                )
            }
            "--refs" => o.refs = true,
            "--ascii" => o.encodings.push(strings::Encoding::Ascii),
            "--utf16" => o.encodings.push(strings::Encoding::Utf16Le),
            "--entry" => o.entries.push(parse_u32(&next("--entry")?)?),
            "--elf" => o.elf = Some(next("--elf")?),
            "--incomplete" => o.incomplete = true,
            "--dot" => o.dot = true,
            "-o" => o.out_dir = Some(next("-o")?),
            "--only" => {
                let v = next("--only")?;
                o.only = Some(parse_class(&v)?);
            }
            "--json" => o.json = true,
            _ if a.starts_with('-') && a != "-" => {
                return Err(format!("unknown option `{a}`; try --help"));
            }
            _ if o.cmd.is_empty() => o.cmd = a.to_string(),
            _ if o.path.is_none() => o.path = Some(a.to_string()),
            _ if o.path2.is_none() => o.path2 = Some(a.to_string()),
            _ => return Err(format!("unexpected argument `{a}`")),
        }
        i += 1;
    }
    if o.cmd.is_empty() {
        return Err("no command; try --help".into());
    }
    if o.encodings.is_empty() {
        o.encodings = vec![strings::Encoding::Ascii, strings::Encoding::Utf16Le];
    }
    Ok(o)
}

fn parse_u32(s: &str) -> Result<u32, String> {
    let t = s.trim();
    let r = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16),
        None => t.parse(),
    };
    r.map_err(|_| format!("`{s}` is not an address"))
}

fn parse_span(s: &str) -> Result<(usize, usize), String> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| format!("`{s}` should be <off>:<len>"))?;
    Ok((parse_u32(a)? as usize, parse_u32(b)? as usize))
}

fn parse_class(s: &str) -> Result<Class, String> {
    Ok(match s {
        "code" => Class::Code,
        "text" => Class::Text,
        "data" => Class::Data,
        "opaque" => Class::Opaque,
        "zero" => Class::Zero,
        "erased" => Class::Erased,
        _ => return Err(format!("`{s}` is not a region class")),
    })
}

fn read_input(path: Option<&str>) -> Result<Vec<u8>, String> {
    match path {
        None => Err("no image given; try --help".into()),
        Some("-") => {
            let mut v = Vec::new();
            std::io::stdin()
                .read_to_end(&mut v)
                .map_err(|e| format!("reading stdin: {e}"))?;
            Ok(v)
        }
        Some(p) => std::fs::read(p).map_err(|e| format!("reading {p}: {e}")),
    }
}

/// The region a code-walking command should work on.
///
/// Explicit `--code-region` wins. Otherwise take the largest region the map
/// calls code — and say so on stderr, because a tool that silently picks a
/// region for you should at least tell you which one.
fn pick_code_region(img: &Image, o: &Opts) -> Result<(usize, usize), String> {
    if let Some(span) = o.code_region {
        return Ok(span);
    }
    let regions = img.map(o.window);
    let code = img.code_regions(&regions);
    match code.first() {
        Some(r) => {
            if !o.json {
                eprintln!(
                    "pi32fw: using the largest code region, {:#x}+{:#x} (score {:.3}); \
                     pass --code-region to override",
                    r.off, r.len, r.scores.code_score
                );
            }
            Ok((r.off, r.len))
        }
        None => Err("no region of this image classifies as code; pass --code-region".into()),
    }
}

fn symbols_from_elf(path: &str) -> Result<BTreeMap<u32, String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let syms = pi32v2_emu::elf::symbols(&bytes);
    if syms.is_empty() {
        eprintln!("pi32fw: {path} has no symbol table");
    }
    Ok(syms.into_iter().map(|(n, v, _)| (v, n)).collect())
}

fn cmd_info(img: &Image, o: &Opts) -> Result<(), String> {
    let regions = img.map(o.window);
    let sum = pi32v2_fw::image::Summary::of(img, &regions);
    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.u64_field("bytes", sum.bytes as u64);
        w.addr_field("base", sum.base);
        w.f64_field("entropy", sum.entropy);
        w.u64_field("regions", sum.regions as u64);
        w.object_field("bytes_by_class");
        for (c, n) in pi32v2_fw::image::Summary::CLASSES.iter().zip(sum.by_class) {
            w.u64_field(c.name(), n as u64);
        }
        w.end_object();
        if let Some((off, len)) = sum.largest_code {
            w.object_field("largest_code");
            w.u64_field("off", off as u64);
            w.u64_field("len", len as u64);
            w.addr_field("addr", img.addr_of(off));
            w.end_object();
        }
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }
    println!(
        "bytes             {} ({:.1} KiB)",
        sum.bytes,
        sum.bytes as f64 / 1024.0
    );
    println!("base              {:#010x}", sum.base);
    println!("entropy           {:.3} bits/byte", sum.entropy);
    println!("regions           {}", sum.regions);
    println!();
    println!("{:<8} {:>10} {:>7}", "class", "bytes", "share");
    for (c, n) in pi32v2_fw::image::Summary::CLASSES.iter().zip(sum.by_class) {
        if n == 0 {
            continue;
        }
        println!(
            "{:<8} {:>10} {:>6.1}%  {}",
            c.name(),
            n,
            100.0 * n as f64 / sum.bytes.max(1) as f64,
            c.glyph()
        );
    }
    match sum.largest_code {
        Some((off, len)) => {
            println!();
            println!(
                "largest code      {:#x}+{:#x} at {:#010x}",
                off,
                len,
                img.addr_of(off)
            );
            println!("                  pi32fw funcs --code-region {off:#x}:{len:#x}");
        }
        None => {
            println!();
            println!("largest code      none — nothing here measures as pi32v2 code");
        }
    }
    println!();
    println!("{}", img.strip(&regions, 64));
    Ok(())
}

fn cmd_base(img: &Image, o: &Opts) -> Result<(), String> {
    // The code region supplies the pointer constants for the corroborating
    // method; the whole image supplies the strings and tables for the
    // decisive one. A region that cannot be found is not fatal here — the
    // pointer-table method does not need one.
    let code = match pick_code_region(img, o) {
        Ok((off, len)) => img.slice(off, len).to_vec(),
        Err(_) => Vec::new(),
    };
    let min_base = o.min_base.unwrap_or(loadaddr::MIN_BASE);
    let inf = loadaddr::infer(&img.bytes, &code, min_base);

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        match inf.corroborated {
            Some(b) => w.addr_field("base", b),
            None => w.str_field("base", "unknown"),
        }
        w.array_field("pointer_tables");
        for t in inf.tables.iter().take(8) {
            w.begin_object();
            w.addr_field("base", t.base);
            w.u64_field("table_off", t.at as u64);
            w.u64_field("run", t.run as u64);
            w.u64_field("score", t.score as u64);
            w.end_object();
        }
        w.end_array();
        w.array_field("pointer_constant_intervals");
        for iv in inf.intervals.iter().take(8) {
            w.begin_object();
            w.addr_field("low", iv.low);
            w.addr_field("high", iv.high);
            w.u64_field("width", iv.width() as u64);
            w.u64_field("hits", iv.hits as u64);
            w.end_object();
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }

    match inf.corroborated {
        Some(b) => {
            println!("base              {b:#010x}");
            println!("                  from a pointer table, corroborated by the");
            println!("                  pointer constants in the code region");
        }
        None if !inf.tables.is_empty() => {
            println!(
                "base              {:#010x}  (uncorroborated)",
                inf.tables[0].base
            );
        }
        None => println!("base              unknown — no pointer table found"),
    }
    if !inf.tables.is_empty() {
        println!();
        println!(
            "{:>10} {:>10} {:>5} {:>6}",
            "base", "table at", "run", "score"
        );
        for t in inf.tables.iter().take(8) {
            println!(
                "{:>10} {:>10x} {:>5} {:>6}",
                format!("{:08x}", t.base),
                t.at,
                t.run,
                t.score
            );
        }
    }
    if !inf.intervals.is_empty() {
        println!();
        println!("pointer-constant intervals (weaker evidence; see the docs):");
        println!("{:>10} {:>10} {:>8} {:>5}", "low", "high", "width", "ptrs");
        for iv in inf.intervals.iter().take(5) {
            println!(
                "{:>10} {:>10} {:>8} {:>5}",
                format!("{:08x}", iv.low),
                format!("{:08x}", iv.high),
                iv.width(),
                iv.hits
            );
        }
    }
    Ok(())
}

fn cmd_map(img: &Image, o: &Opts) -> Result<(), String> {
    let regions = img.map(o.window);
    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.addr_field("base", img.base);
        w.u64_field("window", o.window as u64);
        w.array_field("regions");
        for r in &regions {
            w.begin_object();
            w.u64_field("off", r.off as u64);
            w.u64_field("len", r.len as u64);
            w.addr_field("addr", r.addr(img));
            w.str_field("class", r.class.name());
            w.object_field("scores");
            w.f64_field("code_score", r.scores.code_score);
            w.f64_field("entropy", r.scores.entropy);
            w.f64_field("printable", r.scores.printable);
            w.f64_field("recognition", r.scores.recognition);
            w.f64_field("wide", r.scores.wide);
            w.f64_field("parallel", r.scores.parallel);
            w.f64_field("mnemonic_spread", r.scores.mnemonic_spread);
            w.f64_field("boundary_lift", r.scores.boundary_lift);
            w.f64_field("boundary_density", r.scores.boundary_density);
            w.u64_field("insns", r.scores.insns as u64);
            w.u64_field("targets", r.scores.targets as u64);
            w.u64_field("targets_in_region", r.scores.targets_in_region as u64);
            w.u64_field("targets_on_boundary", r.scores.targets_on_boundary as u64);
            w.u64_field("returns", r.scores.returns as u64);
            w.end_object();
            w.end_object();
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }
    println!(
        "{:>10} {:>10} {:>10} {:<7} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6}",
        "off", "len", "addr", "class", "score", "entrpy", "recog", "wide", "lift", "ret"
    );
    for r in &regions {
        let s = &r.scores;
        println!(
            "{:>10x} {:>10x} {:>10} {:<7} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>6.3} {:>6}",
            r.off,
            r.len,
            format!("{:08x}", r.addr(img)),
            r.class.name(),
            s.code_score,
            s.entropy,
            s.recognition,
            s.wide,
            s.boundary_lift,
            s.returns
        );
    }
    println!();
    println!("{}", img.strip(&regions, 64));
    Ok(())
}

fn cmd_strings(img: &Image, o: &Opts) -> Result<(), String> {
    let all = strings::find(&img.bytes, img.base, o.min_len);
    let found: Vec<strings::Found> = all
        .into_iter()
        .filter(|f| o.encodings.contains(&f.encoding))
        .collect();

    let refs: Vec<Vec<strings::Reference>> = if o.refs {
        let (off, len) = pick_code_region(img, o)?;
        let code = img.slice(off, len).to_vec();
        let paired = strings::with_references(&found, &code, img.addr_of(off));
        paired.into_iter().map(|(_, r)| r).collect()
    } else {
        vec![Vec::new(); found.len()]
    };

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.array_field("strings");
        for (f, rs) in found.iter().zip(&refs) {
            w.begin_object();
            w.u64_field("off", f.off as u64);
            w.addr_field("addr", f.addr);
            w.str_field("encoding", f.encoding.name());
            w.bool_field("terminated", f.terminated);
            w.str_field("text", &f.text);
            if o.refs {
                w.array_field("referenced_by");
                for r in rs {
                    w.begin_object();
                    w.addr_field("from", r.from);
                    w.str_field("insn", &r.text);
                    w.end_object();
                }
                w.end_array();
            }
            w.end_object();
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for (f, rs) in found.iter().zip(&refs) {
        let _ = writeln!(
            out,
            "{:08x}  {:<7} {}{}",
            f.addr,
            f.encoding.name(),
            if f.terminated { "" } else { "~" },
            f.text
        );
        for r in rs {
            let _ = writeln!(out, "          ref {:08x}  {}", r.from, r.text);
        }
    }
    Ok(())
}

fn recover_for(img: &Image, o: &Opts) -> Result<(cfg::Recovery, usize, usize), String> {
    let (off, len) = pick_code_region(img, o)?;
    let code = img.slice(off, len).to_vec();
    let names = match &o.elf {
        Some(p) => symbols_from_elf(p)?,
        None => BTreeMap::new(),
    };
    let r = cfg::recover(&code, img.addr_of(off), &o.entries, &names);
    Ok((r, off, len))
}

fn cmd_funcs(img: &Image, o: &Opts) -> Result<(), String> {
    let (r, off, len) = recover_for(img, o)?;
    let shown: Vec<&cfg::Function> = r
        .functions
        .iter()
        .filter(|f| !o.incomplete || !f.complete())
        .collect();

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.u64_field("region_off", off as u64);
        w.u64_field("region_len", len as u64);
        w.array_field("functions");
        for f in &shown {
            w.begin_object();
            w.addr_field("entry", f.entry);
            w.str_field("name", &f.label());
            w.bool_field("named", f.name.is_some());
            w.str_field("seed", f.seed.name());
            w.u64_field("blocks", f.blocks.len() as u64);
            w.u64_field("insns", f.insns as u64);
            w.u64_field("covered", f.covered as u64);
            w.addr_field("extent_lo", f.extent.0);
            w.addr_field("extent_hi", f.extent.1);
            w.u64_field("returns", f.returns as u64);
            w.u64_field("indirect", f.indirect as u64);
            w.u64_field("gap_bytes", f.gap_bytes as u64);
            w.bool_field("truncated", f.truncated);
            w.bool_field("complete", f.complete());
            w.array_field("calls");
            for c in &f.calls {
                w.addr_item(*c);
            }
            w.end_array();
            w.end_object();
        }
        w.end_array();
        w.array_field("calls_out_of_region");
        for (from, to) in &r.calls_out_of_region {
            w.begin_object();
            w.addr_field("from", *from);
            w.addr_field("to", *to);
            w.end_object();
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }

    println!(
        "{:>10} {:>6} {:>6} {:>6} {:>4} {:>4} {:>6} {:<5} {:<12} name",
        "entry", "blocks", "insns", "bytes", "ret", "ind", "gap", "done", "seed"
    );
    for f in &shown {
        println!(
            "{:>10} {:>6} {:>6} {:>6} {:>4} {:>4} {:>6} {:<5} {:<12} {}",
            format!("{:08x}", f.entry),
            f.blocks.len(),
            f.insns,
            f.covered,
            f.returns,
            f.indirect,
            f.gap_bytes,
            if f.complete() { "yes" } else { "no" },
            f.seed.name(),
            f.label()
        );
    }
    println!();
    println!(
        "{} functions, {} bytes reachable of {} in the region",
        r.functions.len(),
        r.covered_bytes(),
        len
    );
    if !r.calls_out_of_region.is_empty() {
        println!(
            "{} calls leave the region; first is {:08x} -> {:08x}",
            r.calls_out_of_region.len(),
            r.calls_out_of_region[0].0,
            r.calls_out_of_region[0].1
        );
    }
    if !r.dead_seeds.is_empty() {
        println!("{} proposed entries did not decode", r.dead_seeds.len());
    }
    Ok(())
}

fn cmd_callgraph(img: &Image, o: &Opts) -> Result<(), String> {
    let (r, _, _) = recover_for(img, o)?;
    let name_of = |a: u32| {
        r.find(a)
            .map(|f| f.label())
            .unwrap_or_else(|| format!("sub_{a:08x}"))
    };
    if o.dot {
        println!("digraph callgraph {{");
        println!("  node [shape=box fontname=\"monospace\"];");
        for (from, tos) in cfg::call_graph(&r) {
            println!("  \"{}\";", name_of(from));
            for t in tos {
                println!("  \"{}\" -> \"{}\";", name_of(from), name_of(t));
            }
        }
        println!("}}");
        return Ok(());
    }
    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.array_field("nodes");
        for f in &r.functions {
            w.begin_object();
            w.addr_field("entry", f.entry);
            w.str_field("name", &f.label());
            w.end_object();
        }
        w.end_array();
        w.array_field("edges");
        for (from, tos) in cfg::call_graph(&r) {
            for t in tos {
                w.begin_object();
                w.addr_field("from", from);
                w.addr_field("to", t);
                w.end_object();
            }
        }
        w.end_array();
        w.array_field("roots");
        for f in r.roots() {
            w.addr_item(f.entry);
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }
    for (from, tos) in cfg::call_graph(&r) {
        if tos.is_empty() {
            continue;
        }
        println!("{:08x} {}", from, name_of(from));
        for t in tos {
            println!("         -> {:08x} {}", t, name_of(t));
        }
    }
    let roots: Vec<String> = r.roots().iter().map(|f| f.label()).collect();
    println!();
    println!("roots ({}): {}", roots.len(), roots.join(" "));
    Ok(())
}

fn cmd_mmio(img: &Image, o: &Opts) -> Result<(), String> {
    let (off, len) = pick_code_region(img, o)?;
    let code = img.slice(off, len).to_vec();
    let code_base = img.addr_of(off);
    // Constants that land inside the image are data pointers, not devices.
    let image = img.base..img.base.wrapping_add(img.len() as u32);
    let mut windows = mmio::discover(&code, code_base, image);
    if let Some(p) = &o.map_file {
        let text = std::fs::read_to_string(p).map_err(|e| format!("reading {p}: {e}"))?;
        mmio::Map::parse(&text)?.name_windows(&mut windows);
    }
    if !o.all {
        windows.retain(|w| w.likely());
    }

    let trace = match &o.trace_file {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("reading {p}: {e}"))?;
            mmio::parse_trace(&text)
        }
        None => Vec::new(),
    };
    let seqs = match (o.cmd_reg, o.data_reg) {
        (Some(c), Some(d)) => mmio::sequences(&trace, c, d),
        _ => Vec::new(),
    };

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.array_field("windows");
        for win in &windows {
            w.begin_object();
            w.addr_field("page", win.page);
            w.str_field("name", &win.label());
            w.addr_field("span_lo", win.span.0);
            w.addr_field("span_hi", win.span.1);
            w.bool_field("likely", win.likely());
            w.array_field("named_from");
            for a in &win.named_from {
                w.addr_item(*a);
            }
            w.end_array();
            w.end_object();
        }
        w.end_array();
        if o.trace_file.is_some() {
            w.u64_field("trace_accesses", trace.len() as u64);
            w.array_field("write_histogram");
            for (addr, n) in mmio::write_histogram(&trace) {
                w.begin_object();
                w.addr_field("addr", addr);
                w.u64_field("writes", n as u64);
                w.end_object();
            }
            w.end_array();
            w.array_field("sequences");
            for s in &seqs {
                w.begin_object();
                w.addr_field("pc", s.pc);
                w.u64_field("cmd", s.cmd as u64);
                w.array_field("data");
                for d in &s.data {
                    w.u64_item(*d as u64);
                }
                w.end_array();
                w.end_object();
            }
            w.end_array();
        }
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }

    println!("candidate device windows, from the constants the code materialises");
    println!(
        "{:>10} {:>10} {:>10} {:>5}  name",
        "page", "lowest", "highest", "refs",
    );
    for win in &windows {
        println!(
            "{:>10} {:>10} {:>10} {:>5}  {}",
            format!("{:08x}", win.page),
            format!("{:08x}", win.span.0),
            format!("{:08x}", win.span.1),
            win.named_from.len(),
            win.label()
        );
    }
    if windows.is_empty() {
        println!(
            "  (none named from {} or more places; --all shows the rest)",
            mmio::LIKELY_HITS
        );
    }
    println!();
    println!("A window is a constant the code points at and the image does not contain,");
    println!("so RAM appears here as well as hardware. To see what is actually done to");
    println!("one, run the routine:");
    println!(
        "  pi32emu <elf> --entry <fn> --map {:08x}:1000 --trace-mmio > trace.txt",
        windows.first().map(|w| w.page).unwrap_or(0)
    );

    if o.trace_file.is_some() {
        println!();
        println!("trace: {} accesses", trace.len());
        println!("{:>10} {:>8}", "addr", "writes");
        for (addr, n) in mmio::write_histogram(&trace).iter().take(12) {
            println!("{:>10} {:>8}", format!("{addr:08x}"), n);
        }
        if seqs.is_empty() && (o.cmd_reg.is_none() || o.data_reg.is_none()) {
            println!();
            println!("pass --cmd and --data (the top two addresses above are the usual");
            println!("candidates) to group the trace into command/data sequences.");
        }
        for s in &seqs {
            let data: Vec<String> = s.data.iter().map(|d| format!("{d:02x}")).collect();
            println!(
                "cmd {:02x}  from {:08x}  data [{}]",
                s.cmd,
                s.pc,
                data.join(" ")
            );
        }
    }
    Ok(())
}

fn cmd_diff(o: &Opts) -> Result<(), String> {
    let pa = o.path.as_deref().ok_or("diff needs two images")?;
    let pb = o.path2.as_deref().ok_or("diff needs a second image")?;
    let a = Image::new(read_input(Some(pa))?, o.base);
    let b = Image::new(read_input(Some(pb))?, o.base);
    let c = diff::compare(&a, &b, o.window);

    // Function-level diff needs a code region in each. Take the largest the
    // map calls code in each image independently: the whole point is that the
    // two need not be in the same place.
    let pick = |img: &Image| -> Option<(usize, usize)> {
        let regions = img.map(o.window);
        img.code_regions(&regions).first().map(|r| (r.off, r.len))
    };
    let names = match &o.elf {
        Some(p) => symbols_from_elf(p)?,
        None => BTreeMap::new(),
    };
    let fd = match (o.code_region.or_else(|| pick(&a)), pick(&b)) {
        (Some((ao, al)), Some((bo, bl))) => {
            let (ac, bc) = (a.slice(ao, al).to_vec(), b.slice(bo, bl).to_vec());
            let (ab, bb) = (a.addr_of(ao), b.addr_of(bo));
            let ra = cfg::recover(&ac, ab, &o.entries, &names);
            let rb = cfg::recover(&bc, bb, &o.entries, &names);
            Some(diff::function_diff(&ra, &ac, ab, &rb, &bc, bb))
        }
        _ => None,
    };

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.u64_field("bytes_a", a.len() as u64);
        w.u64_field("bytes_b", b.len() as u64);
        w.f64_field("identical_fraction", c.identical);
        w.u64_field("runs", c.runs.len() as u64);
        w.array_field("bytes_by_class");
        for (cl, na, nb) in &c.regions.by_class {
            w.begin_object();
            w.str_field("class", cl.name());
            w.u64_field("a", *na as u64);
            w.u64_field("b", *nb as u64);
            w.end_object();
        }
        w.end_array();
        if let Some(fd) = &fd {
            w.object_field("functions");
            w.u64_field("unchanged", fd.unchanged.len() as u64);
            w.u64_field("moved", fd.moved.len() as u64);
            w.u64_field("added", fd.added.len() as u64);
            w.u64_field("removed", fd.removed.len() as u64);
            w.array_field("same_shape_different_bytes");
            for p in &fd.same_shape_different_bytes {
                w.begin_object();
                w.addr_field("a", p.a);
                w.addr_field("b", p.b);
                w.i64_field("shift", p.shift);
                w.str_field("name", &p.name);
                w.end_object();
            }
            w.end_array();
            w.end_object();
        }
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }

    println!("a                 {pa}  ({} bytes)", a.len());
    println!("b                 {pb}  ({} bytes)", b.len());
    // Both the count and the percentage: a one-byte change in a 16 MB image
    // rounds to 100% identical, and a diff tool that prints only that has
    // told you nothing.
    let differing: usize = c.runs.iter().filter(|r| !r.same).map(|r| r.len).sum();
    println!(
        "byte-identical    {:.4}%  ({differing} bytes differ in {} run(s))",
        100.0 * c.identical,
        c.runs.iter().filter(|r| !r.same).count()
    );
    println!();
    println!("{:<8} {:>12} {:>12} {:>10}", "class", "a", "b", "change");
    for (cl, na, nb) in &c.regions.by_class {
        if *na == 0 && *nb == 0 {
            continue;
        }
        println!(
            "{:<8} {:>12} {:>12} {:>+10}",
            cl.name(),
            na,
            nb,
            *nb as i64 - *na as i64
        );
    }
    match fd {
        None => {
            println!();
            println!("no code region in one of the images, so no function-level diff");
        }
        Some(fd) => {
            println!();
            println!(
                "functions: {} unchanged, {} moved, {} added, {} removed",
                fd.unchanged.len(),
                fd.moved.len(),
                fd.added.len(),
                fd.removed.len()
            );
            if !fd.same_shape_different_bytes.is_empty() {
                println!();
                println!("same shape, different bytes — where the constants changed:");
                println!("{:>10} {:>10} {:>9}  name", "a", "b", "shift");
                for p in &fd.same_shape_different_bytes {
                    println!(
                        "{:>10} {:>10} {:>+9x}  {}",
                        format!("{:08x}", p.a),
                        format!("{:08x}", p.b),
                        p.shift,
                        p.name
                    );
                }
            }
            for (label, list) in [("added", &fd.added), ("removed", &fd.removed)] {
                if list.is_empty() {
                    continue;
                }
                println!();
                println!("{label}:");
                for e in list {
                    println!("  {e:08x}");
                }
            }
        }
    }
    Ok(())
}

fn cmd_unpack(img: &Image, o: &Opts) -> Result<(), String> {
    let limit = o.limit.unwrap_or(container::DEFAULT_LIMIT);
    let tables = container::find_tables(&img.bytes, limit);

    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.array_field("tables");
        for t in tables.iter().take(8) {
            w.begin_object();
            w.u64_field("at", t.at as u64);
            w.u64_field("stride", t.stride as u64);
            w.u64_field("name_field", t.name_field as u64);
            w.u64_field("off_field", t.off_field as u64);
            w.u64_field("len_field", t.len_field as u64);
            w.array_field("entries");
            for e in &t.entries {
                w.begin_object();
                w.str_field("name", &e.name);
                w.u64_field("off", e.off as u64);
                w.u64_field("len", e.len as u64);
                w.end_object();
            }
            w.end_array();
            w.end_object();
        }
        w.end_array();
        w.end_object();
        println!("{}", w.finish());
        return Ok(());
    }

    if tables.is_empty() {
        println!("no record table found in the first {limit:#x} bytes.");
        println!();
        println!("That is a result, not a failure: a container whose directory is");
        println!("scrambled, compressed or big-endian looks like this, and so does one");
        println!("whose records are not (name, offset, length). Try `pi32fw map` to see");
        println!("what the bytes are, and `pi32fw carve` to cut the regions out by class.");
        return Ok(());
    }

    for (i, t) in tables.iter().take(4).enumerate() {
        println!(
            "reading {}: {} records at {:#x}, stride {}, name@{} off@{} len@{}",
            i + 1,
            t.records(),
            t.at,
            t.stride,
            t.name_field,
            t.off_field,
            t.len_field
        );
        println!("  {:>10} {:>10}  name", "off", "len");
        for e in &t.entries {
            println!("  {:>10x} {:>10x}  {}", e.off, e.len, e.name);
        }
        println!();
    }
    if tables.len() > 1 {
        println!(
            "{} readings in all; the first is the one that explains the most records.",
            tables.len()
        );
        println!("Two readings of one table can differ only in where they think its");
        println!("fields are and still describe identical entries.");
    }

    if let Some(dir) = &o.out_dir {
        let t = &tables[0];
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {dir}: {e}"))?;
        for e in &t.entries {
            // The entry's own name, with every path separator and traversal
            // stripped: these bytes came out of an untrusted image and must
            // not be allowed to choose where they land.
            let safe: String = e
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let safe = safe.trim_start_matches('.');
            let path = format!(
                "{dir}/{:08x}-{}",
                e.off,
                if safe.is_empty() { "entry" } else { safe }
            );
            let end = (e.off as usize + e.len as usize).min(img.len());
            std::fs::write(&path, &img.bytes[e.off as usize..end])
                .map_err(|x| format!("writing {path}: {x}"))?;
            println!("wrote {path}");
        }
    }
    Ok(())
}

fn cmd_carve(img: &Image, o: &Opts) -> Result<(), String> {
    let dir = o.out_dir.as_deref().ok_or("carve needs -o <dir>")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {dir}: {e}"))?;
    let regions = img.map(o.window);
    let mut written = 0usize;
    for r in &regions {
        if let Some(only) = o.only {
            if r.class != only {
                continue;
            }
        }
        // Erased and zero regions carry no information; writing megabytes of
        // 0xFF out to disk is not a service.
        if o.only.is_none() && matches!(r.class, Class::Erased | Class::Zero) {
            continue;
        }
        let name = format!(
            "{dir}/{:08x}-{}-{:08x}.bin",
            r.off,
            r.class.name(),
            r.addr(img)
        );
        std::fs::write(&name, img.slice(r.off, r.len))
            .map_err(|e| format!("writing {name}: {e}"))?;
        if !o.json {
            println!("{:>10x} {:>10x} {:<7} {name}", r.off, r.len, r.class.name());
        }
        written += 1;
    }
    if o.json {
        let mut w = json::Writer::new();
        w.begin_object();
        w.u64_field("written", written as u64);
        w.str_field("dir", dir);
        w.end_object();
        println!("{}", w.finish());
    } else {
        println!("{written} regions written to {dir}");
    }
    Ok(())
}

fn cmd_dis(img: &Image, o: &Opts) -> Result<(), String> {
    let (off, len) = pick_code_region(img, o)?;
    let base = img.addr_of(off);
    let code = img.slice(off, len);
    let names = match &o.elf {
        Some(p) => symbols_from_elf(p)?,
        None => BTreeMap::new(),
    };
    let r = cfg::recover(code, base, &o.entries, &names);
    // Label every recovered entry, so a listing of a stripped image still has
    // function boundaries in it.
    let labels: BTreeMap<u32, String> = r.functions.iter().map(|f| (f.entry, f.label())).collect();

    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    let mut at = 0usize;
    while at + 2 <= code.len() {
        let addr = base.wrapping_add(at as u32);
        if let Some(l) = labels.get(&addr) {
            let _ = writeln!(out, "\n{addr:08x} <{l}>:");
        }
        let Some(insn) = pi32v2_dis::decode(&code[at..], addr) else {
            break;
        };
        let mut hex = String::new();
        pi32v2_dis::bulk::format_hex(insn.byte_slice(), &mut hex);
        let _ = writeln!(out, "{addr:08x}  {hex:<20} {}", insn.text());
        at += insn.len as usize;
    }
    Ok(())
}
