// SPDX-License-Identifier: BlueOak-1.0.0
//! `pi32d` — disassemble pi32v2 code, natively.
//!
//! Replaces the Ghidra-headless step of the original cross-check: no JVM, no
//! 400 MB processor module, no project directory. Reads a raw `.text` blob and
//! writes `addr | bytes | text`, which is the format the cross-check compares.

use pi32v2_dis::{Disassembler, bulk, stream};
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
pi32d — disassemble pi32v2 code

usage:
  pi32d <file>                 disassemble a raw .text blob from address 0
  pi32d -                      read the blob from stdin
  pi32d --base <addr> <file>   set the load address (hex or decimal)
  pi32d --xcheck <file>        machine-readable `addr|bytes|text`, for the
                               differential cross-check
  pi32d --stats <file>         instruction/length/coverage summary
  pi32d --sync <file>          resynchronisation analysis: how fast a sweep
                               from a wrong offset rejoins the right one
  pi32d --bench <file>         decode throughput
  pi32d --spec                 the SLEIGH commit this decoder was generated
                               from, and table sizes
  pi32d --sweep                exhaustively classify all 2^32 encodings:
                               non-instructions, forced widths, widths
                               decided by SLEIGH's tiebreak, and widths the
                               specification leaves undetermined. Takes no
                               input file.
      --threads <n>            worker threads (default: available cores)
      --witnesses <n>          ambiguity examples to print (default 32)
      --hw0 <lo>:<hi>          sweep only this halfword-0 range
  pi32d --export-tables <f>    write the generated decode tables as a flat
                               binary, for the Metal sweep kernel
  pi32d --sources              the SLEIGH source files these tables were
                               generated from, with their SHA-256 hashes, so
                               a Ghidra installation can be checked against
                               the same specification
  pi32d --help

The ISA tables are generated from Quarkslab's ghidra-jieli SLEIGH
specification; see NOTICE.md.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pi32d: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--spec") {
        return spec();
    }
    if args.iter().any(|a| a == "--sources") {
        println!("commit {}", pi32v2_isa::SPEC_COMMIT);
        for s in pi32v2_isa::SPEC_SOURCES.iter() {
            println!("{} {} {}", s.sha256, s.bytes, s.file);
        }
        return Ok(());
    }
    if let Some(i) = args.iter().position(|a| a == "--export-tables") {
        let path = args.get(i + 1).ok_or("--export-tables needs a path")?;
        let blob = pi32v2_isa::export::blob();
        std::fs::write(path, &blob).map_err(|e| format!("writing {path}: {e}"))?;
        println!(
            "wrote {} bytes of tables for spec {} ({} forms) to {path}",
            blob.len(),
            pi32v2_isa::SPEC_COMMIT,
            pi32v2_isa::FORMS.len()
        );
        return Ok(());
    }

    let mut mode = Mode::Listing;
    let mut base: u32 = 0;
    let mut path: Option<&str> = None;
    let mut threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut witnesses = 32usize;
    let mut hw0_range: Option<core::ops::Range<u32>> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sweep" => mode = Mode::Sweep,
            "--threads" => {
                i += 1;
                let v = args.get(i).ok_or("--threads needs a count")?;
                threads = v.parse().map_err(|_| format!("bad thread count: {v}"))?;
            }
            "--witnesses" => {
                i += 1;
                let v = args.get(i).ok_or("--witnesses needs a count")?;
                witnesses = v.parse().map_err(|_| format!("bad count: {v}"))?;
            }
            "--hw0" => {
                i += 1;
                let v = args.get(i).ok_or("--hw0 needs lo:hi")?;
                hw0_range = Some(parse_range(v)?);
            }
            "--xcheck" => mode = Mode::Xcheck,
            "--stats" => mode = Mode::Stats,
            "--sync" => mode = Mode::Sync,
            "--bench" => mode = Mode::Bench,
            "--base" => {
                i += 1;
                let v = args.get(i).ok_or("--base needs an address")?;
                base = parse_u32(v).ok_or_else(|| format!("bad address: {v}"))?;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option {other}; try --help"));
            }
            other => path = Some(other),
        }
        i += 1;
    }

    // The sweep reads the encoding space, not a file.
    if let Mode::Sweep = mode {
        let stdout = std::io::stdout();
        let mut out = BufWriter::with_capacity(1 << 16, stdout.lock());
        sweep_cmd(threads, witnesses, hw0_range, &mut out).map_err(|e| e.to_string())?;
        return out.flush().map_err(|e| e.to_string());
    }

    let path = path.ok_or("no input file; try --help")?;
    let code = read_input(path)?;
    if code.len() < 2 {
        return Err("input is shorter than one instruction".into());
    }

    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(1 << 20, stdout.lock());
    let r = match mode {
        Mode::Listing => listing(&code, base, &mut out),
        Mode::Xcheck => xcheck(&code, base, &mut out),
        Mode::Stats => stats(&code, base, &mut out),
        Mode::Sync => sync(&code, &mut out),
        Mode::Bench => bench(&code, base, &mut out),
        // Handled above: the sweep takes no input file, so it returns
        // before the file is read.
        Mode::Sweep => unreachable!(),
    };
    r.map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

enum Mode {
    Listing,
    Xcheck,
    Stats,
    Sync,
    Bench,
    Sweep,
}

/// Parses `lo:hi` as a half-open halfword-0 range.
fn parse_range(s: &str) -> Result<core::ops::Range<u32>, String> {
    let (a, b) = s.split_once(':').ok_or("expected lo:hi")?;
    let lo = parse_u32(a).ok_or_else(|| format!("bad range start: {a}"))?;
    let hi = parse_u32(b).ok_or_else(|| format!("bad range end: {b}"))?;
    if lo >= hi || hi > 0x1_0000 {
        return Err(format!("range {s} is not within 0:10000"));
    }
    Ok(lo..hi)
}

/// Exhaustive classification of the encoding space. See
/// [`pi32v2_dis::sweep`] for what the three verdicts mean and why the
/// ambiguous one is the interesting one.
fn sweep_cmd(
    threads: usize,
    witness_cap: usize,
    hw0_range: Option<core::ops::Range<u32>>,
    out: &mut impl Write,
) -> std::io::Result<()> {
    use pi32v2_dis::sweep;

    let range = hw0_range.clone().unwrap_or(0..0x1_0000);
    let whole = range == (0..0x1_0000);

    writeln!(out, "pi32v2 encoding-space sweep")?;
    writeln!(out, "  spec            {}", pi32v2_isa::SPEC_COMMIT)?;
    writeln!(out, "  forms           {}", pi32v2_isa::FORMS.len())?;
    writeln!(
        out,
        "  halfword 0      {:#06x}..{:#06x}{}",
        range.start,
        range.end,
        if whole { " (all)" } else { "" }
    )?;
    writeln!(out, "  halfword 1      0x0000..0x10000 (all)")?;
    // Not a sampling compromise: nothing in the spec constrains halfword 2,
    // so (hw0, hw1) is the whole decision space. Printed rather than
    // asserted silently, because the claim is what makes the sweep
    // exhaustive.
    let hw2 = sweep::hw2_sensitive_forms();
    writeln!(
        out,
        "  halfword 2      held at 0; {hw2} forms constrain it, so the swept\n\
         {:18}space is {}",
        "",
        if hw2 == 0 {
            "the ISA's complete decision space"
        } else {
            "INCOMPLETE -- verdicts are conditional"
        }
    )?;
    writeln!(out, "  threads         {threads}")?;
    writeln!(out, "  neon            {}", pi32v2_dis::NEON)?;

    let t0 = std::time::Instant::now();
    let result = if whole {
        sweep::sweep_all(threads, witness_cap)
    } else {
        sweep::sweep_hw0_range(range, witness_cap)
    };
    let elapsed = t0.elapsed();

    let s = result.stats;
    let total = s.total();
    let pct = |n: u64| {
        if total == 0 {
            0.0
        } else {
            100.0 * n as f64 / total as f64
        }
    };

    writeln!(out, "\n  encodings       {total}")?;
    writeln!(out, "  elapsed         {:.3}s", elapsed.as_secs_f64())?;
    if elapsed.as_secs_f64() > 0.0 {
        writeln!(
            out,
            "  rate            {:.1} M encodings/s",
            total as f64 / elapsed.as_secs_f64() / 1e6
        )?;
    }

    writeln!(out, "\n  VERDICTS")?;
    writeln!(
        out,
        "    not an instruction   {:>12}  {:>6.2}%",
        s.holes,
        pct(s.holes)
    )?;
    for (len, n) in [(2, s.forced2), (4, s.forced4), (6, s.forced6)] {
        writeln!(out, "    forced {len}-byte       {n:>12}  {:>6.2}%", pct(n))?;
    }
    writeln!(
        out,
        "    decided by tiebreak  {:>12}  {:>6.2}%\n\
         \x20     widths differ; SLEIGH's most-constrained-pattern rule picks\n\
         \x20     one. Determined, but by the rule rather than by the bits --\n\
         \x20     so a decoder implementing that rule differently diverges here.",
        s.tiebreak,
        pct(s.tiebreak)
    )?;
    writeln!(
        out,
        "    UNDETERMINED         {:>12}  {:>6.2}%",
        s.ambiguous,
        pct(s.ambiguous)
    )?;

    if s.ambiguous == 0 {
        writeln!(
            out,
            "\n  Every encoding's width is determined: either the matching forms\n\
             \x20 agree, or SLEIGH's most-constrained rule settles it outright.\n\
             \x20 No width in the swept space depends on table order."
        )?;
    } else {
        writeln!(
            out,
            "\n  UNDETERMINED WIDTHS — here the matching forms disagree about the\n\
             \x20 instruction's width, and the most constrained of them disagree\n\
             \x20 too, so SLEIGH's rule does not settle it. The width falls out of\n\
             \x20 table emission order, which means it is arbitrary. Worth\n\
             \x20 reporting upstream, and worth checking against Ghidra:\n\
             \x20   pi32v2ctl verify -bin <blob> -with-ghidra"
        )?;
        writeln!(out, "\n    {:17}  {:>8}  {:>8}", "bytes", "chosen", "also")?;
        for w in &result.witnesses {
            let b = w.bytes();
            writeln!(
                out,
                "    {:02x} {:02x} {:02x} {:02x}        {:>8}  {:>8}",
                b[0], b[1], b[2], b[3], w.chosen, w.other
            )?;
        }
        if s.ambiguous as usize > result.witnesses.len() {
            writeln!(
                out,
                "    ... and {} more (raise --witnesses to see them)",
                s.ambiguous as usize - result.witnesses.len()
            )?;
        }
    }

    // Only meaningful for a full sweep: a form unreached in a slice of the
    // space says nothing at all.
    if whole {
        let dead = sweep::unreachable_forms(&result.reached);
        writeln!(out, "\n  FORM REACHABILITY")?;
        writeln!(
            out,
            "    reachable            {:>12} of {}",
            pi32v2_isa::FORMS.len() - dead.len(),
            pi32v2_isa::FORMS.len()
        )?;
        if dead.is_empty() {
            writeln!(out, "    every form in the table matches some encoding.")?;
        } else {
            writeln!(
                out,
                "    unreachable          {:>12}\n\
                 \x20   A form no encoding can select is either shadowed by a\n\
                 \x20   more specific form, or needs halfword 2 to be non-zero,\n\
                 \x20   which this sweep holds at 0. Listed with their source:",
                dead.len()
            )?;
            for &i in dead.iter().take(40) {
                let f = &pi32v2_isa::FORMS[i];
                writeln!(out, "      [{i:3}] {:14} {}", f.mnemonic, f.src)?;
            }
            if dead.len() > 40 {
                writeln!(out, "      ... and {} more", dead.len() - 40)?;
            }
        }
    }

    Ok(())
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    if path == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        return Ok(buf);
    }
    std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))
}

fn parse_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn spec() -> Result<(), String> {
    println!("spec commit     {}", pi32v2_dis::SPEC_COMMIT);
    println!("decodable forms {}", pi32v2_isa::FORMS.len());
    println!(
        "bucket index    {} buckets per group",
        pi32v2_isa::BUCKET_COUNT
    );
    println!("candidates      {} entries", pi32v2_isa::CAND_IDS.len());
    println!(
        "sound length    {} of 256 high bytes ({} under the unsound rule)",
        pi32v2_isa::LEN_SOUND,
        pi32v2_isa::LEN_RESOLVED_UNSOUND
    );
    println!(
        "neon paths      {}",
        if pi32v2_dis::NEON {
            "enabled"
        } else {
            "scalar"
        }
    );
    Ok(())
}

/// A human-readable listing, with block structure.
fn listing(code: &[u8], base: u32, out: &mut impl Write) -> std::io::Result<()> {
    let mut hex = String::new();
    for line in stream::listing(code, base) {
        hex.clear();
        bulk::format_hex(&line.bytes[..line.len as usize], &mut hex);
        let indent = "  ".repeat(line.framing.depth as usize);
        if line.framing.else_before {
            writeln!(out, "{:08x}  {:<17}  {}}} else {{", line.addr, "", indent)?;
        } else if line.framing.close_before {
            writeln!(out, "{:08x}  {:<17}  {}}}", line.addr, "", indent)?;
        }
        writeln!(
            out,
            "{:08x}  {:<17}  {}{}",
            line.addr, hex, indent, line.text
        )?;
    }
    Ok(())
}

/// `addr|bytes|text`, one instruction per line.
///
/// Deliberately the same shape the retired `DumpAsm.java` emitted, so the
/// cross-check's comparison logic did not have to change when the decoder
/// did.
fn xcheck(code: &[u8], base: u32, out: &mut impl Write) -> std::io::Result<()> {
    let mut hex = String::new();
    let mut sink = pi32v2_isa::TextSink::new();
    for insn in Disassembler::new(code, base) {
        hex.clear();
        bulk::format_hex(insn.byte_slice(), &mut hex);
        sink.clear();
        insn.render(&mut sink);
        writeln!(out, "PI32D|{:08x}|{}|{}", insn.addr, hex, sink.as_str())?;
    }
    Ok(())
}

fn stats(code: &[u8], base: u32, out: &mut impl Write) -> std::io::Result<()> {
    let insns = bulk::decode_all(code, base);
    let total = insns.len();
    let unknown = insns.iter().filter(|i| !i.is_known()).count();
    let mut by_len = [0usize; 7];
    let mut parallel = 0usize;
    for i in &insns {
        by_len[i.len as usize] += 1;
        if i.group.parallel {
            parallel += 1;
        }
    }
    writeln!(out, "bytes            {}", code.len())?;
    writeln!(out, "instructions     {total}")?;
    writeln!(
        out,
        "decoded          {} ({:.2}%)",
        total - unknown,
        if total == 0 {
            0.0
        } else {
            (total - unknown) as f64 * 100.0 / total as f64
        }
    )?;
    writeln!(out, "unknown          {unknown}")?;
    for len in [2usize, 4, 6] {
        writeln!(out, "  {len}-byte        {}", by_len[len])?;
    }
    writeln!(out, "parallel-marked  {parallel}")?;

    // The most common mnemonics say whether a blob looks like real code.
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for i in &insns {
        if i.is_known() {
            *counts.entry(i.mnemonic()).or_default() += 1;
        }
    }
    let mut top: Vec<_> = counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    writeln!(out, "top mnemonics")?;
    for (m, n) in top.iter().take(12) {
        writeln!(out, "  {m:<12} {n}")?;
    }
    Ok(())
}

fn sync(code: &[u8], out: &mut impl Write) -> std::io::Result<()> {
    let s = bulk::sync_offsets(code, 64);
    let total = s.len();
    let rejoined: Vec<u32> = s.iter().filter_map(|x| *x).collect();
    writeln!(out, "start offsets probed   {total}")?;
    writeln!(
        out,
        "resynchronised         {} ({:.1}%)",
        rejoined.len(),
        if total == 0 {
            0.0
        } else {
            rejoined.len() as f64 * 100.0 / total as f64
        }
    )?;
    if !rejoined.is_empty() {
        let mut sorted = rejoined.clone();
        sorted.sort_unstable();
        let sum: u64 = sorted.iter().map(|x| *x as u64).sum();
        writeln!(
            out,
            "bytes to rejoin        mean {:.1}, median {}, max {}",
            sum as f64 / sorted.len() as f64,
            sorted[sorted.len() / 2],
            sorted[sorted.len() - 1]
        )?;
    }
    writeln!(out, "never rejoined         {}", total - rejoined.len())?;
    Ok(())
}

fn bench(code: &[u8], base: u32, out: &mut impl Write) -> std::io::Result<()> {
    use std::time::Instant;

    // Warm the caches and the branch predictor before measuring.
    let mut warm = 0usize;
    for _ in 0..3 {
        warm += Disassembler::new(code, base).count();
    }
    std::hint::black_box(warm);

    let reps = (16 << 20) / code.len().max(1) + 1;

    let t = Instant::now();
    let mut n = 0usize;
    for _ in 0..reps {
        n += Disassembler::new(code, base).count();
    }
    let decode_only = t.elapsed();
    std::hint::black_box(n);

    let t = Instant::now();
    let mut sink = pi32v2_isa::TextSink::new();
    let mut m = 0usize;
    for _ in 0..reps {
        for insn in Disassembler::new(code, base) {
            sink.clear();
            insn.render(&mut sink);
            m += sink.as_str().len();
        }
    }
    let with_render = t.elapsed();
    std::hint::black_box(m);

    let bytes = code.len() as f64 * reps as f64;
    let insns = (n as f64).max(1.0);
    writeln!(out, "input            {} bytes", code.len())?;
    writeln!(out, "repetitions      {reps}")?;
    writeln!(out, "instructions     {}", n / reps)?;
    writeln!(out, "decode")?;
    writeln!(out, "  total          {:.3} s", decode_only.as_secs_f64())?;
    writeln!(
        out,
        "  per instruction {:.2} ns",
        decode_only.as_secs_f64() * 1e9 / insns
    )?;
    writeln!(
        out,
        "  throughput     {:.1} MB/s",
        bytes / decode_only.as_secs_f64() / 1e6
    )?;
    writeln!(out, "decode + render")?;
    writeln!(out, "  total          {:.3} s", with_render.as_secs_f64())?;
    writeln!(
        out,
        "  per instruction {:.2} ns",
        with_render.as_secs_f64() * 1e9 / insns
    )?;
    writeln!(
        out,
        "  throughput     {:.1} MB/s",
        bytes / with_render.as_secs_f64() / 1e6
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_decimal_addresses() {
        assert_eq!(parse_u32("0x1c08000"), Some(0x1c08000));
        assert_eq!(parse_u32("4096"), Some(4096));
        assert_eq!(parse_u32("0X10"), Some(0x10));
        assert_eq!(parse_u32("nope"), None);
    }

    #[test]
    fn xcheck_format_is_pipe_delimited_with_four_fields() {
        let code = [0x10, 0x1c, 0x80, 0x00];
        let mut out = Vec::new();
        xcheck(&code, 0, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        for l in &lines {
            let parts: Vec<&str> = l.split('|').collect();
            assert_eq!(parts.len(), 4, "line {l:?}");
            assert_eq!(parts[0], "PI32D");
            assert_eq!(parts[1].len(), 8, "address is zero-padded to 8 hex digits");
        }
        assert!(lines[0].contains("10 1c"));
        assert!(lines[1].contains("80 00"));
    }

    #[test]
    fn xcheck_honours_the_base_address() {
        let code = [0x10, 0x1c];
        let mut out = Vec::new();
        xcheck(&code, 0x8000, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("|00008000|"));
    }

    #[test]
    fn listing_emits_one_line_per_instruction_plus_brackets() {
        let code = [0x10, 0x1c, 0x81, 0xa5, 0x80, 0x00];
        let mut out = Vec::new();
        listing(&code, 0, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 3);
    }

    #[test]
    fn stats_counts_lengths_and_reports_coverage() {
        let code = [
            0x10, 0x1c, // 2
            0x35, 0xe4, 0x01, 0x01, // 4
            0xc1, 0xff, 0x00, 0x80, 0xc0, 0x01, // 6
        ];
        let mut out = Vec::new();
        stats(&code, 0, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("instructions     3"), "{text}");
        assert!(text.contains("2-byte        1"), "{text}");
        assert!(text.contains("4-byte        1"), "{text}");
        assert!(text.contains("6-byte        1"), "{text}");
        assert!(text.contains("100.00%"), "{text}");
    }
}
