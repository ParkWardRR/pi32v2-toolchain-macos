// SPDX-License-Identifier: BlueOak-1.0.0
//! `pi32emu` — run pi32v2 code, natively.
//!
//! The vendor toolchain ships a compiler and no simulator, and Ghidra can
//! decompile pi32v2 but not execute it. So this is the only way to find out
//! what a pi32v2 program actually computes without the chip.

use pi32v2_emu::{Emu, Trap, divergence, elf, mem::Prot, semext};
use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
pi32emu — run pi32v2 code

usage:
  pi32emu <file.elf>           load an ELF and run from its entry point
  pi32emu --raw <addr> <file>  load a raw blob at <addr> and run from there
  pi32emu -                    read an ELF from stdin

  --entry <sym|addr>           start somewhere other than the ELF entry
  --arg <n>                    pass an integer argument; repeat for r0, r1, …
  --stack <addr>               stack top (default 0x80000)
  --stack-size <bytes>         stack size (default 64 KiB)
  --steps <n>                  instruction budget (default 10000000, 0 = none)
  --trace                      print every instruction as it runs
  --trace-mmio                 print every data access to a watched window,
                               as `mmio <pc> <r|w> <addr> <width> <value>`.
                               Without --watch, the windows are the ones
                               --map created: a firmware routine's device
                               accesses and nothing else. Instruction fetches
                               never appear — they do not go through the hook
                               this reads — so the trace is the bus, not the
                               program.
  --watch <addr>:<len>         an address range to trace; repeatable. Implies
                               --trace-mmio.
  --regs                       dump the registers when it stops
  --mem <addr>:<len>           dump memory when it stops; repeatable
  --map <addr>:<len>           map readable/writable memory before starting,
                               for the device windows a firmware image
                               expects to exist; repeatable
  --faithful                   execute the specification exactly, including
                               every encoding where it disagrees with the
                               vendor toolchain about what the instruction
                               does. The default runs the vendor's reading,
                               because that is what compiled code expects;
                               see `pi32emu --divergences` for the list and
                               the witness for each entry.
  --pure-sleigh                decode with the specification alone, so an
                               instruction only the derived extension layer
                               covers is an undecodable trap rather than a
                               `no semantics` one
  --grow                       map pages on first touch instead of faulting
  --divergences                list the specification/vendor disagreements
                               this emulator knows about, with evidence
  --help

Exit status is 0 when the program halted at its return address or ran out of
its step budget, and 1 for any other trap.

The semantics are generated from Quarkslab's ghidra-jieli SLEIGH
specification; see NOTICE.md.
";

struct Args {
    file: Option<String>,
    raw_at: Option<u32>,
    entry: Option<String>,
    argv: Vec<i64>,
    stack: u32,
    stack_size: u32,
    steps: u64,
    trace: bool,
    trace_mmio: bool,
    watch: Vec<(u32, u32)>,
    regs: bool,
    dumps: Vec<(u32, u32)>,
    maps: Vec<(u32, u32)>,
    faithful: bool,
    pure: bool,
    grow: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            file: None,
            raw_at: None,
            entry: None,
            argv: Vec::new(),
            stack: 0x8_0000,
            stack_size: 64 * 1024,
            steps: 10_000_000,
            trace: false,
            trace_mmio: false,
            watch: Vec::new(),
            regs: false,
            dumps: Vec::new(),
            maps: Vec::new(),
            faithful: false,
            pure: false,
            grow: false,
        }
    }
}

fn number(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if let Some(n) = t.strip_prefix('-') {
        n.parse::<u64>()
            .ok()
            .map(|v| (v as i64).wrapping_neg() as u64)
    } else {
        t.parse::<u64>().ok()
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if argv.iter().any(|a| a == "--divergences") {
        print_divergences();
        return ExitCode::SUCCESS;
    }

    let mut a = Args::default();
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].as_str();
        let mut want = |name: &str| -> Option<String> {
            if i + 1 >= argv.len() {
                eprintln!("pi32emu: {name} needs a value");
                None
            } else {
                i += 1;
                Some(argv[i].clone())
            }
        };
        match arg {
            "--raw" => match want("--raw").and_then(|v| number(&v)) {
                Some(v) => a.raw_at = Some(v as u32),
                None => return ExitCode::FAILURE,
            },
            "--entry" => match want("--entry") {
                Some(v) => a.entry = Some(v),
                None => return ExitCode::FAILURE,
            },
            "--arg" => match want("--arg").and_then(|v| number(&v)) {
                Some(v) => a.argv.push(v as i64),
                None => return ExitCode::FAILURE,
            },
            "--stack" => match want("--stack").and_then(|v| number(&v)) {
                Some(v) => a.stack = v as u32,
                None => return ExitCode::FAILURE,
            },
            "--stack-size" => match want("--stack-size").and_then(|v| number(&v)) {
                Some(v) => a.stack_size = v as u32,
                None => return ExitCode::FAILURE,
            },
            "--steps" => match want("--steps").and_then(|v| number(&v)) {
                Some(v) => a.steps = v,
                None => return ExitCode::FAILURE,
            },
            "--mem" => {
                let Some(v) = want("--mem") else {
                    return ExitCode::FAILURE;
                };
                let Some((lo, len)) = v.split_once(':') else {
                    eprintln!("pi32emu: --mem wants <addr>:<len>");
                    return ExitCode::FAILURE;
                };
                match (number(lo), number(len)) {
                    (Some(x), Some(y)) => a.dumps.push((x as u32, y as u32)),
                    _ => {
                        eprintln!("pi32emu: --mem wants numbers, got {v}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--map" => {
                let Some(v) = want("--map") else {
                    return ExitCode::FAILURE;
                };
                match v.split_once(':').map(|(lo, len)| (number(lo), number(len))) {
                    Some((Some(x), Some(y))) => a.maps.push((x as u32, y as u32)),
                    _ => {
                        eprintln!("pi32emu: --map wants <addr>:<len>, got {v}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--trace" => a.trace = true,
            "--trace-mmio" => a.trace_mmio = true,
            "--watch" => {
                let Some(v) = want("--watch") else {
                    return ExitCode::FAILURE;
                };
                match v.split_once(':').map(|(lo, len)| (number(lo), number(len))) {
                    Some((Some(x), Some(y))) => {
                        a.watch.push((x as u32, y as u32));
                        a.trace_mmio = true;
                    }
                    _ => {
                        eprintln!("pi32emu: --watch wants <addr>:<len>, got {v}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--regs" => a.regs = true,
            "--faithful" => a.faithful = true,
            "--pure-sleigh" => a.pure = true,
            "--grow" => a.grow = true,
            other if other.starts_with("--") => {
                eprintln!("pi32emu: unknown option {other}\n");
                print!("{USAGE}");
                return ExitCode::FAILURE;
            }
            other => a.file = Some(other.to_string()),
        }
        i += 1;
    }

    match run(a) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pi32emu: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The sentinel return address. A program that returns to it has finished;
/// nothing is mapped there, so a program that *jumps* to it by accident
/// stops just as clearly.
const DONE: u32 = 0xdead_0000;

fn run(a: Args) -> Result<ExitCode, String> {
    let path = a.file.as_deref().ok_or("no input file")?;
    let bytes = if path == "-" {
        let mut v = Vec::new();
        std::io::stdin()
            .read_to_end(&mut v)
            .map_err(|e| format!("reading stdin: {e}"))?;
        v
    } else {
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))?
    };

    let mut emu = Emu::new();
    emu.faithful = a.faithful;
    emu.extensions = !a.pure;
    emu.max_steps = a.steps;
    emu.mem.grow_on_fault = a.grow;

    let mut syms = Vec::new();
    match a.raw_at {
        Some(at) => {
            emu.load(at, &bytes, Prot::Read);
            emu.regs.set_pc(at);
        }
        None => {
            let img = elf::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;
            emu.load_elf(&bytes).map_err(|e| format!("{path}: {e}"))?;
            syms = elf::symbols(&bytes);
            if img.machine != elf::EM_PI32 {
                eprintln!(
                    "pi32emu: warning: e_machine is {:#x}, not pi32v2's {:#x}",
                    img.machine,
                    elf::EM_PI32
                );
            }
        }
    }

    if let Some(e) = &a.entry {
        let addr = match number(e) {
            Some(v) => v as u32,
            None => syms
                .iter()
                .find(|(n, _, _)| n == e)
                .map(|(_, v, _)| *v)
                .ok_or_else(|| format!("no symbol named `{e}`"))?,
        };
        emu.regs.set_pc(addr);
    }

    emu.map_stack(a.stack, a.stack_size);
    // Mapped after the image, so an explicit window cannot silently take
    // priority over a segment the ELF actually carries.
    for (addr, len) in &a.maps {
        emu.mem.map(*addr, *len, Prot::ReadWrite);
    }
    for (i, v) in a.argv.iter().enumerate().take(16) {
        emu.regs.set_gpr(i as u32, *v as u32);
    }
    // A function reached from here returns to the sentinel, not to whatever
    // zero happens to decode as.
    emu.regs.set_by_name("rets", DONE as u64);
    emu.halt_at = Some(DONE);

    let out = std::io::stdout();
    if a.trace {
        let mut w = std::io::BufWriter::new(out.lock());
        emu.tracer = Some(Box::new(move |s| {
            let _ = writeln!(
                w,
                "{:08x}  {:<2}{}{}",
                s.addr,
                s.len,
                "  ".repeat(s.depth + 1),
                if s.executed {
                    s.text.clone()
                } else {
                    format!("({})", s.text)
                }
            );
        }));
    }

    if a.trace_mmio {
        // Default to the windows --map created. That is what a firmware
        // routine's device accesses are: the ELF's own segments are its code
        // and data, and the windows are the hardware it expects to exist.
        emu.watch = if a.watch.is_empty() {
            a.maps.clone()
        } else {
            a.watch.clone()
        };
        if emu.watch.is_empty() {
            eprintln!("pi32emu: --trace-mmio with no --map and no --watch has nothing to watch");
        }
        let mut w = std::io::BufWriter::new(std::io::stdout().lock());
        emu.watcher = Some(Box::new(move |acc| {
            let _ = writeln!(
                w,
                "mmio {:08x} {} {:08x} {} {:08x}",
                acc.pc,
                if acc.write { "w" } else { "r" },
                acc.addr,
                acc.size,
                acc.value as u32
            );
        }));
    }

    let start = std::time::Instant::now();
    let trap = emu.run();
    let elapsed = start.elapsed();
    emu.tracer = None;
    emu.watcher = None;

    let clean = matches!(trap, Trap::Halted { .. } | Trap::StepLimit { .. });
    println!(
        "{} after {} instructions in {:.3} ms ({:.1} M/s)",
        trap,
        emu.steps,
        elapsed.as_secs_f64() * 1e3,
        emu.steps as f64 / elapsed.as_secs_f64() / 1e6
    );
    println!(
        "r0 = {:#010x} ({})",
        emu.regs.gpr(0),
        emu.regs.gpr(0) as i32
    );

    if a.regs {
        println!();
        for row in 0..4 {
            let cells: Vec<String> = (0..4)
                .map(|c| {
                    let n = row * 4 + c;
                    format!("r{n:<3}{:#010x}", emu.regs.gpr(n))
                })
                .collect();
            println!("  {}", cells.join("  "));
        }
        println!();
        for n in [
            "sp",
            "pc",
            "rets",
            "reti",
            "psr",
            "cres",
            "mult_addr",
            "rep_count",
        ] {
            if let Some(v) = emu.regs.by_name(n) {
                println!("  {n:<10}{v:#010x}");
            }
        }
    }

    for (addr, len) in &a.dumps {
        println!();
        for off in (0..*len).step_by(16) {
            let at = addr.wrapping_add(off);
            let n = 16.min(*len - off);
            let cells: Vec<String> = (0..n)
                .map(|i| format!("{:02x}", emu.mem.read(at.wrapping_add(i), 1)))
                .collect();
            println!("  {at:08x}  {}", cells.join(" "));
        }
        emu.mem.take_fault();
    }

    if !emu.userops.is_empty() {
        println!();
        println!("  {} userop call(s):", emu.userops.len());
        for (name, args) in emu.userops.iter().take(16) {
            println!("    {name}({})", {
                let v: Vec<String> = args.iter().map(|a| format!("{a:#x}")).collect();
                v.join(", ")
            });
        }
    }

    Ok(if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_divergences() {
    println!(
        "The specification and the vendor toolchain disagree about what {} \
         instruction\nforms do. pi32emu runs the vendor's reading unless \
         --faithful is given.\n",
        divergence::DIVERGENCES.len() + semext::DEFECTS.len()
    );
    println!(
        "== {} swapped selectors and wrong operands, repaired with the \
         specification's\n   own p-code (divergence.rs)\n",
        divergence::DIVERGENCES.len()
    );
    for d in divergence::DIVERGENCES {
        println!("  {}", d.spec_src);
        println!("    witness     {}", d.witness);
        println!("    spec says   {}", d.spec_says);
        println!("    vendor says {}", d.vendor_says);
        match d.fix {
            divergence::Fix::RunForm(other) => {
                println!("    runs        {other} instead")
            }
            divergence::Fix::PackedAnd => {
                println!("    runs        a corrected `and` with a packedimm12 operand")
            }
        }
        println!("    why         {}", d.kind);
        println!();
    }
    println!(
        "== {} forms inside an opcode grid the specification gets wrong, run \
         from the\n   measured table instead (semext.rs)\n",
        semext::DEFECTS.len()
    );
    for d in semext::DEFECTS {
        println!("  {}", d.spec_src);
        println!("    witness     {}", d.witness);
        println!("    spec says   {}", d.spec_says);
        println!("    vendor says {}", d.vendor_says);
        println!("    why         {}", d.kind);
        println!();
    }
    println!(
        "Reproduce either reading:\n  \
         pi32d --classify --pure-sleigh   <<< '<witness>'\n  \
         llvm-mc --disassemble --triple=pi32v2\n\n\
         The second list is also where the instructions the specification \
         cannot decode\nat all get their semantics: the conditional-block, \
         long-jump and compare-and-\nbranch grids, the min/max family, the \
         sixty-four-bit shifts and divide, the\ncarry chain, the \
         sign-extending stack halfword load and all five \
         register-list\nrows the specification left half-written. Everything \
         else the derived extension\nlayer renders is a `no semantics` trap, \
         named, rather than a guess."
    );
}
