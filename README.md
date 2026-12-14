<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# pi32v2-toolchain-macos

**Compile, disassemble, *run* and *take apart* JieLi pi32v2 firmware natively on Apple Silicon — no VM, no Docker, no Wine, no JVM.** Then prove it: the decoders are checked against the vendor's own instruction by instruction, and the emulator against the vendor's own compiler call by call.

[![verify](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml/badge.svg)](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml)
[![License: BlueOak-1.0.0](https://img.shields.io/badge/license-BlueOak--1.0.0-blue.svg)](LICENSE.md)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64-black?logo=apple&logoColor=white)](#supported-hosts)
[![Native](https://img.shields.io/badge/native-no%20VM%20%C2%B7%20no%20Docker%20%C2%B7%20no%20JVM-success)](#why-this-exists)
[![Rust](https://img.shields.io/badge/decoder-Rust%20%2B%20ARM%20NEON-orange?logo=rust&logoColor=white)](#how-it-is-built)
[![Go](https://img.shields.io/badge/CLI-Go%20%C2%B7%20zero%20deps-00ADD8?logo=go&logoColor=white)](#how-it-is-built)
[![SLEIGH](https://img.shields.io/badge/ISA%20from-SLEIGH%20pi32v2%3ALE%3A32-red)](https://github.com/quarkslab/ghidra-jieli)

[![encoding space](https://img.shields.io/badge/encoding%20space-4.29G%20swept%20exhaustively-brightgreen)](#the-exhaustive-encoding-sweep)
[![fuzz](https://img.shields.io/badge/differential%20fuzz-303k%20instructions%20%C2%B7%200%20disagreements-brightgreen)](#differential-fuzzing)
[![semantic differential](https://img.shields.io/badge/semantic%20differential-71.5k%20calls%20%C2%B7%200%20disagreements-brightgreen)](#the-semantic-differential)
[![firmware](https://img.shields.io/badge/firmware%20triage-boundary%20lift%201.408%20vs%200.998%20null-brightgreen)](#working-on-an-image-you-werent-given-the-source-to)
[![findings](https://img.shields.io/badge/spec%20defects-6%20filed%20%C2%B7%2011%20unfiled-orange)](#where-the-specification-is-wrong)

---

## The tools

Four binaries, each answering a different question. They are listed in the order you tend to need them when you have an unfamiliar image and no documentation.

| | answers | start at |
|---|---|---|
| **`pi32fw`** | *What is this image made of, and where in memory did it live?* Region classification, link-base recovery, function and call-graph recovery, MMIO discovery, image diff, container unpacking. | [Working on an image you weren't given the source to](#working-on-an-image-you-werent-given-the-source-to) |
| **`pi32d`** | *What is this instruction?* The disassembler, with block structure, coverage statistics and resynchronisation analysis. | [The instruction set at a glance](#the-instruction-set-at-a-glance) |
| **`pi32emu`** | *What does this code actually do when it runs?* An emulator whose semantics are generated from the specification's own p-code, with an MMIO trace mode. | [The emulator](#the-emulator) |
| **`pi32v2ctl`** | *Is any of the above right?* Installs the pinned vendor compiler, then runs every cross-check in this repository against it. | [What is actually checked](#what-is-actually-checked) |

> [!IMPORTANT]
> **The ISA is not mine.** `pi32d`'s decode tables are *generated from* [quarkslab/ghidra-jieli](https://github.com/quarkslab/ghidra-jieli)'s SLEIGH specification — the hard-won reverse-engineering is theirs, and this is a far stronger dependency than "a tool we install". The compiler is [jvitkauskas/pi32v2-llvm](https://github.com/jvitkauskas/pi32v2-llvm). See [NOTICE.md](NOTICE.md).

## Quick start

```sh
git clone https://github.com/ParkWardRR/pi32v2-toolchain-macos
cd pi32v2-toolchain-macos

cargo build --release                      # pi32d, pi32emu, pi32fw → target/release/
(cd go && go build -o ../pi32v2ctl ./cmd/pi32v2ctl)

./pi32v2ctl setup                          # fetch + checksum + install the compiler
./pi32v2ctl verify                         # prove the decoders agree
```

Ghidra is **not required**, and neither is a network connection to build: the extracted ISA is committed, so `cargo build` needs no Ghidra, no JVM and no download. Only `setup` reaches the network, and only for the vendor compiler.

The three Rust binaries land in `target/release/`. Put that on your `PATH`, or call them from there:

```sh
export PATH="$PWD/target/release:$PATH"

pi32fw info firmware.bin                   # what the image is made of, in one screen
pi32fw base firmware.bin                   # what address it was linked at
pi32fw funcs firmware.bin                  # recover the functions off a stripped image
pi32d firmware.bin                         # disassemble, with block structure
pi32d --stats firmware.bin                 # widths, coverage, mnemonics
pi32emu a.elf --arg 7 --regs               # run it, and dump the registers
```

`pi32v2ctl` finds the Rust binaries itself — `$PI32D` if you set it, then `target/release`, then `target/debug`, then alongside itself — so it works from a plain `cargo build` with nothing on your `PATH`:

```sh
./pi32v2ctl doctor                         # what is installed, and is it consistent
./pi32v2ctl fuzz -n 500                    # differential-fuzz against llvm-objdump
./pi32v2ctl exec -n 100                    # differential-run against this host
./pi32v2ctl sweep                          # sweep the whole encoding space
./pi32v2ctl gaps                           # what the specification does not know
```

For the optional third opinion, install the SLEIGH module at the same pinned commit:

```sh
./pi32v2ctl setup -ghidra-module           # the module, hash-checked against our tables
./pi32v2ctl verify -with-ghidra            # llvm-objdump vs pi32d vs Ghidra
```

Prebuilt macOS arm64 and Linux x64 archives are on the [releases page](https://github.com/ParkWardRR/pi32v2-toolchain-macos/releases), each with a `SHA256SUMS`.

## Why this exists

JieLi's pi32v2 is a **proprietary 32-bit core with no public ISA documentation**. It turns up in a lot of cheap hardware — Bluetooth audio boards, synthesisers, e-readers — and to touch that firmware you need a compiler that emits pi32v2 and a disassembler that decodes it. Both exist as separate third-party projects. Neither is packaged, neither documents macOS, and the usual advice is "spin up a Linux VM".

You don't need one. The first version of this repository ran **Ghidra headless** — a 400 MB processor module, a JVM, a project directory — to disassemble 72 bytes. It worked, in 4.5 seconds, and it meant that looking at a firmware image required installing Ghidra.

But the ISA was already written down. Quarkslab's SLEIGH specification is 105 KB of machine-readable bit patterns describing 326 instruction forms; Ghidra was just one program that happened to read it. So this repository reads it directly — a SLEIGH-subset parser extracts it to an IR at build time, a code generator turns that into Rust decode tables, and the same 72 bytes decode in **2.2 ms** with no JVM anywhere.

| | before | now |
|---|---|---|
| cross-check | 4.5 s | **2.2 ms** (≈2000×) |
| required to run it | Ghidra + JVM + bash + Python | one static binary |
| languages | bash, Python, Java | Rust, Go, Metal |
| decoder correctness evidence | 36 instructions | 36 + **302,848 fuzzed** + **4.29 billion swept** |
| what it reads | instructions | instructions, *and* whole firmware images |

## The instruction set at a glance

There is no public documentation for this ISA, so here is the shape of it — the encoding, the dispatch, and one real instruction taken apart.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/pi32v2-encoding-dark.svg">
  <img alt="How a pi32v2 instruction is decoded. An instruction is one, two or three 16-bit halfwords. Halfword 0 is always present and its top three bits are the prefix field; the remaining 13 bits are opcode and operand fields whose meaning depends on the group. Halfword 1 appears in 4- and 6-byte forms: 213 of the 326 forms have one and 112 constrain it. Halfword 2 appears only in 6-byte forms and not one form in the specification constrains it, which is what makes the exhaustive sweep of halfwords 0 and 1 cover the whole decision space. The prefix selects one of eight groups: prefixes 0 to 5 map to the group of the same number, prefix 6 maps to group 0 flagged parallel, and prefix 7 maps to group 7. Form counts per group are 77, 10, 4, 4, 7, 4, 1 and 215; group 6 is unreachable because nothing ever assigns it. Worked example: the bytes c1 ff 00 80 c0 01 are halfwords 0xffc1, 0x8000 and 0x01c0; the prefix is binary 111, so group 7, and halfwords 1 and 2 form the immediate, decoding to mov r1 with the constant 0x1c08000 across 6 bytes, byte-identical to llvm-objdump." src="docs/img/pi32v2-encoding-light.svg">
</picture>

Three things in that picture drive the rest of this repository:

- **Width is not in a length field.** It falls out of which form matches, and forms of 2, 4 and 6 bytes share one opcode space. That is why the cross-check compares *boundaries* rather than text — guess a width wrong and every instruction after it is fiction.
- **Halfword 2 is never constrained.** So the 2³² combinations of halfwords 0 and 1 are the ISA's entire decision space, and [the sweep](#the-exhaustive-encoding-sweep) is exhaustive rather than a sample. A test fails loudly if upstream ever adds a form that breaks this.
- **Group 6 has exactly one form, and nothing can select it.** The `parainst` table assigns `group=0` for prefix 6 and never 6 — [filed upstream](#where-the-specification-is-wrong) as issue #4.

The counts come from the committed IR, so they move when the pinned specification does.

If you already know another instruction set, [docs/ISA-COMPARISON.md](docs/ISA-COMPARISON.md) places pi32v2 beside Thumb-2, Blackfin, MSP430, RISC-V and x86-64 — which instincts transfer, which mislead, and the one immediate format that turns out bit-for-bit identical to ARM's.

## How it is built

```mermaid
flowchart TD
    SP["ghidra-jieli SLEIGH spec<br/>105 KB · 326 forms · pinned commit"]
    SP --> SM["sleigh-mini<br/>Rust: parse a SLEIGH subset"]
    SM --> IR["pi32v2.isa.json<br/>committed IR + per-file SHA-256"]
    IR --> BG["build.rs<br/>generate decode tables"]
    BG --> DIS["pi32v2-dis<br/>decoder + ARM NEON"]
    BG --> EMU["pi32v2-emu<br/>semantics from the spec's p-code"]
    DIS --> CLI["pi32d"]
    DIS --> FW["pi32fw<br/>firmware triage"]
    EMU --> EC["pi32emu"]
    DIS --> MT["Metal kernel<br/>exhaustive sweep"]
    CLI --> CTL["pi32v2ctl (Go)<br/>setup · verify · fuzz · exec · sweep"]
    LLVM["pi32v2-llvm<br/>llvm-objdump · llvm-mc"] --> CTL
    GH["Ghidra<br/>optional third opinion"] -.-> CTL

    style SP fill:#b42318,color:#fff
    style CLI fill:#0969da,color:#fff
    style CTL fill:#00ADD8,color:#fff
    style MT fill:#000,color:#fff
```

Everything downstream of the IR is generated from it, which is the point: the disassembler and the emulator are two views of one extracted specification rather than two hand-written readings of an undocumented ISA.

| crate / tool | language | what it does |
|---|---|---|
| `sleigh-mini` | Rust | parses the SLEIGH subset a disassembler needs — tokens, fields, `attach variables`, context, patterns, subtables, disassembly actions — and, since the IR grew a consumer that needs them, the `{ … }` p-code semantics as well: 323 of the 326 forms, 839 statements |
| `pi32v2-isa` | Rust | `build.rs` turns the IR into decode tables, a bucket index, and one render arm per form, each carrying its SLEIGH source line |
| `pi32v2-dis` | Rust | the decoder: group dispatch, bucketed candidate match (NEON), subtable guards, if/else block framing, the exhaustive sweep |
| `pi32v2-emu` | Rust | memory, registers, traps, and the measured divergences from the specification |
| `pi32v2-fw` | Rust | region classification, load-address recovery, CFG recovery, MMIO discovery, container readings, image diff |
| `pi32v2ctl` | Go, **zero third-party dependencies** | installs the compiler, runs every cross-check |
| `metal/sweep.metal` | Metal | the sweep on the GPU, cross-checked against the Rust one |

### Apple-specific optimisation, and where it is honestly worth it

NEON is used where the work is actually vector-shaped, and **not** where it only looks it:

- **candidate matching** — a bucket's halfword-0 masks and values are stored contiguously, so `vld1q_u16` loads eight forms' worth, one AND-and-compare tests all eight, and `vshrn_n_u16` collapses the result to a lane map scanned with `trailing_zeros`. Going through `FORMS[id]` instead would make every candidate a dependent load.
- **hex formatting** — `vqtbl1q_u8` as a nibble lookup table, `vst2q_u8` to interleave digits.
- **a length prefilter that was removed.** A table mapping each halfword's high byte to an instruction length looked like a free 3× on bulk scanning. It is unsound: "every candidate form agrees on a width" ignores that an encoding matching *no* form is 2 bytes. A test caught it (`0xe020`: hint 4, actual 2). The sound version covers 54 of 256 high bytes instead of 221, which is not worth a fast path, so there isn't one. The table and both constants are still published, with a test pinning 54/221 so the unsound rule cannot creep back.

Measured on an M4 with `pi32d --bench crates/pi32v2-fw/testdata/code.bin`, the committed vendor-compiled fixture, median of five runs:

| | |
|---|---|
| decode | **9.1 ns/instruction**, 310 MB/s |
| decode + render text | **29.9 ns/instruction**, 94 MB/s |

Rendering costs more than three times the decode it depends on, which is why `--xcheck` exists: a boundary comparison over a firmware image does not need the text.

## What is actually checked

Four independent checks, each answering a question the others cannot. The point of listing them together is that they fail in different ways: a decoder can agree on every boundary and still mean the wrong thing, and it can be right on everything a compiler emits and wrong on everything else.

| check | oracle | what it would catch | current state |
|---|---|---|---|
| [boundary cross-check](#boundary-agreement-with-the-vendors-own-decoder) | `llvm-objdump` | a width read wrong, which desynchronises the whole listing | **36/36 boundaries** |
| [differential fuzzing](#differential-fuzzing) | `llvm-objdump` on random compiled C | a decode bug in anything a compiler emits | **302,848 instructions, 0 disagreements** |
| [exhaustive sweep](#the-exhaustive-encoding-sweep) | itself, plus a second implementation on the GPU | a width the specification does not determine at all | **4.29G encodings, 0 undetermined** |
| [semantic differential](#the-semantic-differential) | the same C compiled for this host | the meaning being wrong when the text is right | **71,525 calls, 0 disagreements** |

Plus the firmware layer, which is measured against [a fixture compiled by the real vendor compiler](#working-on-an-image-you-werent-given-the-source-to) rather than a synthetic stand-in.

### Boundary agreement with the vendor's own decoder

`pi32v2ctl verify` compiles a C file for pi32v2, strips `.text` to raw bytes, and hands **the same bytes** to two independently-derived decoders: the vendor's own `llvm-objdump`, and `pi32d`.

```
      addr  bytes              llvm-objdump                  pi32d
  --------  -----------------  ----------------------------  ----------------------------
  00000000  10 1c              r0 = r1 + r0                  add r0, r1, r0
  00000008  81 a5              r1 = r0 >> 5                  lsr r1, r0, 0x5
  00000010  35 e4 01 01        r0 = smin(r0, r1)             smin r0, r0, r1
  00000016  c1 ff 00 80 c0 01  r1 = 29392896                 mov r1, #0x1c08000
  0000003c  f8 e1 20 21        r3_r2 = r2 * r1 (u)           mul r2_r3, r2, r1

  llvm-objdump decoded   36 instructions
  pi32d decoded          36 instructions
  byte spans identical   36/36

  RESULT: llvm-objdump and pi32d agree on all 36 instruction boundaries.

  pi32d wall time        2.238ms
```

| | |
|---|---|
| ✅ **Instruction boundaries** | Every address, and the exact byte span each tool claims. A disagreement desynchronises the whole listing after it — the failure that silently corrupts everything downstream. |
| ✅ **Operand decode** | Registers, immediates, offsets, branch targets. |
| ❌ **Mnemonic spelling** | The two use different syntax *by design* — LLVM is assignment-style (`r0 = r1 + r0`), SLEIGH is mnemonic-style (`add r0, r1, r0`). Normalising one into the other would encode one tool's opinion of the other and turn the cross-check into a tautology. |

Instruction widths run **2, 4 and 6 bytes in the same listing**, which is why boundary agreement is the property worth testing. A tool that guesses a width wrong doesn't produce one bad line; it produces a plausible and entirely fictional listing from that point on.

#### Four kinds of difference, kept apart

A difference from `llvm-objdump` is not automatically a bug here, and conflating the cases would make the verdict worthless:

| | what it means | whose problem |
|---|---|---|
| **decoder disagreement** | both decoders claim to know the encoding and disagree | **mine.** Currently zero. |
| **specification coverage gap** | the spec has no form at all, so Ghidra does not decode it, but the vendor's compiler emits it | upstream — 6,277 distinct opcodes as `gaps` samples it. `pi32d` has a [derived form](#the-derived-extension-layer) for all but 16; `--pure-sleigh` reproduces Ghidra's silence exactly |
| **specification over-match** | the spec claims a *shorter* instruction than the vendor does | upstream — 1,972 distinct opcodes, 10,835 encodings |
| **specification wrong value** | the spec has a form and decodes the operand to the wrong constant | upstream — see [the findings](#where-the-specification-is-wrong) |

The over-match case is the delicate one, because a registry of "differences that are not my fault" is exactly how a real bug gets reclassified as somebody else's problem. So an entry requires that **Ghidra** — a separate implementation of the same specification — produce byte-identical output to `pi32d`, with a reproducer committed under [`tests/corpus/`](tests/corpus/). The registry is never consulted when comparing `pi32d` against Ghidra, and tests cover every case it must refuse.

The premise of that comparison is checked rather than assumed: `pi32v2ctl doctor` hashes the installed Ghidra module's specification sources against the ones `pi32d`'s tables were generated from, and `verify -with-ghidra` refuses to run if they differ.

### Differential fuzzing

`pi32v2ctl fuzz` generates random C programs, compiles them with the vendor's `clang` at random optimisation levels, and compares `pi32d` against `llvm-objdump` on the result. This found **three real decoder bugs** the 36-instruction sample could never reach:

1. **Subtable-contributed halfwords were invisible to length resolution.** `call jaddr23` decoded as 2 bytes instead of 4; `call jaddr32` as 4 instead of 6.
2. **A form's own constraints are not always enough to reject an encoding.** `or [eregA+offset], #packedimm12` constrains halfword 1 only *through* the `packedimm12` subtable, which has no production for every bit pattern. Forms now carry guards: the disjunction of the invoked subtable's productions.
3. **`verify -bin` never worked**, because it passed `-b binary` to `llvm-objdump` — a GNU objdump flag this LLVM does not have.

The largest single campaign:

```
programs compiled+compared  3000
instructions compared       148464
distinct mnemonics seen     63
instruction widths          2-byte:105004  4-byte:36105  6-byte:7355
decoder disagreements       0
spec coverage gaps          1319 encodings, 58 distinct opcodes  (upstream)
spec over-matches           54 encodings, 1 distinct, verified   (upstream)
```

Those gap figures are what *fuzzing reached*, not what exists — the exhaustive measurement puts the real number at 6,277 opcodes. Keeping the campaign's own numbers rather than back-filling them is the point: it is the clearest available statement of how far a 3,000-program fuzz campaign sees into a 2³²-encoding space.

Across three independent seeds: **302,848 instructions compared, zero decoder disagreements.** Every residual difference is attributed upstream with evidence, not waved away.

### The exhaustive encoding sweep

Fuzzing only reaches encodings a C compiler happens to emit. `pi32v2ctl sweep` asks a self-contained question instead: for **every** encoding, which forms match, and do they agree on the instruction's width?

This is exhaustive rather than a sample for a specific reason — **no form in the specification constrains halfword 2.** In all 31 six-byte forms it is pure immediate data, so the 2³² combinations of the first two halfwords are the ISA's entire decision space. A test asserts that, because it is what the completeness claim rests on.

```
  encodings       4294967296

    not an instruction     1127641088   26.25%
    forced 2-byte         2958950400   68.89%
    forced 4-byte          205075968    4.77%
    forced 6-byte            1333760    0.03%
    decided by tiebreak       1966080    0.05%
    UNDETERMINED                    0    0.00%
```

Those middle categories are easy to blur together and matter separately:

- **forced** — the matching forms agree. The bits alone decide how far to advance.
- **decided by tiebreak** — widths differ, but SLEIGH's rule (the most constrained pattern wins) settles it. Determined, but *by the rule rather than by the bits*, so a decoder implementing that rule differently diverges exactly here. These are the encodings worth three-way checking.
- **undetermined** — widths differ *and* the most constrained forms disagree with each other. Nothing in the specification decides it; the answer falls out of table order. **There are none**, which is a genuinely reassuring thing to know about a reverse-engineered ISA.

#### GPU, with the result checked rather than asserted

The Metal kernel is a second implementation of the matching rules — different language, different hardware, its own copy of the tables, serialised from the real generated ones so they cannot drift. `pi32v2ctl sweep` runs both over the same range and **fails on any differing counter**. All counters agree.

| | time | rate |
|---|---|---|
| CPU, 10 threads + NEON | 1.75 s | 2,456 M encodings/s |
| GPU, Apple M4 | **0.49 s** | **8,730 M encodings/s** |

The first kernel ran no faster than the CPU. That was a kernel problem, not a fact about GPUs: 65,536 work items does not fill the machine, and the halfword-0 early-out made lanes within a SIMD group diverge while executing in lockstep. Splitting halfword 1 across the grid got 1.75 s → 1.26 s; accumulating form reachability per thread instead of testing a shared bitmap on every one of 3.2 billion matches got it to 0.49 s.

Metal is kept out of the Rust build — `clang` compiles the driver on demand — so `cargo build` still needs no Apple frameworks and no extra crates. A machine with no Metal device falls back to the CPU sweep.

Those three checks exhaust what can be learned by comparing *text*. The fourth needs something that executes, so it comes after the emulator it checks: [the semantic differential](#the-semantic-differential).

## The emulator

`pi32emu` runs pi32v2 code. Its semantics are **generated from the specification's own p-code**, the same SLEIGH bodies Ghidra's decompiler reads.

```sh
pi32emu a.elf --arg 7 --regs            # run from the ELF entry, dump registers
pi32emu --entry f --arg 3 --arg 4 a.elf
pi32emu --raw 0x1000 blob.bin --trace   # a raw blob, one line per instruction
pi32emu --divergences                   # where it does not follow the spec, and why
```

It models the register space at the specification's own offsets (`sp` at `0x138`, `psr` at `0x114`, `mult_addr` at `0x160`), the 2/4/6-byte widths, the conditional-block and repeat-block structures, delay slots, and the 21 `define pcodeop` userops — which have no bodies in the specification, so they are surfaced by name rather than guessed at.

### The semantic differential

A disassembler can be checked by comparing text. An emulator cannot: the mnemonic can be right, the length can be right, and the *meaning* still wrong, and no amount of listing-versus-listing comparison will show it. So `pi32v2ctl exec` generates C, compiles it twice — once with `clang --target=pi32v2` and once for this host — runs each function in `pi32emu` and natively with the same arguments, and requires the same answer.

```sh
./pi32v2ctl exec -n 150 -seed 7         # generate, compile both ways, compare
./pi32v2ctl exec -src prog.c            # one file of your own
./pi32v2ctl exec -keep-failures ./out   # keep the C of anything that disagreed
```

```
==> semantic differential: pi32emu vs the same C on this host
  programs built for both targets  129
  programs skipped                 21
  calls compared                   1842
  calls that trapped               0
  semantic disagreements           0
  pi32emu and this host agree on every call compared.
```

Across thirty seeds at `-n 200`: **5,209 programs, 71,525 calls compared, zero disagreements**, with 7 calls trapped. The skipped programs are the ones whose signature the harness cannot compare a word at a time; they are still decoded, just not run.

That number is load-bearing in both directions. Fourteen seeds were green when v0.3.0 shipped; twenty found 22 disagreements across two encodings, and chasing those two led to two more defects in the coverage report's long tail. **"Zero disagreements" is a statement about the programs that were generated, never about the ISA.**

Both sides compile with `-fwrapv`. Without it the generated programs overflow signed arithmetic, `(r * c) / c` folds to `r` under one optimiser and not the other, and the differential reports a disagreement that is nobody's bug.

## Where the specification is wrong

Sixteen numbered findings, seventeen rows — finding 1's defect turns up in three separate places, and finding 6 is a defect in an open pull request rather than in `main`. Each has a byte-exact witness and a committed reproducer. These are upstream observations, not bugs here — `pi32d` reproduces the specification faithfully in every case, which is the point. The full write-ups, suggested patches and evidence are in **[docs/UPSTREAM-FINDINGS.md](docs/UPSTREAM-FINDINGS.md)**.

**Six are filed upstream. Eleven are not** — written up here with reproducers, but not submitted to `ghidra-jieli`.

| # | what the specification gets wrong | what it costs a reader | filed |
|---|---|---|---|
| 1, 1b | `packedimm12` mislabels a replication selector, and `notpackedimm12` complements twice | an expanded immediate decodes to the wrong constant, or not at all; one form's listing and its semantics disagree | [PR #3](https://github.com/quarkslab/ghidra-jieli/pull/3), with the fix |
| 2 | the `0xff__` width over-match: a 6-byte compare-and-branch read as a 4-byte `or` | every byte after it shifts — a plausible, entirely fictional listing | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799) |
| 3 | double-word displacements are 256× too large, unsigned where the hardware is signed, and one bit too wide | `51 ec 00 00` reads `[r0 + 0x10000]` where the vendor reads `d[r0+256]` — points you 64 KB from the real access | fields identified; fixed in PR #1, so the ten remaining unspecified renderings went to [issue #5](https://github.com/quarkslab/ghidra-jieli/issues/5) |
| 4 | 6,277 opcodes have no form at all | `r2 = [r0++=r10]`, `r0 = [sp+128]`, `[r0+4] += 1` and thousands more simply do not decode | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799) — PR #1 closes 94% |
| 5 | the only parallel arithmetic form is unreachable: `parainst` assigns `group=0` for prefix 6 and never 6 | a whole `.sinc` file that can never match | [issue #4](https://github.com/quarkslab/ghidra-jieli/issues/4) |
| 6 | PR #1's two `iff` constructors are unreachable — a defect in the PR, not in `main` | — | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7671536475) |
| 1c | the inline `bitmask` splices its payload one byte too high — the same defect in a third place | every constant that form loads is 256× too large | not yet |
| 7 | the carry flag has no producer, and `addc`/`subc` no consumer | every 64-bit `+` and `-` wrong in its high word | not yet |
| 8 | the four-byte bit test reads a mask where the hardware has a bit index | `switch (x & 1)` always reaches `default` | not yet |
| 9 | `jbe` renders `<=` and executes `>=` | a loop bounded above branches inverted | not yet |
| 10 | `je` zero-extends an immediate its `jne` sibling sign-extends | every comparison against a negative constant tests a different constant | not yet |
| 11 | every register-list row is missing one of its two productions | `[--sp] = {r6-r4}`, the prologue of any function using r4 upwards, decodes to nothing — 37 encodings, and Ghidra decodes none | not yet |
| 12 | the `…reglist4` pop unwinds a frame in the order that scrambles it | `push {rets, r4-rX}` and its matching `pop` rotate the registers instead of restoring them | not yet |
| 13 | the `add` immediate is one 14-bit field read as four unrelated rows | half of one row's 1,048,576 encodings add exactly 4096 too much — `r - 716` returns the wrong number | not yet |
| 14 | a shift count of zero means a full-width shift, and is read as zero | the one count that clears a register executes as an identity, in 2,304 encodings | not yet |
| 15 | `sextra` does not sign-extend — its `sext` has nothing to extend | the signed bitfield extract returns its field zero-extended, so `((a * c) << 4) >> 5` loses its sign | not yet |
| 16 | three halfword load/store rows, broken three different ways | every halfword store in the signed half lists *and executes* as a load; a second row's displacements are wrong in their upper half | not yet |

> [!IMPORTANT]
> **Measured against the open pull request, not only against `main`.** [PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1) is open and unmerged, and it more than doubles the form count — 326 to 838. Filing anything against `main` without saying so would be reporting work somebody has already done. Its branch was extracted into the same IR, `pi32d` rebuilt from it, and the same probe set re-run: agreement 88.10% → **91.74%**, coverage gap 6,277 → **357** opcodes, while width disagreements go 16 → **28**. Of the findings against `main`, one is untouched by it, one half-fixed, one already fixed, one 94% closed, and one partly fixed and partly worsened.

### Found by running, not by reading

Findings 1c and 7–12 came out of building an emulator rather than a disassembler, and **five of those seven are invisible to any comparison of listings.** Findings 13, 14a and 15 came later, out of the semantic differential — they are why the thirty-seed run exists at all. Only 14b and 16 were found by reading: one by putting four constructors side by side, the other with `gaps -values -deep`.

In four of them — the carry flag, `jbe`, the `…reglist4` pop and `sextra` — even the operands are right and only the p-code is wrong, so *nothing printed* is wrong at all.

Findings 13 and 14 had additionally been sitting in `gaps -values` since the first coverage run, two lines in a report of 22,439 — most of which is `llvm-mc` writing `[r0+0] &= ~(1 << r0)` where the specification writes `bitclr`, a syntax difference in an instruction both decode correctly. A constant off by 4096, or printed as `0x0` instead of 32, looks exactly like that noise until a program computes with it.

One thing this work did *not* produce is a finding, and it is worth saying: the compare-and-branch family at `ins0712` 48..=61 looked for a while like a 358-encoding mis-decode, until `verify -with-ghidra` showed Ghidra reading every one correctly. The bug was this repository's form ranking. That is what the Ghidra bar below is for.

> [!NOTE]
> **The standard an entry has to meet.** A difference from the vendor's tools is not automatically an upstream defect. An entry requires **real Ghidra** — a separate implementation of the same specification — to produce the same wrong answer as `pi32d`. Otherwise the bug is here, in the reimplementation. Every finding above has cleared that bar.

### Where `pi32emu` deliberately departs from the specification

Running the specification literally does not run compiled C, because the specification is wrong about a measurable set of encodings. `pi32emu` runs the **vendor's** reading by default and the specification's under `--faithful`, and every one of the 38 divergent forms is listed, with a witness, by `pi32emu --divergences`.

Two tests keep that list honest: one sweeps every encoding of every grid the override claims through both readings and fails on any disagreement the list does not name, and the other fails on any entry whose witness no longer disagrees — so the list can be neither too short nor too long.

Finding 16 is the one defect **not** corrected, by design: the extension layer can fill a gap in the specification but cannot *replace* a form, and clang never reaches the wrong half of those rows. A halfword access appearing in a `--trace-mmio` trace is therefore direction-unverified. The limitation is written down rather than papered over; see [docs/FIRMWARE.md](docs/FIRMWARE.md).

### The derived extension layer

The specification cannot decode 6,277 of the opcodes the vendor's own assembler accepts. `pi32v2ctl derive` reconstructs forms for them by interrogating that assembler, and `pi32d` decodes with them by default.

It works by probing: flip one encoding bit, see which rendered operand moved and by how much, and that is the bit's weight in that operand's field. Fields are recorded as a map from bit to weight rather than a `lo..hi` range, because nothing guarantees the hardware lays an operand out contiguously and pi32v2 demonstrably does not — the rotate count in `r_r <>= n` is six bits split across halfword 1 bits 0..3 and 8..9.

Single-bit probing describes each bit *in isolation*, which is a complete description of a form only if the bits are independent. They are not always, so **nothing is accepted on the strength of the derivation**: each form must reproduce the oracle's exact output on random encodings it was *not* derived from, with many bits set at once. A form that fails is absent rather than guessed. Four operand models survive that gate, and the three non-linear ones had to be found the hard way:

- **expanded immediates** — a byte and four bits saying where to put it, which is where the `packedimm12` defect came from;
- **count fields** — a shift or rotate amount holding 1..2^w and spelling 2^w as zero, invisible to single-bit probing because the base has the field at zero and zero is the special value;
- **register lists** — a 16-bit bitmap printed as `{r15, r13, r5-r0}`, one bit per register, descending, with runs of three or more collapsed into a range. This one fails differently: it derives and verifies perfectly well as a linear field with the bitmap pinned as opcode bits. It is simply one form per bitmap, and there are 65,536 of those. Modelling the spelling instead of the value turns that into one form per instruction.

Result: **3,918 forms.** Over the whole opcode space against six halfword-1 fillers, agreement with the vendor goes from **88.10% to 97.17%** and the coverage gap from 35,871 probes across 6,277 opcodes to **48 across 16**. The stricter claim, and the one worth quoting: over those same 393,216 probes, no derived form renders an encoding differently from the vendor.

Getting there needed two things beyond a wider operand model, both written up in [docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md): derivation has to be **iterated**, because one pass yields at most one form per (rendering, cube); and verification has to **drive every field to its extremes** as well as sampling randomly, because random draws are poor at reaching a field's zero and that is exactly where the non-linear models live. A six-bit count is zero in one encoding of 64, so 64 random samples miss that case about a third of the time — which is how an earlier revision accepted a form claiming the whole `iff` cube, one that would have rendered the bit-test variant as a block opener.

What remains is one family, `0xea10`–`0xea1f`, and it is out of reach rather than merely unfinished: three instructions share that cube, and the one that separates two of them is whether a five-bit block count is *non-zero*. A form is a mask and a value over bits; "anything but zero" is not a hypercube. See [the one cube that cannot be split](docs/SPEC-COVERAGE.md#the-one-cube-that-cannot-be-split).

#### Provenance is not a footnote here

These forms are *not* the specification, and a listing made with them is not a faithful rendering of it. So they live in a separate table, they are consulted only after every specification form has been rejected, and `extensions_never_change_a_specification_decode` checks that over all 65,536 halfword-0 values against four fillers.

- `pi32d --pure-sleigh` decodes with the specification alone. Use it whenever the output has to match Ghidra.
- `pi32d --xcheck` is always pure, flag or no flag.
- `pi32v2ctl gaps` measures the specification by default; `-pure=false` measures `pi32d` as shipped.
- Every form in [`crates/pi32v2-isa/extensions/derived.ext`](crates/pi32v2-isa/extensions/derived.ext) carries the encoding it was derived from, what the oracle said about it, and how many encodings its rendering was checked against.

Two coverage figures are not interchangeable, and [docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md#two-denominators-and-why-one-of-them-flatters) spells out which to trust. Every opcode having *a* form is weaker than every encoding decoding, and for a while the first read 100% while 127 opcodes still had gaps.

## Working on an image you weren't given the source to

A disassembler tells you what an instruction is. A firmware image asks a different set of questions first, and none of them are about one instruction. `pi32fw` answers those.

```sh
pi32fw info firmware.bin        # what the image is made of, in one screen
pi32fw base firmware.bin        # what address it was linked at
pi32fw map firmware.bin         # every region, classified, with the evidence
pi32fw funcs firmware.bin       # the functions, recovered by walking
pi32fw callgraph firmware.bin   # the call graph, as text or Graphviz
pi32fw mmio firmware.bin        # the device windows the code points at
pi32fw unpack firmware.bin      # the payloads inside, if a record table names them
pi32fw diff old.bin new.bin     # what the update actually changed
```

### Where is the code?

**Entropy cannot tell you.** Compiled pi32v2, a zlib stream and a scrambled region sit in the same entropy band — the three things you most want to tell apart are the three entropy cannot separate.

**Neither can "does it decode?"**, and this is worth measuring rather than asserting. Two-byte forms blanket this ISA's encoding space:

```sh
head -c 4096 /dev/urandom | pi32fw map - --window 4096
head -c 4096 README.md    | pi32fw map - --window 4096
```

| fed to the decoder | recognised as instructions |
|---|---|
| 4 KiB of `/dev/urandom` | **82.9%** |
| 4 KiB of NUL-separated log strings | **96.4%** |
| 4 KiB of this README | **99.9%** |
| real vendor-compiled code | **99.7%** |

English prose does not merely tie with real compiled code on this measurement — **it scores higher.** A region at 0.83 is not code; anything above that tells you nothing at all. So `pi32fw` scores six measurements, five of them heuristics with a measurement behind each, and one a statistic with a null model.

That README row is measured, not quoted, and it moved from 99.7% to 99.9% when this file was last rewritten — a self-referential number, and a fair warning about how little the recognition rate is tracking.

**Boundary lift** is the statistic, and the component that makes this a measurement rather than a threshold somebody liked. Sweep a region linearly and you have a set of instruction boundaries; decode its branches and you have a set of targets. In real code every in-region target lands *on* a boundary — that is what it means for the sweep to have recovered the real instruction stream. In data the two sets are unrelated. The naive hit rate doesn't work, and it looks like it should: when a sweep is almost all two-byte instructions nearly every even address *is* a boundary, so garbage scores 0.93 for arithmetic reasons that have nothing to do with control flow. So divide by that — by boundary density, the hit rate random targets would get:

```text
lift = hit_rate / density
```

The null model predicts 1.000 for anything without real control flow. What came back:

```text
region         bytes entrpy  recog    par   wide   lift spread  score   class
code (vendor)   1050  6.633  0.997  0.016  0.357  1.408  0.650  0.964    code
rodata           196  5.254  0.888  0.000  0.000  1.000  0.467  0.524    data
text            4096  4.663  0.964  0.000  0.000  1.000  0.307  0.524    text
table           4096  2.739  0.921  0.000  0.000  1.000  0.428  0.527    data
random          4096  7.952  0.832  0.148  0.068  0.998  0.717  0.429  opaque
zero            4096  0.000  1.000  0.000  0.000  1.000  0.000  0.500    zero
erased          4096  0.000  0.000  0.000  0.000  1.000  0.000  0.300  erased
```

**1.408** for code, **0.998** for random bytes. That table is printed by `cargo test -p pi32v2-fw -- --ignored --nocapture report`, not typed in here.

### What address was it linked at?

Nothing in a raw dump says, and until you know, every absolute pointer in it reads as a wild value.

**Branch targets are no help** — every `jaddr` operand on this ISA is pc-relative, so the same code decodes identically at every base. There is a test named `branch_targets_are_no_help` that asserts it, because it is the first idea anyone has. **Counting pointer-shaped constants doesn't work either**: `.bss` pointers outnumber `.rodata` pointers, so the cluster centres on RAM and excludes the true base. That failure has its own test too, named for it, so this README cannot drift away from it.

What works is self-consistency. The *relative* offsets between the image's string starts are known exactly; a pointer table holds their *absolute* addresses; the gaps have to match. Each match proposes a base, and a base is verified by counting how many words of the table land on a string start under it.

```text
$ pi32fw base crates/pi32v2-fw/testdata/image.bin
pi32fw: using the largest code region, 0x0+0x400 (score 0.964); pass --code-region to override
base              0x02000120
                  from a pointer table, corroborated by the
                  pointer constants in the code region
```

Exact on the fixture, and exact (`0x01ffd120`) on a 30 KB synthetic image with the code at an arbitrary offset.

### What are the functions?

Recursive descent, seeded by entries you give, by an ELF symbol table, or by the call targets a linear prepass finds. On the fixture's 14 compiled symbols: **11 of 14 at exact addresses with no seeds at all**, 12 with `main`, 14 with symbols.

The two the walk never reaches have **no direct call to them anywhere in the region** — one was inlined at its only call site, the other is reached through `main`'s single indirect branch. So the test asserts that property instead of a score, which is the honest claim.

### What hardware does it talk to?

There is no register map for this SoC family and `pi32fw` does not ship one, because every entry in it would be a guess. It does two things instead.

**Statically**, `pi32fw mmio` lists the pages the code materialises constants pointing into that the image itself does not contain. RAM shows up there too — in the fixture the *busiest* window is `.bss`, which the tests assert, because pretending otherwise would be the kind of convenient result that isn't true.

**Dynamically**, the emulator has a watch list:

```sh
pi32emu fw.elf --entry panel_init --map 01c08000:1000 --trace-mmio > trace.txt
pi32fw mmio fw.bin --trace trace.txt --cmd 01c08000 --data 01c08004
```

The write histogram is what identifies the registers — a command register takes many distinct values, a status register is read in a loop and never written — so you don't have to know which window is the bus in advance. The end-to-end test maps every candidate, runs the panel initialisation, derives the registers from the histogram, and asserts the grouped command/data sequences equal the fixture's `init_seq[]` byte for byte. No hardware in the room, no register map supplied.

> [!NOTE]
> Measured against a fixture compiled by the real vendor `pi32v2-clang` ([`samples/firmware-shaped.c`](samples/firmware-shaped.c)), because "this region is compiled pi32v2 and that one isn't" is exactly the claim a synthetic stand-in cannot test. The classifier is calibrated to one compiler at one optimisation level and will be wrong on hand-written assembly or anything packed. Full details, including the one known-wrong input it has, in **[docs/FIRMWARE.md](docs/FIRMWARE.md)**.

## Supported hosts

| Host | Compiler | `pi32d` | NEON | Metal sweep | Verified |
|---|---|---|---|---|---|
| macOS arm64 (Apple Silicon) | ✅ native | ✅ | ✅ | ✅ | ✅ **yes, and in CI** |
| macOS x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | not tested |
| Linux x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | ✅ **scalar paths in CI** |
| Linux arm64 | ✅ upstream asset | ✅ | ✅ | ❌ | not tested |
| Windows x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | not tested |

Apple Silicon is the target and the only fully-exercised row. CI also builds and tests on Linux x64 specifically to exercise the **scalar fallbacks**, which are otherwise never the primary path — each job asserts it got the code path it was added for, so neither can silently become a copy of the other. Rows marked "not tested" mean *I* haven't run them, not that they are known broken.

## Supply chain

This installs a **compiler**, which will run with your privileges over every file you build. So:

- the release is **pinned** (`LLVM_REL`, default `pi32v2-23.1.7-3`);
- its **SHA-256 is verified against upstream's `SHA256SUMS` before extraction**, and a mismatch aborts;
- if `SHA256SUMS` is absent, setup **refuses to extract** rather than proceeding unverified;
- nothing third-party is vendored — you fetch it from its author;
- `pi32v2ctl` has **zero third-party Go dependencies**, and the Rust workspace has no runtime dependencies at all (`serde_json` is build-time only, for reading the committed IR);
- the SLEIGH specification is pinned by commit **and** by per-file SHA-256, both recorded in the generated tables and printable with `pi32d --sources`.

## Testing

```sh
cargo test --release            # 351 tests
(cd go && go test ./...)        # 111 tests
./pi32v2ctl verify              # 36/36 against the vendor's own decoder
./pi32v2ctl exec -n 150         # the emulator against the same C on this host
./pi32v2ctl fuzz -n 500         # differential fuzz
./pi32v2ctl sweep               # 4.29G encodings, GPU against CPU
./pi32v2ctl gaps                # the specification against llvm-mc
./pi32v2ctl derive -n           # re-derive the extension forms, write nothing

cargo test -p pi32v2-fw -- --ignored --nocapture report   # the classifier table
```

Most of these tests exist because something was wrong at some point. The pattern worth copying out of this repository is the **paired** test — one asserting a property holds everywhere, one asserting it genuinely fails where it is supposed to, so neither can pass vacuously:

- `the_override_agrees_with_the_specification_except_where_listed` — every encoding of the measured grids run through both readings; any form that differs must be named in `DEFECTS`. Its companion requires each named form to actually differ at its own witness, so the list can be neither too short nor padded.
- `extensions_never_change_a_specification_decode` — wherever the specification has an answer, adding the derived forms must not change it. Its companion requires them to fire *somewhere*, so it cannot pass by the table being empty.
- `nothing_in_the_spec_constrains_halfword_two` — if upstream adds such a form, the sweep stops being exhaustive, and this fails loudly rather than the claim quietly becoming false.
- `the_sound_table_is_much_smaller_than_the_unsound_one` — pins 54/221 so the unsound length prefilter cannot creep back.
- `no_bucket_puts_a_form_after_one_it_specializes` — SLEIGH's real pattern ranking, as an invariant over the generated buckets rather than a property of the sort that produced them.
- `branch_targets_are_no_help`, and its sibling for pointer clustering — the two base-recovery ideas that *don't* work, asserted as not working, so this README cannot drift away from them.
- `only_the_three_groups_with_defects_are_claimed` — all 8,192 encodings of each group the override must never touch. Its predecessor probed one pattern per group and passed for the two groups that *are* claimed, by landing outside both — precisely the reassurance it was there to give.
- `TestSpecDefectsAreNotAppliedAgainstGhidra` — the defect registry must never excuse a `pi32d`-versus-Ghidra difference.
- `TestAWrongExpandedImmediateIsStillRejected` and `TestAWrongCountFieldIsStillRejected` — synthetic instruction sets non-linear in a way no rule here describes, including one following the specification's own mistaken `packedimm12` selector. The derivation must reject them, or its verification gate is decorative.
- `TestUnreachedSlotBoundaryIsAnError` — `llvm-mc` reads its whole input as one byte stream, so a probe harness assuming one line is one probe misattributes every verdict after the first rejection. The oracle replays the stream instead.

## Gotchas

Full list in **[docs/GOTCHAS.md](docs/GOTCHAS.md)**. The ones that cost the most time:

- **SLEIGH does not rank patterns by how many bits they constrain.** It ranks them by *specialization* — a partial order — and leaves unrelated patterns in source order. Counting bits invents an order where there is none and inverts it where the more specific pattern happens to constrain fewer, which is how a conditional branch came to disassemble as a load for 422 encodings. Two traps inside the fix: insertion sort is not a topological sort, and the instruction group is part of the pattern.
- **A push and its pop have to be read as a pair.** `pushreg` pre-decrements, `popreg` post-increments, so their orders must be opposite for a frame to round-trip, and each constructor read on its own looks fine either way. The test that catches it is a round trip with distinct values in every register — the first attempt read as an identity because both registers held the same uninitialised poison.
- **A count field one bit short of its range is biased, and a `sext` between equal widths is a copy.** Five bits reach 0..31 and a shift count needs 1..32, so the hardware spends its zero on 32 — and every shift constructor reads it raw. Next door, `sextra`'s body is `uextra`'s plus one `sext` whose operand and destination are both four bytes. Both are invisible in a listing: one prints a boring `0x0`, the other prints the right mnemonic.
- **The pi32v2 epilogue is `pop pc`, not `rts`.** Both exist; the compiler returns by popping the return address straight into the program counter. A return detector that only knows the `rt*` mnemonics finds almost no function ends, so a recursive-descent walk runs off the end of every function into whatever follows it.
- **Cutting basic blocks in one pass produces overlapping blocks.** A branch landing inside an already-walked block has to split it, and a walk that cuts as it goes has already emitted the unsplit version. Two phases — leaders first, then blocks from leader to next leader — makes non-overlap hold by construction.
- **A compressed firmware member answers a string search with silence**, which is indistinguishable from the string being absent. JieLi marks them with flags bit `0x40`. This one produced a confidently wrong published conclusion before it was caught: enumerate members, check the flag, search the decoded form.
- **`git rev-parse HEAD` in a directory that is not a checkout walks up** and cheerfully reports an enclosing repository's commit. This made an unverified Ghidra module look verified; the check now hashes file contents.

Tool-specific traps — `llvm-objdump` having no `-b binary`, reassembled `.byte` blobs landing at address 0 so no branch target means anything, Ghidra rejecting dot-prefixed paths, a raw-binary import not being disassembled at all — are in the same document.

## Layout

```
crates/sleigh-mini/           SLEIGH-subset parser → IR, p-code semantics included
crates/pi32v2-isa/            build.rs codegen; committed IR under isa/
          extensions/         derived.ext — forms the specification lacks,
                              reconstructed and verified, with the evidence
          oracle/             what llvm-mc answers, measured exhaustively, for
                              the operands the specification gets wrong
crates/pi32v2-dis/   + -cli/  decoder, NEON paths, block framing, sweep · pi32d
crates/pi32v2-emu/   + -cli/  memory, registers, traps, and the measured
                              divergences from the specification · pi32emu
crates/pi32v2-fw/    + -cli/  region classification, load-address recovery, CFG
                              recovery, MMIO discovery, image diff · pi32fw
          testdata/           the vendor-compiled fixture every firmware number
                              is measured against, with a MANIFEST
go/cmd/pi32v2ctl/             setup · doctor · verify · fuzz · exec · sweep
                              · bench · gaps · derive
go/internal/derive/           form derivation, and the gate that makes it
                              trustworthy: verify before believing
go/internal/oracle/           llvm-mc as a bulk oracle, with the stream
                              realignment checked rather than assumed
go/internal/xcheck/           comparison, and the spec-defect registry
go/internal/toolchain/        pinned fetch + checksum verification
metal/                        the GPU sweep kernel and its on-demand driver
ghidra/DumpAsm.java           the only Java left: the optional third opinion
tests/corpus/                 committed reproducers, with a README each
samples/                      instruction-variety.c, firmware-shaped.c (a bus
                              driver, an init sequence, CRC, a string table, a
                              dense switch, a ring buffer) and their build script

docs/FIRMWARE.md              working on an image you were not given the source
                              to, with every number measured
docs/GOTCHAS.md               the things that cost an afternoon
docs/SPEC-COVERAGE.md         how complete the specification is, measured
docs/ISA-COMPARISON.md        pi32v2 beside Thumb-2, Blackfin, MSP430, RISC-V
                              and x86-64, with provenance for every claim
docs/UPSTREAM-FINDINGS.md     the sixteen findings, with reproducers, patches
                              and the PR #1 comparison
ROADMAP.md                    the analysis this rewrite came from
NOTICE.md                     upstream attribution and licences
```

### Why there is still one Java file

`ghidra/DumpAsm.java` dumps Ghidra's decode in a diffable form. It is on the **optional** third-opinion path, and Ghidra is Java regardless. The point was never to purge Java from the planet; it was to get it off the path anyone has to walk to disassemble a firmware image. It is off that path — and the third opinion is load-bearing for telling a bug here from a bug upstream, so removing it would cost real evidence.

## Contributing

Useful things:

- run `./pi32v2ctl verify -bin <your firmware .text>` on **your own** pi32v2 firmware and open an issue if the decoders disagree — that is a finding for upstream or for this repo, and the output says which;
- run `pi32fw info` on a real image and tell me where the region classifier is wrong, especially on hand-written assembly or anything packed, which is exactly where it is calibrated badly;
- the untested host rows above;
- more instruction variety in `samples/`, or new generators in the fuzzer;
- filing any of the eleven unfiled findings upstream in `ghidra-jieli` — each already has a reproducer and a suggested patch in [docs/UPSTREAM-FINDINGS.md](docs/UPSTREAM-FINDINGS.md).

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Blue Oak Model License 1.0.0](LICENSE.md) — permissive, plain-language, with an explicit patent grant. Applies to **this repository's** code and documentation. The compiler it installs and the specification its tables are generated from carry their own licences; see [NOTICE.md](NOTICE.md).

> [!NOTE]
> GitHub's sidebar will not show a licence for this repository. Its detector only knows a fixed list (MIT, Apache-2.0, GPL, …) and `BlueOak-1.0.0` is not on it, so the field reads empty even though [LICENSE.md](LICENSE.md) is the verbatim canonical text from [blueoakcouncil.org](https://blueoakcouncil.org/license/1.0.0). Every file also carries an `SPDX-License-Identifier: BlueOak-1.0.0` header, which is what automated tooling should read.
