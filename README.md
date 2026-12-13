# pi32v2-toolchain-macos

**Compile and disassemble JieLi pi32v2 firmware natively on Apple Silicon — no VM, no Docker, no Wine, and no JVM.** Then prove the decoders agree, instruction by instruction, in milliseconds.

[![License: BlueOak-1.0.0](https://img.shields.io/badge/license-BlueOak--1.0.0-blue.svg)](LICENSE.md)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64-black?logo=apple&logoColor=white)](#supported-hosts)
[![Native](https://img.shields.io/badge/native-no%20VM%20%C2%B7%20no%20Docker%20%C2%B7%20no%20JVM-success)](#why-this-exists)

[![verify](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml/badge.svg)](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml)
[![cross-check](https://img.shields.io/badge/cross--check-36%2F36%20boundaries%20agree-brightgreen)](#what-verify-proves)
[![fuzz](https://img.shields.io/badge/differential%20fuzz-303k%20instructions%20%C2%B7%200%20disagreements-brightgreen)](#differential-fuzzing)
[![sweep](https://img.shields.io/badge/encoding%20space-4.29G%20swept%20exhaustively-brightgreen)](#the-exhaustive-sweep)

[![Rust](https://img.shields.io/badge/decoder-Rust%20%2B%20ARM%20NEON-orange?logo=rust&logoColor=white)](#architecture)
[![Go](https://img.shields.io/badge/CLI-Go%20%C2%B7%20zero%20deps-00ADD8?logo=go&logoColor=white)](#architecture)
[![Metal](https://img.shields.io/badge/sweep-Apple%20Metal-black?logo=apple&logoColor=white)](#the-exhaustive-sweep)
[![clang](https://img.shields.io/badge/pi32v2--clang-23.1.7--3-orange?logo=llvm&logoColor=white)](https://github.com/jvitkauskas/pi32v2-llvm)
[![SLEIGH](https://img.shields.io/badge/ISA%20from-SLEIGH%20pi32v2%3ALE%3A32-red)](https://github.com/quarkslab/ghidra-jieli)

---

## Why this exists

JieLi's pi32v2 is a **proprietary 32-bit core with no public ISA documentation**. It turns up in a lot of cheap hardware — Bluetooth audio boards, synthesisers, e-readers — and if you want to touch that firmware you need a compiler that emits pi32v2 and a disassembler that decodes it. Both exist as separate third-party projects. Neither is packaged, neither documents macOS, and the usual advice is "spin up a Linux VM".

You don't need one. And you don't need what this repository used to need either.

### What changed

The first version of this repository did the cross-check by running **Ghidra headless** — a 400 MB processor module, a JVM, and a project directory — to disassemble 72 bytes. It worked. It took **4.5 seconds**, and it meant that looking at a firmware image required installing Ghidra.

The ISA was already written down. Quarkslab's `ghidra-jieli` SLEIGH specification is 105 KB of machine-readable bit patterns describing 326 instruction forms. Ghidra was just one program that happened to read it.

So this repository now reads it directly. A SLEIGH-subset parser extracts the specification into an IR at build time; a code generator turns that into Rust decode tables; the resulting disassembler, `pi32d`, decodes the same 72 bytes in **2.2 milliseconds** with no JVM anywhere.

| | before | now |
|---|---|---|
| cross-check | 4.5 s | **2.2 ms** (≈2000×) |
| required to run it | Ghidra + JVM + bash + Python | one static binary |
| languages | bash, Python, Java | Rust, Go, Metal |
| decoder correctness evidence | 36 instructions | 36 + **302,848 fuzzed** + **4.29 billion swept** |

> [!IMPORTANT]
> **The ISA is not mine.** `pi32d`'s decode tables are *generated from* [quarkslab/ghidra-jieli](https://github.com/quarkslab/ghidra-jieli)'s SLEIGH specification — the hard-won reverse-engineering is theirs, and this is a stronger dependency than "a tool we install". The compiler is [jvitkauskas/pi32v2-llvm](https://github.com/jvitkauskas/pi32v2-llvm). See [NOTICE.md](NOTICE.md).

## Quick start

```sh
git clone https://github.com/ParkWardRR/pi32v2-toolchain-macos
cd pi32v2-toolchain-macos

cargo build --release                      # builds pi32d
(cd go && go build -o ../pi32v2ctl ./cmd/pi32v2ctl)

./pi32v2ctl setup                          # fetch + checksum + install the compiler
./pi32v2ctl verify                         # prove the decoders agree
```

Ghidra is **not required**. Neither is a network connection to build: the extracted ISA is committed, so `cargo build` needs no Ghidra, no JVM and no download.

```sh
./pi32d firmware.bin                       # disassemble, with block structure
./pi32d --stats firmware.bin               # widths, coverage, mnemonics
./pi32v2ctl fuzz -n 500                    # differential-fuzz against llvm-objdump
./pi32v2ctl sweep                          # sweep the whole encoding space
./pi32v2ctl gaps                           # what the specification does not know
./pi32v2ctl doctor                         # what is installed, and is it consistent
```

For the optional third opinion, install the SLEIGH module at the same pinned commit and pass `-with-ghidra`:

```sh
./pi32v2ctl setup -ghidra-module           # the module, hash-checked against our tables
./pi32v2ctl verify -with-ghidra            # llvm-objdump vs pi32d vs Ghidra
```

## Reading real firmware

The commands above decode bytes you hand them. These three deal with the two
ways a real firmware image makes you hand over the wrong bytes without telling
you.

```sh
./pi32v2ctl members flash.bin                    # what is in here, and what is compressed
./pi32v2ctl cat flash.bin uboot.boot | strings   # one member, decoded
./pi32v2ctl disasm flash.bin -at 0x0200d9d8 -len 0x68 -load-base 0x02000000
```

**`disasm` places the window at its real load address.** `verify -bin` lands a
blob at address 0, which is right for a boundary comparison and useless for
reading: every `call` and `goto` resolves relative to 0, so no target means
anything, and a disassembled function cannot be matched against a pointer read
out of a table in the image. `disasm` places the bytes with `.incbin` and an
`ld.lld` linker script, and does the `file_offset = vaddr - load_base` carve
itself — getting that subtraction wrong by hand is the other easy way to get a
confident, wrong listing, so the carve is printed above the listing. Addresses
must be written `0x…`; a bare `0200d9d8` is refused rather than read as
decimal. `-pi32d` decodes with `pi32d` instead, which needs no installed
compiler and prints branch targets as absolute addresses.

**`members` and `cat` stop a compressed member reading as an empty one.** A
JieLi image is a container, and some members are compressed (attribute bit
`0x40` — typically the SPL and the OTA updaters, not the app). Search a
compressed member for a string and you get silence, which looks exactly like
the string not being in the firmware. That has produced published, wrong
findings. `members` says which members carry the flag; `cat` decodes **by
default**, because an opt-in flag would leave the silent-wrong-answer path as
the one you get by typing the obvious thing. `-raw` asks for the stored bytes.

Two non-obvious things, both pinned by tests in [`go/internal/jlfs`](go/internal/jlfs):
a missing flag does not mean uncompressed — the updaters inside `ota.bin` are
standalone blobs with no entry to carry one, so a payload is also recognised by
walking its block chain — and compression can *expand*, so no rule based on
"the output is smaller" survives contact with real data. The codec is
undocumented; see [docs/GOTCHAS.md](docs/GOTCHAS.md) and
[NOTICE.md](NOTICE.md) for what is derived from whose work.

## The instruction set at a glance

There is no public documentation for this ISA, so here is the shape of it — the encoding, the dispatch, and one real instruction taken apart.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/pi32v2-encoding-dark.svg">
  <img alt="How a pi32v2 instruction is decoded. An instruction is one, two or three 16-bit halfwords. Halfword 0 is always present and its top three bits are the prefix field; the remaining 13 bits are opcode and operand fields whose meaning depends on the group. Halfword 1 appears in 4- and 6-byte forms: 213 of the 326 forms have one and 112 constrain it. Halfword 2 appears only in 6-byte forms and not one form in the specification constrains it, which is what makes the exhaustive sweep of halfwords 0 and 1 cover the whole decision space. The prefix selects one of eight groups: prefixes 0 to 5 map to the group of the same number, prefix 6 maps to group 0 flagged parallel, and prefix 7 maps to group 7. Form counts per group are 77, 10, 4, 4, 7, 4, 1 and 215; group 6 is unreachable because nothing ever assigns it. Worked example: the bytes c1 ff 00 80 c0 01 are halfwords 0xffc1, 0x8000 and 0x01c0; the prefix is binary 111, so group 7, and halfwords 1 and 2 form the immediate, decoding to mov r1 with the constant 0x1c08000 across 6 bytes, byte-identical to llvm-objdump." src="docs/img/pi32v2-encoding-light.svg">
</picture>

Three things in that picture are worth saying in words, because they drive the rest of this repository:

- **Width is not in a length field.** It falls out of which form matches, and forms of 2, 4 and 6 bytes share the same opcode space. That is why [`verify`](#what-verify-proves) compares *boundaries* rather than text — guess a width wrong and every instruction after it is fiction.
- **Halfword 2 is never constrained.** So the 2³² combinations of halfwords 0 and 1 are the ISA's entire decision space, and [the sweep](#the-exhaustive-sweep) is exhaustive rather than a sample. A test fails loudly if upstream ever adds a form that breaks this.
- **Group 6 has exactly one form, and nothing can select it.** The `parainst` table assigns `group=0` for prefix 6 and never 6 — [filed upstream](#findings-for-upstream) as issue #4.

The counts come from the committed IR, so they move when the pinned specification does.

If you already know another instruction set, [docs/ISA-COMPARISON.md](docs/ISA-COMPARISON.md) places pi32v2 beside Thumb-2, Blackfin, MSP430, RISC-V and others — which instincts transfer, which mislead, and the one immediate format that turns out to be bit-for-bit identical to ARM's.

## Architecture

```mermaid
flowchart TD
    SP["ghidra-jieli SLEIGH spec<br/>105 KB · 326 forms · pinned commit"]
    SP --> SM["sleigh-mini<br/>Rust: parse a SLEIGH subset"]
    SM --> IR["pi32v2.isa.json<br/>committed IR + per-file SHA-256"]
    IR --> BG["build.rs<br/>generate decode tables"]
    BG --> DIS["pi32v2-dis<br/>decoder + ARM NEON"]
    DIS --> CLI["pi32d"]
    DIS --> MT["Metal kernel<br/>exhaustive sweep"]
    CLI --> CTL["pi32v2ctl (Go)<br/>setup · verify · fuzz · sweep"]
    LLVM["pi32v2-llvm<br/>llvm-objdump"] --> CTL
    GH["Ghidra<br/>optional third opinion"] -.-> CTL

    style SP fill:#b42318,color:#fff
    style CLI fill:#0969da,color:#fff
    style CTL fill:#00ADD8,color:#fff
    style MT fill:#000,color:#fff
```

| crate / tool | language | what it does |
|---|---|---|
| `sleigh-mini` | Rust | parses the SLEIGH subset a disassembler needs: tokens, fields, `attach variables`, context, patterns, subtables, disassembly actions |
| `pi32v2-isa` | Rust | `build.rs` turns the IR into decode tables, a bucket index, and one render arm per form, each carrying its SLEIGH source line |
| `pi32v2-dis` | Rust | the decoder: group dispatch, bucketed candidate match (NEON), subtable guards, if/else block framing, the exhaustive sweep |
| `pi32d` | Rust | the CLI: listing, `--xcheck`, `--stats`, `--sync`, `--bench`, `--sweep` |
| `pi32v2ctl` | Go, **zero third-party dependencies** | installs the compiler, runs the cross-check, the fuzzer and the sweep |
| `metal/sweep.metal` | Metal | the sweep on the GPU, cross-checked against the Rust one |

### Apple-specific optimisation, and where it is honestly worth it

NEON is used where the work is actually vector-shaped, and **not** where it only looks it:

- **candidate matching** — a bucket's halfword-0 masks and values are stored contiguously, so `vld1q_u16` loads eight forms' worth, one AND-and-compare tests all eight, and `vshrn_n_u16` collapses the result to a lane map scanned with `trailing_zeros`. Going through `FORMS[id]` instead would make every candidate a dependent load.
- **hex formatting** — `vqtbl1q_u8` as a nibble lookup table, `vst2q_u8` to interleave digits.
- **a length prefilter that was removed.** A table mapping each halfword's high byte to an instruction length looked like a free 3× on bulk scanning. It is unsound: "every candidate form agrees on a width" ignores that an encoding matching *no* form is 2 bytes. A test caught it (`0xe020`: hint 4, actual 2). The sound version covers 54 of 256 high bytes instead of 220, which is not worth a fast path, so there isn't one. The table and both constants are still published, with a test pinning 54/221 so the unsound rule cannot creep back.

Measured on an M4, decoding real compiler output:

| | |
|---|---|
| decode | **9.0 ns/instruction**, 289 MB/s |
| decode + render text | **24.7 ns/instruction**, 106 MB/s |

## What `verify` proves

It compiles a C file for pi32v2, strips `.text` to raw bytes, and hands **the same bytes** to two independently-derived decoders: the vendor's own `llvm-objdump`, and `pi32d`.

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

### What is compared, and what deliberately isn't

| | |
|---|---|
| ✅ **Instruction boundaries** | Every address, and the exact byte span each tool claims. A disagreement desynchronises the whole listing after it — the failure that silently corrupts everything downstream. |
| ✅ **Operand decode** | Registers, immediates, offsets, branch targets. |
| ❌ **Mnemonic spelling** | The two use different syntax *by design* — LLVM is assignment-style (`r0 = r1 + r0`), the SLEIGH spec is mnemonic-style (`add r0, r1, r0`). Normalising one into the other would encode one tool's opinion of the other and turn the cross-check into a tautology. |

Instruction widths run **2, 4 and 6 bytes in the same listing**, which is why boundary agreement is the property worth testing. A tool that guesses a width wrong doesn't produce one bad line; it produces a plausible and entirely fictional listing from that point on.

### Four kinds of difference, kept apart

A difference from `llvm-objdump` is not automatically a bug here. There are four cases, and conflating them would make the verdict worthless:

| | what it means | whose problem |
|---|---|---|
| **decoder disagreement** | both decoders claim to know the encoding and disagree | **mine.** Currently zero. |
| **specification coverage gap** | the SLEIGH spec has no form at all, so Ghidra does not decode it, but the vendor's compiler emits it | upstream — 6,249 distinct opcodes as `gaps` samples it, 6,251 under `derive`'s wider search. `pi32d` has a [derived form](#the-derived-extension-layer) for all but 16 of them, covering all but 48 of the 120,222 encodings the probe set reaches; `--pure-sleigh` reproduces Ghidra's silence exactly |
| **specification over-match** | the spec claims a *shorter* instruction than the vendor does | upstream — 2,000 distinct opcodes, 11,003 encodings |
| **specification wrong value** | the spec has a form and decodes the operand to the wrong constant | upstream — `packedimm12`, two of its four replication selectors |

All four are measured against the pinned upstream commit. [An open upstream pull request](#findings-for-upstream) already closes most of the coverage gap, which is the first thing to know before reading those figures as outstanding work.

The over-match case is the delicate one, because a registry of "differences that are not my fault" is exactly how a real bug gets reclassified as somebody else's problem. So an entry requires that **Ghidra** — a separate implementation of the same specification — produces byte-identical output to `pi32d`, with a reproducer committed under [`tests/corpus/`](tests/corpus/). The registry is never consulted when comparing `pi32d` against Ghidra, and tests cover every case it must refuse.

And the premise of that comparison is checked, not assumed: `pi32v2ctl doctor` hashes the installed Ghidra module's specification sources against the ones `pi32d`'s tables were generated from, and `verify -with-ghidra` refuses to run if they differ.

## Differential fuzzing

`pi32v2ctl fuzz` generates random C programs, compiles them with the vendor's `clang` at random optimisation levels, and compares `pi32d` against `llvm-objdump` on the result.

This found **three real decoder bugs** the 36-instruction sample could never reach:

1. **Subtable-contributed halfwords were invisible to length resolution.** `call jaddr23` decoded as 2 bytes instead of 4; `call jaddr32` as 4 instead of 6.
2. **A form's own constraints are not always enough to reject an encoding.** `or [eregA+offset], #packedimm12` constrains halfword 1 only *through* the `packedimm12` subtable, which has no production for every bit pattern. Forms now carry guards: the disjunction of the invoked subtable's productions.
3. **`verify -bin` never worked**, because it passed `-b binary` to `llvm-objdump` — a GNU objdump flag this LLVM does not have.

Current state. The largest single campaign:

```
programs compiled+compared  3000
instructions compared       148464
distinct mnemonics seen     63
instruction widths          2-byte:105004  4-byte:36105  6-byte:7355
decoder disagreements       0
spec coverage gaps          1319 encodings, 58 distinct opcodes  (upstream)
spec over-matches           54 encodings, 1 distinct, verified   (upstream)
```

Those gap figures are what *fuzzing reached*, not what exists: the exhaustive
measurement puts the real number at 6,249 opcodes. Keeping the campaign's own
numbers here rather than back-filling them is the point — it is the clearest
available statement of how far a 3000-program fuzz campaign sees into a
2³²-encoding space. See [docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md). A
`pi32d` built with the derived extension layer reports 16 of them as gaps,
down from 6,249.

Across three independent seeds: **302,848 instructions compared, zero decoder
disagreements.** Every residual difference is attributed upstream with
evidence, not waved away.

## The exhaustive sweep

Fuzzing only reaches encodings a C compiler happens to emit. `pi32v2ctl sweep` asks a self-contained question instead: for **every** encoding, which forms match, and do they agree on the instruction's width?

This is exhaustive rather than a sample, and for a specific reason: **no form in the specification constrains halfword 2.** In all 31 six-byte forms it is pure immediate data. So the 2³² combinations of the first two halfwords are the ISA's entire decision space. A test asserts that, because it is what the completeness claim rests on.

```
  encodings       4294967296

    not an instruction     1123971072   26.17%
    forced 2-byte          2962620416   68.98%
    forced 4-byte           205075968    4.77%
    forced 6-byte             1333760    0.03%
    decided by tiebreak       1966080    0.05%
    UNDETERMINED                    0    0.00%
```

Those middle categories matter and are easy to blur together:

- **forced** — the matching forms agree. The bits alone decide how far to advance.
- **decided by tiebreak** — widths differ, but SLEIGH's rule (the most constrained pattern wins) settles it. Determined, but *by the rule rather than by the bits* — so a decoder implementing that rule differently diverges exactly here. These are the encodings worth three-way checking.
- **undetermined** — widths differ *and* the most constrained forms disagree with each other. Nothing in the specification decides it; the answer falls out of table order. **There are none**, which is a genuinely reassuring thing to know about a reverse-engineered ISA.

### GPU, with the result checked rather than asserted

The Metal kernel is a second implementation of the matching rules — different language, different hardware, its own copy of the tables, serialised from the real generated ones so they cannot drift. `pi32v2ctl sweep` runs both over the same range and **fails on any differing counter**. All counters agree.

| | time | rate |
|---|---|---|
| CPU, 10 threads + NEON | 1.75 s | 2,456 M encodings/s |
| GPU, Apple M4 | **0.49 s** | **8,730 M encodings/s** |

The first kernel ran no faster than the CPU. That was a kernel problem, not a fact about GPUs: 65,536 work items does not fill the machine, and the halfword-0 early-out made lanes within a SIMD group diverge while executing in lockstep. Splitting halfword 1 across the grid got 1.75 s → 1.26 s; accumulating form reachability per thread instead of testing a shared bitmap on every one of 3.2 billion matches got it to 0.49 s.

Metal is kept out of the Rust build — `clang` compiles the driver on demand — so `cargo build` still needs no Apple frameworks and no extra crates. A machine with no Metal device falls back to the CPU sweep.

## Findings for upstream

Things this work turned up in the SLEIGH specification. All are upstream observations, not bugs in this repository; `pi32d` reproduces the specification faithfully in each case, which is the point. **All five have been filed**, each with a reproducer and a measurement; the full write-ups, suggested patches and the evidence behind them are in [docs/UPSTREAM-FINDINGS.md](docs/UPSTREAM-FINDINGS.md).

| finding | filed as |
|---|---|
| `packedimm12` selectors, and `notpackedimm12`'s double complement | [PR #3](https://github.com/quarkslab/ghidra-jieli/pull/3), with the fix |
| the `0xff__` width over-match | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799) |
| double-word load/store displacements | fields identified; already fixed in PR #1, so the remaining ten unspecified renderings went to [issue #5](https://github.com/quarkslab/ghidra-jieli/issues/5) |
| the coverage gap | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799), not a new issue — PR #1 closes 94% of it |
| the unreachable parallel form | [issue #4](https://github.com/quarkslab/ghidra-jieli/issues/4) |

> [!IMPORTANT]
> **Measured against the open pull request, not only against `main`.** [PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1) is open and unmerged, and it more than doubles the form count — 326 to 838. Filing anything against `main` without saying so would be reporting work somebody has already done. Its branch was extracted into the same IR, `pi32d` rebuilt from it, and the same probe set re-run: agreement 88.10% → **91.74%**, coverage gap 6,249 → **357** opcodes, while width disagreements go 16 → **28** and the spec-decodes-vendor-rejects count rises. Of the five findings, one is untouched by it, one half-fixed, one already fixed, one 94% closed, and one partly fixed and partly worsened.

| finding | detail |
|---|---|
| **1 unreachable form** | `sub regAl, regBl, regCxl is group=6` (`pi32v2_ins_para_arithops.sinc:11`) — the spec's only parallel arithmetic form. Nothing can select it: `parainst` assigns `group=0` for prefix 6 and never 6. The whole file is that one form. |
| **1 over-match** | halfword `0xff0c` matches `or [eregA+offset], #packedimm12` as 4 bytes, where the vendor reads a 6-byte signed compare-and-branch. Reaches every immediate that form accepts. Verified against Ghidra on 9 encodings. |
| **6,249 opcodes with no usable form** | instructions the vendor's own disassembler decodes that the specification has no form for at all — `r2 = [r0++=r10]`, `r0 = [sp+128]`, `[r0+4] += 1`, and thousands more. Measured over the whole opcode space by `pi32v2ctl gaps`, not sampled: differential fuzzing had put this at 58, which was only ever however many it happened to reach. `pi32d` now decodes all but 16 of them; see [the derived extension layer](#the-derived-extension-layer) and [docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md). |
| **double-word displacements are 256× too large** | `ldw edregA, [eregB + imm24]` (`pi32v2_ins_loadstore.sinc:109`) places the halfword-0 part of the displacement 8 bits too high, so `51 ec 00 00` reads `[r0 + 0x10000]` where the vendor reads `d[r0+256]` — it points the reader 64 KB away from the real access. The term is wrong three ways at once: eight bits too high, unsigned where the hardware is signed, and one bit too wide, since hw0 bit 3 is an addressing-mode selector rather than displacement. PR #1 independently arrives at the correct expression; what remains missing in `main` *and* in PR #1 is ten of the block's fourteen renderings. |
| **`packedimm12` decodes two selectors wrong** | the specification's twelve-bit expanded immediate is ARM's `ThumbExpandImm`, and it mislabels one case. Selector 1 carries the value that belongs to selector 2, and selector 2 has no production at all — so an encoding with selector 1 disassembles to the wrong constant, and one with selector 2 does not disassemble. Measured at halfword 0 `0xef80` with the byte `0xAB`, the hardware gives `0xAB`, `0xAB00AB`, `0xAB00AB00`, `0xABABABAB`; the specification gives `0xAB`, `0xAB00AB00`, nothing, `0xABABABAB`. `notpackedimm12` repeats both mistakes, and separately complements twice — once in the disassembly action and again in the p-code — for five of its six productions, so its listing and its semantics disagree. |
| **16 opcodes read at the wrong length** | the serious kind. In the `0xff__` conditional-branch block the specification reads a 6-byte branch as a 4-byte `or [reg+off], #imm`, which shifts every byte after it rather than mangling one line. `gaps -deep` shows all 16 disagree with the vendor for **every one** of the 65536 halfword-1 values — 1,048,576 encodings, zero agreement. Real Ghidra reproduces the same wrong reading, which is what makes it upstream. |

## The derived extension layer

The specification cannot decode 6,249 of the opcodes the vendor's own
assembler accepts. `pi32v2ctl derive` reconstructs forms for them by
interrogating that assembler, and `pi32d` decodes with them by default.

It works by probing: flip one encoding bit, see which rendered operand moved
and by how much, and that is the bit's weight in that operand's field. Fields
are recorded as a map from bit to weight rather than a `lo..hi` range, because
nothing guarantees the hardware lays an operand out contiguously and pi32v2
demonstrably does not — the rotate count in `r_r <>= n` is six bits split
across halfword 1 bits 0..3 and 8..9.

Single-bit probing describes each bit *in isolation*, which is a complete
description of a form only if the bits are independent. They are not always,
so **nothing is accepted on the strength of the derivation**: each form must
reproduce the oracle's exact output on random encodings it was *not* derived
from, with many bits set at once. A form that fails is absent rather than
guessed. Four operand models survive that gate, and the three non-linear ones
had to be found the hard way:

- **expanded immediates** — a byte and four bits saying where to put it, which
  is where the `packedimm12` defect above came from;
- **count fields** — a shift or rotate amount holding 1..2^w and spelling 2^w
  as zero, invisible to single-bit probing because the base has the field at
  zero and zero is the special value;
- **register lists** — a 16-bit bitmap printed as `{r15, r13, r5-r0}`, one bit
  per register, descending, with runs of three or more collapsed into a range.
  This one fails differently from the others: it derives and verifies perfectly
  well as a linear field with the bitmap halfword pinned as opcode bits. It is
  simply one form per bitmap, and there are 65,536 of those. Modelling the
  spelling instead of the value turns that into one form per instruction.

Result: 3,671 forms. Over the whole opcode space against six halfword-1
fillers, agreement with the vendor goes from **88.10% to 97.17%** and the
coverage gap from 35,703 probes across 6,249 opcodes to **48 across 16**. The
stricter claim, and the one worth quoting: over those same 393,216 probes, no
derived form renders an encoding differently from the vendor.

Getting there took two things beyond a wider operand model. Derivation is
**iterated**: one pass yields at most one form per (rendering, cube) and
narrows it onto whichever filler it started from, so a rendering reachable from
two disjoint values of a selector field — the vendor prints `??` for six
unnamed condition codes in two separate groups — only gets a form for the
first. Later passes re-derive from the probes the accepted forms miss. And
verification **drives every field to its extremes** as well as sampling
randomly, because random draws are poor at reaching a field's zero and that is
where the non-linear models live: a five-bit count is zero in one encoding of
32, so 64 random samples miss it often enough that one rotate form was accepted
rendering `0` where the vendor says `32`.

The two coverage figures `derive` prints are not interchangeable, and
[docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md#two-denominators-and-why-one-of-them-flatters)
spells out which to trust. Every opcode having *a* form is weaker than every
encoding decoding, and for a while the first read 100% while 127 opcodes still
had gaps.

What remains is one family, `0xea10`–`0xea1f`, and it is out of reach rather
than merely unfinished: three instructions share that cube, and the one that
separates two of them is whether a five-bit block count is *non-zero*. A form
is a mask and a value over bits; "anything but zero" is not a hypercube. See
[the one cube that cannot be split](docs/SPEC-COVERAGE.md#the-one-cube-that-cannot-be-split).

`derive` searches a wider set of halfword-1 fillers than `gaps` measures with,
for a reason worth knowing if you extend it: group-7 blocks put their
addressing-mode selectors in halfword 1's low nibble, and a filler like `0xffff`
reaches mode 3 only with every other bit set too. Where the hardware rejects
that combination the opcode never becomes a candidate and a perfectly derivable
form is never attempted. That hid the whole double-word register-offset store
until the search swept the nibble.

### Provenance is not a footnote here

These forms are *not* the specification, and a listing made with them is not a
faithful rendering of it. So they live in a separate table, they are consulted
only after every specification form has been rejected, and
`extensions_never_change_a_specification_decode` checks that over all 65536
halfword-0 values against four fillers: wherever the specification has an
answer, the two decoders must produce an identical `Insn`. A companion test
requires the extensions to fire somewhere, so the first cannot pass by the
table being empty.

- `pi32d --pure-sleigh` decodes with the specification alone. Use it whenever
  the output has to match Ghidra.
- `pi32d --xcheck` is always pure, flag or no flag.
- `pi32v2ctl gaps` measures the specification by default; `-pure=false`
  measures `pi32d` as shipped.
- Every form in
  [`crates/pi32v2-isa/extensions/derived.ext`](crates/pi32v2-isa/extensions/derived.ext)
  carries the encoding it was derived from, what the oracle said about that
  encoding, and how many random encodings its rendering was checked against.

## Supported hosts

| Host | Compiler | `pi32d` | NEON | Metal sweep | Verified |
|---|---|---|---|---|---|
| macOS arm64 (Apple Silicon) | ✅ native | ✅ | ✅ | ✅ | ✅ **yes, and in CI** |
| macOS x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | not tested |
| Linux x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | ✅ **scalar paths in CI** |
| Linux arm64 | ✅ upstream asset | ✅ | ✅ | ❌ | not tested |
| Windows x64 | ✅ upstream asset | ✅ scalar | ❌ | ❌ | not tested |

Apple Silicon is the target and the only fully-exercised row. CI also builds and tests on Linux x64 specifically to exercise the **scalar fallbacks**, which are otherwise never the primary path — each job asserts it got the code path it was added for, so neither can silently become a copy of the other. Rows marked "not tested" mean *I* haven't run them, not that they're known broken.

## Supply chain

This installs a **compiler**, which will run with your privileges over every file you build. So:

- the release is **pinned** (`LLVM_REL`, default `pi32v2-23.1.7-3`);
- its **SHA-256 is verified against upstream's `SHA256SUMS` before extraction**, and a mismatch aborts;
- if `SHA256SUMS` is absent, setup **refuses to extract** rather than proceeding unverified;
- nothing third-party is vendored — you fetch it from its author;
- `pi32v2ctl` has **zero third-party Go dependencies**, and the Rust workspace has no runtime dependencies at all (`serde_json` is build-time only, for reading the committed IR);
- the SLEIGH specification is pinned by commit **and** by per-file SHA-256, both recorded in the generated tables and printable with `pi32d --sources`.

## Layout

```
crates/sleigh-mini/           SLEIGH-subset parser → IR
crates/pi32v2-isa/            build.rs codegen; committed IR under isa/
crates/pi32v2-isa/extensions/ derived.ext — forms the specification lacks,
                              reconstructed and verified, with the evidence
crates/pi32v2-dis/            decoder, NEON paths, block framing, sweep
crates/pi32v2-cli/            pi32d
go/cmd/pi32v2ctl/             setup · doctor · verify · fuzz · sweep · bench
                              · gaps · derive · disasm · members · cat
go/internal/derive/           form derivation, and the gate that makes it
                              trustworthy: verify before believing
go/internal/jlfs/             the JieLi container: flash header, member
                              entries, and the undocumented block-LZ4 codec a
                              compressed member is stored in
go/internal/oracle/           llvm-mc as a bulk oracle, with the stream
                              realignment checked rather than assumed
go/internal/xcheck/           comparison, and the spec-defect registry
go/internal/toolchain/        pinned fetch + checksum verification
metal/sweep.metal             the GPU sweep kernel
metal/sweep.m                 its driver (Objective-C, built on demand)
ghidra/DumpAsm.java           the only Java left: the optional third opinion
tests/corpus/                 committed reproducers, with a README each
samples/instruction-variety.c arithmetic, shifts, compares, branches,
                              loads/stores, 64-bit multiply, lockset/lockclr
docs/img/                     the encoding diagram, light and dark
docs/GOTCHAS.md               the things that cost an afternoon
docs/SPEC-COVERAGE.md         how complete the specification is, measured
docs/ISA-COMPARISON.md        pi32v2 beside Thumb-2, Blackfin, MSP430, RISC-V
                              and x86-64, with provenance for every claim
docs/UPSTREAM-FINDINGS.md     the five findings as filed upstream, with
                              reproducers, patches and the PR #1 comparison
ROADMAP.md                    the analysis this rewrite came from
NOTICE.md                     upstream attribution and licences
```

### Why there is still one Java file

`ghidra/DumpAsm.java` dumps Ghidra's decode in a diffable form. It is on the **optional** third-opinion path, and Ghidra is Java regardless. The point was never to purge Java from the planet; it was to get it off the path anyone has to walk to disassemble a firmware image. It is off that path — and the third opinion is load-bearing for telling a bug here from a bug upstream, so removing it would cost real evidence.

## Testing

```sh
cargo test --release            # 130 tests
(cd go && go test ./...)        # 133 tests
./pi32v2ctl verify              # 36/36 against the vendor's own decoder
./pi32v2ctl fuzz -n 500         # differential fuzz
./pi32v2ctl sweep               # 4.29G encodings, GPU against CPU
./pi32v2ctl gaps                # the specification against llvm-mc
./pi32v2ctl derive -n           # re-derive the extension forms, write nothing
```

Tests worth knowing about, because they encode things that were wrong at some point:

- `the_sound_table_is_much_smaller_than_the_unsound_one` — pins 54/221 so the unsound length prefilter cannot return.
- `nothing_in_the_spec_constrains_halfword_two` — if upstream adds such a form, the sweep stops being exhaustive and this fails loudly.
- `decode_picks_a_length_the_classifier_saw` — the sweep's classifier must predict the real decoder's width on every encoding, tiebreaks included.
- `neon_and_scalar_matchers_agree_over_every_bucket` — all 65,536 halfwords.
- `TestSpecDefectsAreNotAppliedAgainstGhidra` — the defect registry must never excuse a `pi32d`-versus-Ghidra difference.
- `extensions_never_change_a_specification_decode` — all 65,536 halfword-0 values against four fillers: wherever the specification has an answer, adding the derived forms must not change it. Its companion requires them to fire *somewhere*, so it cannot pass by the table being empty.
- `TestAWrongExpandedImmediateIsStillRejected` and `TestAWrongCountFieldIsStillRejected` — synthetic instruction sets that are non-linear in a way no rule here describes, including one that follows the specification's own mistaken `packedimm12` selector. The derivation must reject them, or its verification gate is decorative.
- `TestTheTwoStatementsOfTheRuleAgree` — the expanded immediate stated twice, once as arithmetic and once as a table of bit positions, checked against each other over all 65,536 halfwords. The Rust twin is pinned to the same measured values, so the two implementations cannot drift apart.
- `TestUnreachedSlotBoundaryIsAnError` — `llvm-mc` reads its whole input as one byte stream, so a probe harness that assumes one line is one probe misattributes every verdict after the first rejection. The oracle replays the stream and fails loudly instead.
- `TestParseEntryRequiresHeaderCRC` and its neighbours in `go/internal/jlfs` — 32 zero bytes pass a CRC check, because CRC-16 of thirty zeros is zero. A zeroed region of flash therefore walks as an unbroken run of nameless members: fictional findings, every check satisfied. The degenerate case is rejected explicitly, and the base of the member list is chosen by which candidate accounts for more entries rather than by which parses first — taking the first is wrong in a way that looks right, since base `0x20` lands on the *second* entry of a list that starts at 0.
- `TestDecompressRefusesShortResult` and `TestLooksCompressed` — a decode that does not reach exactly the size its header states must be an error, never a short buffer returned as success, since a short buffer is precisely how a missed decode becomes a confident wrong finding. And detection is structural, because `uart_update.bin` stores 17,827 bytes and decodes to 17,676: a codec that can expand its input cannot be recognised by its output being smaller.

## Gotchas

Full list in [docs/GOTCHAS.md](docs/GOTCHAS.md). The ones that cost the most time:

- **`git rev-parse HEAD` in a directory that is not a checkout walks up** and cheerfully reports an enclosing repository's commit. This made an unverified Ghidra module look verified; the check now hashes file contents.
- **`llvm-objdump` has no `-b binary`** — that is GNU objdump. Raw blobs have to become object files first.
- **Ghidra rejects paths with a dot-prefixed element** and resolves script bundles through a real path, so `/tmp` on macOS fails with what reads like a Java compile error.
- **A raw-binary import isn't disassembled** — the analyzer marks nothing as code.
- **Reassembling at address 0 hides every call target** — right for a boundary comparison, useless for reading firmware. `pi32v2ctl disasm` places the window at its real load address instead.
- **A compressed member answers a string search with silence** indistinguishable from the symbol being absent. `pi32v2ctl members` says which members are compressed and `cat` decodes them.
- **32 zero bytes are a valid JLFS entry** — CRC-16 of thirty zeros is zero, so a zeroed region of flash walks as a run of members that do not exist, with nothing failing.

## Contributing

Useful things:

- run `./pi32v2ctl verify -bin <your firmware .text>` on **your own** pi32v2 firmware and open an issue if the decoders disagree — that is a finding for upstream or for this repo, and the output says which;
- the untested host rows above;
- more instruction variety in `samples/`, or new generators in the fuzzer;
- the coverage gaps and the unreachable form, upstream in `ghidra-jieli`.

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Blue Oak Model License 1.0.0](LICENSE.md) — permissive, plain-language, with an explicit patent grant. Applies to **this repository's** code and documentation. The compiler it installs and the specification its tables are generated from carry their own licences; see [NOTICE.md](NOTICE.md).

> [!NOTE]
> GitHub's sidebar will not show a licence for this repository. Its detector only knows a fixed list (MIT, Apache-2.0, GPL, …) and `BlueOak-1.0.0` is not on it, so the field reads empty even though [LICENSE.md](LICENSE.md) is the verbatim canonical text from [blueoakcouncil.org](https://blueoakcouncil.org/license/1.0.0). Every file also carries an `SPDX-License-Identifier: BlueOak-1.0.0` header, which is what automated tooling should read.
