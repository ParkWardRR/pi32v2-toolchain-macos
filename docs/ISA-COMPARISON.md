<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# What kind of instruction set is pi32v2?

JieLi's pi32v2 has no public documentation, so anyone meeting it for the first
time has no frame of reference. This document supplies one: where pi32v2 sits
among instruction sets you may already know, what it clearly borrows, and what
is genuinely its own.

It exists because the question keeps coming up in a useless form — "is it ARM?"
— when the useful form is "which of my instincts about ARM will transfer, and
which will mislead me?"

## How to read this document

Two very different kinds of claim appear here, and conflating them would make
the whole thing worthless:

| | where it comes from |
|---|---|
| **Anything about pi32v2** | **measured**, by this repository, against the vendor's own toolchain. Every number has a command under [Reproducing these numbers](#reproducing-these-numbers). |
| **Anything about another ISA** | its **published specification**, cited by name. Most were not independently re-verified for this document — see [What was actually verified](#what-was-actually-verified). |

That asymmetry is unavoidable: the other ISAs have reference manuals, and
pi32v2 does not. It is also the entire reason this repository exists.

## pi32v2 in one paragraph

A little-endian 32-bit RISC with sixteen general-purpose registers, variable
instruction width of 2, 4 or 6 bytes, and a substantial DSP extension —
saturating and dual arithmetic, zero-overhead loops, register pairs, parallel
issue, and post/pre-increment addressing. Its *encoding* borrows visibly from
ARM Thumb-2, to the point where one immediate format is bit-for-bit identical.
Its *assembly syntax* is assignment-style (`r0 = r1 + r0`), a convention
associated with DSP families rather than with ARM. It is not a clone of
anything I can name: the resemblances are real but partial.

## At a glance

| ISA | instruction widths | align | GPRs | conditional execution | zero-overhead loop | parallel-issue marker |
|---|---|---|---|---|---|---|
| **pi32v2** | **2 / 4 / 6 B** | 2 B | **16**, plus 16 special | **block-structured** `if (…) { … } else { … }` | yes, `rep` | yes, `\|\|` |
| ARM Thumb-2 (T32) | 2 / 4 B | 2 B | 16 (r13 = sp, r15 = pc) | `IT` blocks, up to 4 instructions | no | no |
| Analog Devices Blackfin | 2 / 4 / 8 B † | 2 B | 8 data + 6 pointer ‡ | no | yes, `LC0`/`LC1` ‡ | yes, `\|\|` ‡ |
| TI MSP430 | 2 / 4 / 6 B | 2 B | 16, of which 4 are special (PC, SP, SR, CG) | no | no | no |
| SuperH SH-2 | 2 B fixed | 2 B | 16 | no | no | no |
| RISC-V RV32IMC | 2 / 4 B ‡ | 2 B | 32 ‡ | no | no | no |
| AArch64 | 4 B fixed | 4 B | 31 | no (dropped from A32) | no | no |
| x86-64 | 1–15 B | 1 B | 16 | no (`CMOV` only) | `REP` prefix, string ops only | no |

‡ verified during this work against a primary source.  † verification was
attempted and could not be completed.  Unmarked entries for ISAs other than
pi32v2 come from the cited reference manuals and were **not** re-verified here;
every pi32v2 entry is measured. See [What was actually verified](#what-was-actually-verified).

Two other mixed-width embedded ISAs are worth knowing about as comparisons even
though they are not tabulated here: **ARCompact/ARCv2** and **Xtensa**, both of
which mix a compact and a full instruction width and both of which have
zero-overhead loops. Xtensa's optional 16-bit "code density" forms are
documented in the GNU assembler manual; its base width was not verified here.

### The width ladder is the first thing to notice

pi32v2's 2/4/6-byte ladder is **not** the ARM one. Thumb-2 stops at 4 bytes.
The ISA in this table with the identical ladder is **MSP430**, a 16-bit
microcontroller with nothing else in common. The ladder follows from a decision
both made — instructions are a whole number of 16-bit halfwords, up to three —
rather than from shared ancestry.

For pi32v2 the third halfword is special: **no form in the specification
constrains it.** It is immediate data in every six-byte instruction, which is
what makes an exhaustive sweep of the first two halfwords cover the whole
decision space. See the [encoding diagram](../README.md#the-instruction-set-at-a-glance).

## Density: what the ladder actually buys

Measured over **148,464 instructions** of real compiler output — the largest
differential-fuzz campaign in this repository, 3000 generated C programs at
random optimisation levels:

| width | count | share |
|---|---:|---:|
| 2 bytes | 105,004 | 70.73% |
| 4 bytes | 36,105 | 24.32% |
| 6 bytes | 7,355 | 4.95% |

**Mean instruction length: 2.685 bytes.**

That is the number to compare against other compact ISAs, and it is a genuinely
good result — better than any fixed-width 32-bit ISA can achieve by definition,
because seven instructions in ten fit in a halfword. It is a *measured dynamic*
figure from compiled code, not a count of encodings, so it reflects what the
vendor's compiler actually selects.

### How much of the opcode space is used

Of the 65,536 possible values of halfword 0, taken with halfword 1 zeroed:

| | opcodes | share |
|---|---:|---:|
| the specification decodes | 48,595 | 74.15% |
| nothing decodes it | 16,880 | 25.76% |

With this repository's [derived extension layer](../README.md#the-derived-extension-layer)
added, 5,953 more decode and the hole shrinks to 10,905 — 16.64%. A fixed-width
32-bit ISA uses a far smaller fraction of its encoding space; a dense
variable-width one uses much more. pi32v2 is dense.

## The strongest family resemblance: ARM Thumb-2

### The expanded immediate is ThumbExpandImm, bit for bit

This is the one place where the resemblance is not impressionistic. It is
exact, and it was found by measurement rather than by looking for it.

pi32v2 has a twelve-bit "packed immediate": an eight-bit payload plus a
selector saying where to place it in a 32-bit word. This repository measured
what the **vendor's own assembler** produces, at halfword 0 `0xe0e0` with the
payload byte `0xAB`. Separately, ARM's equivalent — `ThumbExpandImm`, the
"modified immediate" — is implemented in LLVM, whose source documents the four
splat patterns and cites *ARM Reference Manual A6.3.2*:

| selector | ARM `ThumbExpandImm` splat (LLVM, payload `abcdefgh`) | ARM result for `0xAB` | **pi32v2, measured** |
|---|---|---|---|
| 0 | `00000000 00000000 00000000 abcdefgh` | `0x000000AB` | `0xAB` ✅ |
| 1 | `00000000 abcdefgh 00000000 abcdefgh` | `0x00AB00AB` | `0xAB00AB` ✅ |
| 2 | `abcdefgh 00000000 abcdefgh 00000000` | `0xAB00AB00` | `0xAB00AB00` ✅ |
| 3 | `abcdefgh abcdefgh abcdefgh abcdefgh` | `0xABABABAB` | `0xABABABAB` ✅ |

All four agree. The pi32v2 column is hardware behaviour as reported by the
vendor assembler; the ARM column is from
[LLVM's `ARMAddressingModes.h`](https://llvm.org/docs/doxygen/ARMAddressingModes_8h_source.html),
function `getT2SOImmValSplatVal`.

The reason this matters beyond trivia: **the SLEIGH specification gets two of
these four wrong**, and recognising the pattern is what made the defect
obvious. The specification gives selector 1 the value belonging to selector 2
and has no production for selector 2 at all. Knowing the sequence is
`ThumbExpandImm` turns "these constants look odd" into "the progression is
broken, here is the correct one". Filed upstream as
[PR #3](https://github.com/quarkslab/ghidra-jieli/pull/3); full detail in
[UPSTREAM-FINDINGS.md](UPSTREAM-FINDINGS.md#1-packedimm12-decodes-two-of-its-four-selectors-wrong).

### Other Thumb-2 conventions, less conclusively

- **A low/high register split.** pi32v2's compact forms reach only `r0`–`r7`
  (the spec's `regAl`/`regBl` fields attach exactly those eight), while wider
  forms reach all sixteen. Thumb's low/high register distinction has the same
  shape and the same motivation: three bits instead of four.
- **`tbb` and `tbh`.** pi32v2 has instructions with these exact mnemonics —
  `00 01` decodes to `tbb r0`. Thumb-2 has table-branch-byte and
  table-branch-halfword instructions of the same names and role. *(The ARM
  side here is from the ARM ARM and was not re-verified.)*
- **Conditional blocks.** pi32v2 has them; Thumb-2's `IT` is the nearest
  equivalent. But see below — they are not the same mechanism.

### Where the Thumb-2 instinct will mislead you

- **`sp` and `pc` are not general registers.** In ARM, r13 and r15 *are* the
  stack pointer and program counter, and that fact shapes a great deal of
  code. In pi32v2 they live in a separate sixteen-entry special-register file
  alongside `psr`, `icfg`, `usp`, `ssp` and four distinct return registers
  (`reti`, `rete`, `retx`, `rets`). `r0`–`r15` are sixteen ordinary registers.
- **Six-byte instructions exist.** Any decoder written on the assumption that
  nothing exceeds four bytes will desynchronise.
- **Separate user and supervisor stack pointers** (`usp`, `ssp`) imply a
  privilege model that Thumb-2's M-profile handles differently.

## The DSP half

Everything above is the compact-RISC side. pi32v2 also carries a DSP extension
that Thumb-2 has no counterpart for, and here the conventions line up with DSP
families instead:

- **Parallel issue**, written `||`. A prefix value of 6 remaps the group and
  flags the instruction parallel, and the specification attaches a delay slot
  to it. Blackfin uses the same `||` token to join operations on one line —
  confirmed in the GNU assembler manual, where it joins a general instruction
  with one or two memory references.
- **Zero-overhead loops.** pi32v2's `rep` takes a byte extent and an iteration
  count and records a block end address, so the loop needs no branch. Blackfin
  has the same facility through `LC0`/`LC1` — confirmed as "the 32-bit counter
  of the zero overhead loop executions" in the same manual. ARC and Xtensa
  also have zero-overhead loops.
- **Assignment-style assembly.** The vendor's disassembler prints
  `r0 = r1 + r0`, not `add r0, r1, r0`. Blackfin's documented syntax is the
  same style (`a0 = r3.h * r2.l || r1 = [p3++]`). This is a *rendering*
  difference, not an encoding one — and it is exactly why this repository's
  cross-check compares instruction boundaries rather than text.
- **Register pairs.** `r0_r1` through `r14_r15`, even-aligned, for 64-bit
  multiply results and double-word load/store.
- **Saturating and dual arithmetic.** `qasl`, `qasr`, `smin`, `umin`, `addldw`,
  `addsdw`, and vendor renderings such as `r1_r0 = r#,r# +|+ r#,r# (usat)` —
  a dual add with a saturation suffix.
- **Post- and pre-increment addressing.** `[r0++=r10]`, `[++r0=0x100]`.
  Pervasive in DSP code and almost absent from general-purpose RISC.

One caution on the DSP comparison: Blackfin's register file is **R0–R7 data
plus P0–P5 pointer** registers, not a flat sixteen. So while the loop, parallel
and syntax conventions line up, the register model does not, and pi32v2 is not
a Blackfin derivative in any structural sense.

## Where pi32v2 is genuinely its own thing

**Brace-delimited conditional blocks with explicit counts.** pi32v2's `if`
instruction renders with a literal opening brace — `if (r0 == #5) {` — and
pushes *then* and *else* instruction counts forward through the decoder's
context. Twenty-five forms do this. Thumb-2's `IT` is the closest relative but
differs in kind: `IT` carries a condition mask covering up to four following
instructions, and there is no else-arm. pi32v2 encodes a two-armed block with
counts, which is closer to a structured-programming construct than to
predication. It is also why this repository's decoder needs a small state
machine over the instruction stream rather than a pure per-instruction
function.

**`rep` as a byte-range loop.** Zero-overhead loops usually count iterations
over a label range. pi32v2's `rep` records a *byte extent* from the current
instruction, which means the loop body's length is part of the encoding.

**Five branch displacement widths.** 9, 12, 16, 23 and 32 bits, as separate
subtables. Most ISAs in the table above have two or three.

## The difference that is not about encoding at all

Every other ISA here has a reference manual, so "how many instructions does it
have" has an answer. For pi32v2 it does not, and the gap is large:

| | count |
|---|---:|
| instruction forms in the SLEIGH specification | 326 |
| distinct mnemonics in that specification | 98 |
| distinct mnemonics the compiler actually emitted across 3000 programs | 63 |
| opcodes the **vendor's assembler** decodes that the specification has no form for | **6,249** |

That last row is the one that matters. The best available community
specification is missing thousands of opcodes the vendor's own tools know
about, including stack-relative and post-increment loads and stores — among the
most common things a compiler emits. An open upstream pull request closes 94%
of that gap, and this repository reconstructs forms for all but 16 of the
remainder by interrogating the assembler directly.

The same asymmetry applies to *semantics*, not just to encodings. For every
other ISA here, the vendor publishes what each instruction does, and usually
ships a simulator. For pi32v2 the only machine-readable account of behaviour is
the p-code in the community SLEIGH specification — which this repository now
extracts into its IR (323 of 326 forms, 839 statements), and which carries at
least one defect that disagrees with its own disassembly, in
`notpackedimm12`.

So the honest comparison is not "pi32v2 has N instructions versus ARM's M". It
is: **for every other ISA in this document you can look the answer up, and for
this one somebody has to measure it.** That is the real difference, and the
rest of this repository is about narrowing it.

## What was actually verified

Verification for this document was attempted against primary sources and mostly
failed — vendor reference manuals are large PDFs that would not yield text, and
ARM's documentation portal returned empty pages. Rather than quietly fill the
gaps, here is exactly what stands on what:

**Machine-verified during this work:**
- ARM's four `ThumbExpandImm` splat patterns, from LLVM source, citing ARM ARM
  A6.3.2 — [`ARMAddressingModes.h`](https://llvm.org/docs/doxygen/ARMAddressingModes_8h_source.html)
- RV32I is fixed 32-bit with 32 integer registers, and the C extension adds
  16-bit instructions — [RISC-V unprivileged ISA manual](https://github.com/riscv/riscv-isa-manual/blob/riscv-isa-release-dcc31ea-2026-12-11/src/unpriv/rv32.adoc),
  pinned to release `dcc31ea` rather than `main`, which moves. "All are a fixed
  32 bits in length"; "The base ISA has IALIGN=32".
- Blackfin's `||` parallel-issue token, its `LC0`/`LC1` zero-overhead loop
  counters, its assignment-style syntax, and its R0–R7 / P0–P5 register file —
  [GNU assembler manual, Blackfin syntax](https://sourceware.org/binutils/docs/as/Blackfin-Syntax.html)
- Xtensa's optional 16-bit code-density instructions —
  [GNU assembler manual, Xtensa](https://sourceware.org/binutils/docs/as/Density-Instructions.html)

**Not re-verified here** — taken from the cited reference manuals and believed
correct, but treat as secondary: Thumb-2's 16/32-bit widths, the Thumb low/high
register split, TBB/TBH, MSP430's 1–3 word instruction length, Blackfin's
instruction widths, SH-2's fixed 16-bit width, AArch64's fixed 32-bit width and
register count, and x86-64's 15-byte maximum. Corrections welcome as issues.

**Every pi32v2 figure** in this document was measured by this repository
against the vendor toolchain at `pi32v2-23.1.7-3` and the SLEIGH specification
at `e1bd070`.

## Reproducing these numbers

```sh
./pi32v2ctl setup                      # the vendor toolchain, pinned and hash-checked
./pi32v2ctl fuzz -n 3000               # the width mix and mnemonic count
./pi32v2ctl gaps                       # the 6,249-opcode coverage gap
./pi32d --spec                         # form and table counts

# opcode-space utilisation: every halfword 0, with halfword 1 zeroed
python3 -c "
for v in range(0x10000): print('%02x%02x0000' % (v & 0xff, v >> 8))
" | ./pi32d --classify --pure-sleigh | awk -F'|' '{print $4}' | sort | uniq -c
```

Form, mnemonic and register-file counts come from the committed IR at
[`crates/pi32v2-isa/isa/pi32v2.isa.json`](../crates/pi32v2-isa/isa/pi32v2.isa.json),
so they move only when the pinned specification does.

## A closing caveat about lineage

Nothing here is a claim about how pi32v2 came to be. Shared conventions are
weak evidence of shared origin: `||` for parallel issue and assignment-style
assembly are DSP house style, and a byte-splat immediate is a good idea that
more than one designer could reach independently — though a four-case
progression matching ARM's exactly is harder to put down to chance.

The useful reading is predictive, not genealogical. If you know Thumb-2, your
instincts about compact encoding, register-field widths and immediate formats
will mostly transfer. If you know a DSP, your instincts about loops, parallel
issue and addressing modes will. Neither set will tell you where the
instruction boundaries are, which is the one thing you cannot guess and the one
thing this repository measures.
