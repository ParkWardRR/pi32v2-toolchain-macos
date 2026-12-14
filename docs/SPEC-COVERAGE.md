<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->
# How much of the pi32v2 instruction set does the specification cover?

The SLEIGH specification this repository generates its decoder from is the
only public description of the pi32v2 instruction set. This document records
how complete it is, measured rather than estimated, and says exactly what the
measurement does and does not cover.

Short answer: of 393,216 encodings probed across the whole opcode space,
**88.1% get the same verdict from the specification and from the vendor's own
disassembler, and 11.9% do not.** Grouped by instruction form, the
specification is missing 1,742 distinct instructions, over-accepts 206, and
disagrees about the *length* of 4 — which is the one that matters most.

Reproduce it with:

```sh
pi32v2ctl gaps                       # the whole opcode space
pi32v2ctl gaps -deep 0xff04          # one opcode, all 65536 halfword-1 values
pi32v2ctl gaps -hw0 0xff00:0xff40 -fill 0 -dump    # read a family by eye
```

## Why this is a different question from the cross-check

`pi32v2ctl verify` compiles C and compares the resulting listing against
llvm-objdump. That measures *correctness* on code a compiler emits, and it is
the right measure for "can I trust a listing of this firmware". It passes
36/36.

But a compiler emits a few hundred distinct opcodes, and the specification has
to cover 65,536. `pi32v2ctl fuzz` widens the sample — 302,848 instructions
across randomly generated programs, zero decoder disagreements — and in doing
so stumbled over 58 opcodes the specification had no form for. That number was
never a measurement. It was however many the fuzzer happened to reach, and it
could not distinguish "58 gaps exist" from "58 gaps were in the way".

`pi32v2ctl gaps` submits the opcode space itself. Every halfword-0 value is
probed, so the gap list is complete with respect to the fillers used, and the
fillers are reported with the result so the claim stays bounded by what was
tested.

## What is measured

Each probe is one candidate encoding, classified independently at offset 0 by
both decoders. Four outcomes:

| outcome | meaning |
| --- | --- |
| `agree` | both accept and agree on the width, or both reject |
| `gap` | llvm-mc decodes it, the specification has no form — a real instruction the specification is missing |
| `over` | the specification decodes it, llvm-mc rejects it — an over-permissive form, or an encoding the vendor assembler cannot reach |
| `width` | both accept, and disagree about the instruction's length |

Both decoders rejecting an encoding counts as agreement. Most of the opcode
space is not instructions, and counting mutual rejection as a finding would
bury the real ones.

**`width` is the serious outcome.** A wrong mnemonic mangles one line. A wrong
*length* shifts the decoder's idea of where the next instruction starts, so
every byte after it may be read at the wrong offset. One such opcode can turn
the rest of a listing into fiction.

## Results

Over all 65,536 halfword-0 values against six halfword-1 fillers
(`0x0000 0xffff 0x5555 0xaaaa 0x0001 0x8000`) — 393,216 probes, 4.3 seconds:

| outcome | probes | share | opcodes |
| --- | ---: | ---: | ---: |
| agree | 346,414 | 88.10% | — |
| width disagree | 96 | 0.02% | 16 |
| spec gap | 35,871 | 9.12% | 6,277 |
| spec over-match | 10,835 | 2.76% | 1,972 |

That is the specification measured on its own, which is what this document is
about and what `pi32v2ctl gaps` reports by default. `pi32d` as shipped also
carries 3,918 derived forms for the gap, and `gaps -pure=false` measures that
instead:

| outcome | probes | share | opcodes |
| --- | ---: | ---: | ---: |
| agree | 382,069 | 97.17% | — |
| width disagree | 96 | 0.02% | 16 |
| gap | **48** | 0.01% | **16** |
| over-match | 11,003 | 2.80% | 2,000 |

The coverage gap is down from 6,277 opcodes to 16, all of them one family —
see [the one cube that cannot be split](#the-one-cube-that-cannot-be-split).

The width disagreements are untouched by that, and necessarily so: there the
specification *has* a form and decodes, just at the wrong length, so a derived
form is never reached. Only the gap was ever a gap. See
[the derived extension layer](../README.md#the-derived-extension-layer).

The over-match count does move, by 168 probes across 28 opcodes, and those 28
are worth naming. They are the parallel-prefixed twins of the register-list
rows in [finding 11](UPSTREAM-FINDINGS.md): `0xc444`–`0xc44f`,
`0xc450`–`0xc453` and `0xc464`–`0xc46f`. SLEIGH's `parainst` table remaps
prefix 6 to group 0, so `pop {…}` and `push {…}` are reachable with the
parallel prefix as far as the specification is concerned; the vendor assembler
rejects every one of them. The specification alone does not reach them because
its own counter guard stops first — it is the shipped decoder's widened-guard
pass (the one that recovers the 28 *unprefixed* encodings the specification
cannot decode) that follows the remap through. The trade is deliberate: 28
encodings `clang` emits in every prologue, against 28 the assembler will never
emit at all.

A stricter check than the gap count, and the one worth quoting: over the same
393,216 probes, **no derived form renders an encoding differently from the
vendor**. `gaps -pure=false -values` reports 10,016 operand-value differences,
every one of them against a *specification* form — Ghidra's syntax rather than
the vendor's, or [finding 3](UPSTREAM-FINDINGS.md)'s wrong displacement — and
none against a derived one.

### Two denominators, and why one of them flatters

`derive` reports two coverage figures and they are not interchangeable:

```
verified           3954 forms, covering 6758 of 6774 opcodes (99.8%)
                         and 386200 of 386662 probes (99.9%), in 5 pass(es)
```

The first counts *halfword-0 values*: an opcode is covered once some derived
form matches it for some halfword 1. The second counts *probes*, each a
specific (halfword 0, filler) pair the oracle decodes. An opcode whose
addressing modes live in halfword 1 is a dozen renderings, not one, and
covering any of them satisfies the first measure while the rest still miss.

The opcode figure cannot see that difference, and for a while it read
**100.0%** while 127 opcodes still had gap probes, because a form
narrowed during derivation covers its opcode without covering every encoding of
it. That is why both are printed, and why the probe figure is the one to quote.

For a claim about a single block, `gaps -deep 0x<hw0>` sweeps all 65,536
halfword-1 values for one opcode — exhaustive rather than sampled, and the only
measurement here that settles a block completely. The double-word load/store
block and the vector-compare block are both clean under it:

| opcode | gap probes, of 65,536 |
| --- | ---: |
| `0xec58` | 0 |
| `0xec59` | 0 |
| `0xec5c` | 0 |
| `0xec5e` | 0 |
| `0xe538` | 0 |
| `0xeb10` | 0 |
| `0xe8d1` | 0 |

The last three are families that needed new machinery. `0xe538` is a vector
compare whose condition field prints `??` for two disjoint groups of values;
`0xeb10` and `0xe8d1` are register-list loads and stores, where one form
covering all 65,536 bitmaps replaces the 65,536 a per-value model would have
needed. A clean `-deep` sweep over the whole of halfword 1 is a stronger claim
for those than the sampled table above, which is why they are listed here.

The 8,192 over-match probes per opcode that remain in the `0xec5*` block are
the specification's own, from [finding 3](UPSTREAM-FINDINGS.md), and are out of
the extension layer's reach by design.

### The one cube that cannot be split

The 16 opcodes still in the gap are `0xea10`–`0xea1f`, and they are there for a
reason the cube model cannot work around rather than for want of probing.

Three instructions share that cube, selected by `imm2223` — halfword 1 bits
6..7 — and a fourth value of it the hardware rejects outright:

| `imm2223` | `0x10 0xea <hw1>` renders as |
| ---: | --- |
| 0 | `if ((r0 & r0) == 0) {` |
| 1 | `if (r0 ?? r0) {` |
| 2 | `if ((r0 & r0) != 0) {` *or* `iff (r0 != r10) {` |
| 3 | rejected: `invalid instruction encoding` |

The split inside `imm2223=2` is the problem. What chooses between the two is
whether the five-bit block count in halfword 1 bits 1..5 is zero:

```
10 ea 80 00   ifcnt = 0    if ((r0 & r0) != 0) {
10 ea 82 00   ifcnt = 1    iff (r0 != r0) {
10 ea 90 00   ifcnt = 8    iff (r0 != r0) {
10 ea be 00   ifcnt = 31   iff (r0 != r0) {
```

Which makes sense for the hardware — `iff (...) {` opens a block of `ifcnt`
instructions, and a block of none is not worth an encoding, so the encoding is
reused for a non-block compare. It is also not a hypercube. A form here is a
mask and a value over bits; "this field is anything but zero" is five cubes,
and the deriver has no way to say it. Splitting on the five bits individually
would need 2⁵ forms and exceeds `maxSplitBits` by design.

Earlier revisions did emit forms for this block, and they were wrong: random
verification sampling never drew an `ifcnt` of zero, so a form claiming the
whole cube for `iff` was accepted and would have rendered the bit-test variant
as a block opener. Verification now drives every field to its extremes as well
as sampling randomly, which catches it. The forms are absent instead, and
`--pure-sleigh`-style silence is the honest answer for these 48 probes.

Grouped by instruction form rather than by encoding — because `r0 = r1 + r0`
and `r5 = r2 + r7` are one form seen twice, not two findings:

| | distinct forms | opcode findings |
| --- | ---: | ---: |
| width disagreements | 4 | 16 |
| missing instructions | 1,750 | 10,423 |
| over-permissive forms | 206 | 1,984 |

The missing instructions by width: 4,287 opcode findings are 2-byte forms,
6,088 are 4-byte, 48 are 6-byte.

(`pi32d` as shipped reports 2,012 over-permissive findings rather than 1,984:
the extra 28 are the parallel-prefixed register lists described above, which
the specification's own counter guard keeps it from reaching.)

### The largest families of missing instructions

| opcodes | width | form |
| ---: | --- | --- |
| 512 | 2B | `r# = [r#++=r#]` and the store, halfword and byte variants (6 forms) |
| 512 | 2B | `r# = [sp+#]` / `[sp+#] = r#` |
| 96 each | 4B | `[r#+#] += #` and `[r#+#] &= #`; 64 for `[r#+#] ^= #` — read-modify-write on memory |
| 64 | 4B | `r11_r10 = r# *|*|*|* #` — multiply-accumulate into a register pair |
| 37 | 2B | the register lists — `{rX-r4} = [sp++]`, `[--sp] = {rets, r3-rX}` and the rest of [finding 11](UPSTREAM-FINDINGS.md) |
| 32 | 4B | `r1_r0 = r#,r# +|+ r#,r# (usat)` / `(ssat)` — saturating dual add |

Post-increment-indexed and stack-relative loads and stores are not exotic;
they are among the most common instructions a compiler emits. The
specification does have sp-relative forms — `lw regA, [sp+imm5]` and
friends — so these are forms whose constraints are narrower than the hardware's,
not whole instruction classes nobody noticed.

### The largest families of over-permissive forms

| opcodes | width | form |
| ---: | --- | --- |
| 256 | 2B | `rep #, r#` |
| 64 each | 2B | `lw/sw/lh.z/sh/lb.z/sb r#, [r# ++= #]` and the `--=` variants |

## The width disagreements, in full

All 16 are in the conditional-branch block at `0xff__`. Reading that block
through the checked path:

```
0xff00..0xff0f   six-byte conditional branch, 16 condition codes
0xff10..0xff1f   rejected by llvm-mc; the specification reads all 16 as `or`
0xff20..0xff2f   six-byte conditional branch again
0xff30..0xff3f   rejected; the specification reads all 16 as `or`
```

So the condition code is halfword 0 bits 0..3, and bit 4 must be clear. The
specification's branch table has productions for condition codes
`0 1 2 3 8 9 b d` and none for `4 5 6 7 a c e f`. Where it has none, a
four-byte `or [regA+offset], #imm` form from group 7 matches instead — it does
not constrain halfword 0 tightly enough to stay out of the branch block.

Eight missing condition codes across the two bit-5 variants is exactly the 16
opcodes the sweep found, which is a useful way for two independent
measurements to meet.

`-deep` characterises one opcode exhaustively, over all 65,536 halfword-1
values. All 16 come back identical, and total:

| | probes |
| --- | ---: |
| agree | **0** |
| width disagree | 61,440 |
| spec gap | 4,096 |

Zero agreement, for any halfword-1 value, on any of the 16 — 1,048,576
encodings the specification does not read correctly. llvm-mc reads them as a
six-byte conditional branch; the specification reads 93.75% of them as a
four-byte `or` and rejects the remaining 6.25%.

The operand fields, derived by flipping one bit at a time and confirmed
against two unrelated encodings:

```
rA     halfword 1 bits 12..15
imm    halfword 1 bits 0..11, sign extended
disp   halfword 2, sign extended, scaled by 2, relative to the
       instruction's own address
```

Bit 5 of halfword 0 is **not** a don't-care: `0xff0c` and `0xff2c` read the
same halfword 1 as `-1249` and `162816`. The immediate encoding for the bit-5
variant is not derived here and is deliberately not guessed at.

## These are defects in the specification, not in this repository

The obvious objection is that the extractor in `crates/sleigh-mini` reads a
subset of SLEIGH, so a "gap" might just be a construct it declined to parse.
That objection is answered by running real Ghidra, whose module is verified to
hash-match the same specification commit pi32d's tables were generated from:

```sh
pi32v2ctl setup -ghidra-module
pi32v2ctl verify -bin <probe blob> -with-ghidra
```

On a blob containing one representative encoding per distinct form, **Ghidra
and pi32d agree on all 9,395 boundaries they both decode, byte span for byte
span** — including reading `0xff04` as the same four-byte
`or [r0+0x10],#0x0`. Where pi32d emits a span Ghidra does not, pi32d is
printing `<unknown>` for a halfword neither could decode.

So the extractor is faithful, and the gaps and the width defect are upstream.

## What this does not measure

Three limits, each of which would change the numbers if lifted:

**Halfword 1 is sampled, not exhausted.** The default run probes six
halfword-1 values per opcode. A form whose validity depends on halfword-1 bits
those six do not distinguish will be misreported. `-deep` exhausts halfword 1
for a single opcode; exhausting it for all of them is 2^32 probes, roughly
five hours at the measured rate, and has not been run.

**Operands are not compared, only validity and length.** Two decoders can
agree that an encoding is a four-byte instruction and still disagree about
what it does. At least two such disagreements are known and are *not* in the
counts above:

- With a zero displacement llvm-mc prints `goto 0` where the specification
  prints `0x00000006`, so they disagree about whether a branch displacement is
  relative to the instruction or to the one after it.
- At condition codes `b` and `d` the specification says `jb`/`jbe` where
  llvm-mc says `ifs (r# < #)`/`ifs (r# <= #)` — unsigned against signed.

Comparing rendered text would find more of these, and also a great many false
positives from pure syntax differences between the two disassemblers'
conventions. That is a separate piece of work.

**llvm-mc is the oracle, and it is not the hardware.** It is the vendor's own
toolchain and the best available reference, but where it and the
specification disagree, "the vendor's disassembler says otherwise" is the
claim being made — not "silicon says otherwise". For the width disagreements
the vendor's reading is corroborated by being self-consistent across all
65,536 halfword-1 values while the specification's is not, but that is
evidence, not proof.

## A trap worth knowing about

`llvm-mc --disassemble` reads its entire input as **one continuous byte
stream**. Newlines are whitespace between hex bytes; they survive only as the
line number on a warning. Two bytes on one line and two on the next decode as
a single four-byte instruction:

```console
$ printf '0x10 0xee\n0x00 0x00\n' | llvm-mc --disassemble --show-encoding --triple=pi32v2
	ifs (r0 > r0) {        ; encoding: [0x10,0xee,0x00,0x00]
```

So "one probe per line" does not isolate probes, and the same line gets
different verdicts depending on what precedes it. Worse, a script that sends
stderr to `/dev/null` loses the two-byte skip for each rejected encoding and
silently misattributes every decode after the first rejection — which is
exactly how two separate hand-rolled attempts at mapping the `0xff__` block
produced two different and equally wrong answers before the work went through
the checked path.

`internal/oracle` handles this by placing each probe in a fixed 12-byte
zero-padded slot. A run of zeros decodes as two-byte `nop`s, so the stream
necessarily realigns on the next slot boundary. That is checked rather than
trusted: `--show-encoding` makes every decode state the bytes it consumed, so
the parser replays the whole stream from byte zero and asserts that every slot
boundary was landed on exactly. A missed boundary is a hard error, because one
would shift every later verdict.

See `docs/GOTCHAS.md` for the rest of the traps.
