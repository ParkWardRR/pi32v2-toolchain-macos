<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# Findings for ghidra-jieli

Defects in the [ghidra-jieli](https://github.com/quarkslab/ghidra-jieli) SLEIGH
specification at commit `e1bd0707874b77b759401555d24839ad43af1267`, with
reproducers. **Filed** — see the status table below.

| finding | filed as |
|---|---|
| 1, 1b — `packedimm12` selectors and double complement | [PR #3](https://github.com/quarkslab/ghidra-jieli/pull/3), with the fix |
| 2 — `0xff__` width over-match | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799) |
| 3 — double-word displacement | fields identified; fixed in PR #1 already, so the remaining ten unspecified renderings went to [issue #5](https://github.com/quarkslab/ghidra-jieli/issues/5) |
| 4 — coverage gap | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7669532799), not an issue — PR #1 closes 94% of it |
| 5 — unreachable parallel form | [issue #4](https://github.com/quarkslab/ghidra-jieli/issues/4) |
| 6 — PR #1's two `iff` constructors are unreachable | [comment on PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1#issuecomment-7671536475) |

Each was found by comparing the specification's decode against the vendor's own
assembler, `llvm-mc` from `pi32v2-23.1.7-3`, which is the closest thing to
ground truth that exists for an ISA with no public documentation.

All findings below concern the **pi32v2** language. The repository's `pi32` and
`q32s` languages were not examined.

## The standard an entry has to meet

A difference from the vendor's tools is not automatically an upstream defect.
This repository's rule is that an entry requires **real Ghidra** — a separate
implementation of the same specification — to produce the same wrong answer as
`pi32d`. Otherwise the bug is here, in the reimplementation, and blaming
upstream would be how a real bug gets reclassified as somebody else's problem.

`pi32v2ctl doctor` hashes the installed Ghidra module's specification sources
against the ones `pi32d`'s tables were generated from, and `verify -with-ghidra`
refuses to run if they differ, so "Ghidra agrees" below means Ghidra reading
*this* commit. Every finding here has cleared that bar.

## First: most of finding 4 is already fixed in an open pull request

[PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1), "Add and fix various
definitions", is open and unmerged. It more than doubles the form count, from
326 to 838, and it closes **94% of the coverage gap in finding 4**. Anything
filed against `main` has to say so, or it is reporting work somebody has already
done.

Measured by extracting PR #1's branch (`4ceefa9`) into the same IR, rebuilding
`pi32d` from it, and re-running the same probe set:

| | `main` `e1bd070` | PR #1 `4ceefa9` |
|---|---|---|
| agrees with the vendor | 88.10% | **91.74%** |
| coverage gap — vendor decodes, spec silent | 35,703 probes / **6,249** opcodes | 1,534 / **357** |
| spec decodes, vendor rejects | 11,003 / 2,000 | 30,795 / **5,344** |
| width disagreement | 96 / **16** | 132 / **28** |

Before trusting any of that, the PR's spec was installed into Ghidra and
`verify -with-ghidra` run against it: 36/36 agreement on a compiled program with
the module hash-check passing, so `pi32d`'s reading of PR #1 is faithful and the
numbers describe the PR rather than this project's extractor.

How each finding stands against the PR:

| finding | under PR #1 |
|---|---|
| 1, 1b — `packedimm12` | **untouched.** The PR does not modify any `packedimm12:` or `notpackedimm12:` production. |
| 2 — `0xff__` width | **partly fixed, partly worsened.** 4 of the 16 are fixed (`0xff0a`, `0xff0c`, `0xff2c`, `0xff2d` — `0c ff 00 00 00 00` now reads `jg r0,#0x0,…` at 6 bytes, confirmed in Ghidra). 12 remain, and 16 new ones appear at `0xff40`–`0xff4f`, the same shape with `xor [r#+#], #` over `if (r# ?? r#) goto`. Net 16 → 28. |
| 3 — double-word displacement | **already fixed, and the fix is right.** The PR arrives at the identical `imm11s` expression independently; with its spec compiled into Ghidra, Ghidra matches the vendor on every case including the signed boundary. What neither `main` nor the PR has is ten of the block's fourteen renderings — [issue #5](https://github.com/quarkslab/ghidra-jieli/issues/5). |
| 4 — 6,249 missing opcodes | **94% closed.** 6,249 → 357 opcodes. Of the blocks my own derived layer had to work hardest for, the PR already specifies the register lists (`lmia`, `smia`, `smdb`, `push.c`, `pop`) and the vector compares (`simd_all16v_ddd` and siblings), both confirmed against the vendor in Ghidra. |
| 5 — unreachable parallel form | **half fixed.** The PR removes the duplicate `delayslot(1)`, which is the second half of the finding. The form is still at `group=6`, so it is still unreachable. |
| 6 — `iff` constructors | not applicable: finding 6 *is* a defect in the PR, and does not exist in `main`. |

The third row of the first table deserves a caveat: "spec decodes, vendor
rejects" is much weaker evidence than the other direction. `llvm-mc` refusing an
encoding shows its tables have no entry, not that the silicon rejects it, and a
vendor assembler need not implement everything the hardware accepts. It is noted
as an observation, not claimed as a defect.

---

## 1. `packedimm12` decodes two of its four selectors wrong

**File:** `data/languages/pi32v2.slaspec`, lines 302–322
**Ghidra:** ✅ confirmed — `add r0,r0,0xab00ab00` for selector 1, and no decode
at all for selector 2
**Severity:** silent wrong constant in a very common instruction

The twelve-bit expanded immediate is ARM's `ThumbExpandImm`: a byte, and a
four-bit selector saying where to put it. The specification has the structure
right and mislabels one case.

Measured at halfword 0 `0xe0e0` (`add regA, eregA, packedimm12`) with the byte
`0xAB`:

| selector | encoding | `llvm-mc` | specification | |
|---|---|---|---|---|
| 0 | `e0 e0 ab 00` | `r0 = r0 + 0xAB` | `add r0, r0, 0xab` | ✅ |
| 1 | `e0 e0 ab 01` | `r0 = r0 + 0xAB00AB` | `add r0, r0, 0xab00ab00` | ❌ |
| 2 | `e0 e0 ab 02` | `r0 = r0 + 0xAB00AB00` | *does not decode* | ❌ |
| 3 | `e0 e0 ab 03` | `r0 = r0 + 0xABABABAB` | `add r0, r0, 0xabababab` | ✅ |

The value given for selector 1 is the one that belongs to selector 2, and
selector 2 has no production at all. The hardware's progression is
`ThumbExpandImm`'s exactly — one byte; two bytes sixteen apart; the same pair
shifted up eight; then all four — and the specification's selector-1 value
breaks that progression by duplicating selector 2's.

Current, at line 308:

```
packedimm12: res is imm1623 & imm2427=1
    [ res = (imm1623 << 24) | (imm1623 << 8); ]
    { imm:4 = res; export imm;}
```

Suggested: renumber that production to `imm2427=2`, and add the missing one:

```
packedimm12: res is imm1623 & imm2427=1
    [ res = (imm1623 << 16) | imm1623; ]
    { imm:4 = res; export imm;}

packedimm12: res is imm1623 & imm2427=2
    [ res = (imm1623 << 24) | (imm1623 << 8); ]
    { imm:4 = res; export imm;}
```

`notpackedimm12` repeats both mistakes in its corresponding productions
(line 337, and nothing for `imm2427=2`).

**`pi32d` cannot test this patch.** `packedimm12` and `notpackedimm12` are
hand-written in `crates/pi32v2-isa/src/sub.rs:44`, not generated from the IR, so
editing the `.slaspec` changes which productions exist but not what `pi32d`
renders. The patch was verified in real Ghidra instead, which does compile the
spec: `support/sleigh -a <languages-dir>` rebuilds the `.sla`, and then
`verify -bin … -with-ghidra` shows the before and after. With the patch applied
Ghidra matches the vendor 8/8 across both subtables' four selectors, against 4/8
before.

Note for whenever the fix lands upstream: `sub.rs` transcribes the *current*,
wrong behaviour on purpose, because `--pure-sleigh` has to reproduce the
specification bug and all. It must be updated in step with the pinned commit,
and `go/internal/derive/packed.go` — which already models the measured hardware
behaviour rather than the spec's — then agrees with it.

### 1b. `notpackedimm12` complements twice

Separately, and visible by reading alone: five of `notpackedimm12`'s six
productions complement in the disassembly action **and** again in the p-code
(lines 333–339 use `res^0xffffffff`; 341–351 use `0xffffffff^res`):

```
notpackedimm12: res is imm1623 & imm2427=3
    [ res = ((imm1623 << 24) | ... | imm1623)^0xffffffff; ]
    { imm:4 = res^0xffffffff; export imm;}
```

`res` is already complemented when the p-code complements it again, so the
displayed constant is the complement while the semantics use the original. The
sixth production, `imm2427=0` at line 329, complements once:

```
notpackedimm12: res is imm1623 & imm2427=0
    [ res = imm1623^0xffffffff; ]
    { imm:4 = res; export imm; }
```

At most one of those two behaviours can be intended. As written, decompiled
output and disassembly listings disagree about what these instructions do.

---

## 2. Sixteen opcodes in the `0xff__` block are read at the wrong length

**Ghidra:** ✅ confirmed — `or [r0+0x30],#0x0`, four bytes, byte-identical to
`pi32d`
**Reproducer:** `tests/corpus/spec-overmatch-ff0c.bin`
**Severity:** the serious kind — desynchronises the rest of the listing

In the conditional-branch block, `or [eregA+offset], #packedimm12` matches as a
**4-byte** instruction where the vendor reads a **6-byte** compare-and-branch.
Bytes below are in memory order — halfwords are little-endian, so opcode
`0xff0c` is stored `0c ff`:

```
0c ff 00 00 00 00   llvm-mc:       ifs (r0 > 0) goto 0        [6 bytes]
                    specification: or [r0+0x30], #0x0         [4 bytes]
                                   nop                        [2 bytes]
```

A wrong length does not mangle one line; it shifts every byte after it, so the
remainder of the listing is plausible and entirely fictional.

`pi32v2ctl gaps -deep 0xff0c` characterises it exhaustively: all 16 affected
opcodes disagree with the vendor for **every one** of the 65,536 halfword-1
values — 1,048,576 encodings, zero agreement. Spot-checked again at halfword 1
`0x0a11`, where all sixteen give vendor 6 bytes against the specification's
4-byte `or`.

Affected: `0xff04`–`0xff07`, `0xff0a`, `0xff0c`, `0xff0e`, `0xff0f`,
`0xff24`–`0xff27`, `0xff2c`–`0xff2f`.

The over-match reaches every immediate the `or` form accepts, which is why it is
not a narrow edge case.

---

## 3. Double-word load/store displacements are decoded wrong

**Ghidra:** ✅ confirmed — `ldw r0_r1,[r0 + 0x10000]`
**Severity:** points the reader 64 KB away from the real access
**Found by:** `pi32v2ctl gaps -values`

The halfword-0 part of the displacement is placed 8 bits too high, scaling the
offset by 256.

```
51 ec 00 00   llvm-mc:       r1_r0 = d[r0+256]
              specification: ldw r0_r1, [r0 + 0x10000]

51 ec 04 00   llvm-mc:       r1_r0 = d[r0+260]
              specification: ldw r0_r1, [r0 + 0x10004]

51 ec 00 01   llvm-mc:       r1_r0 = d[r0+272]
              specification: ldw r0_r1, [r0 + 0x10100]
```

### The misplaced fields

`pi32v2_ins_loadstore.sinc:109`:

```
:ldw edregA, [eregB + imm24] is group=7 & ins0411=0xc5 & imm0003 ; … & imm1617=0
[ imm24 = (imm0003<<16) | (imm2427 << 8) | (imm1819 << 2); ]
```

Two of the three terms are wrong. Measured by sweeping each field on its own and
reading the vendor's displacement:

| field | spec says | measured weight | |
|---|---|---|---|
| `imm0003` (hw0 bits 0–3) | `<< 16` | `<< 8`, **signed, 3 bits** | ❌ |
| `imm2427` (hw1 bits 8–11) | `<< 8` | `<< 4` | ❌ |
| `imm1819` (hw1 bits 2–3) | `<< 2` | `<< 2` | ✅ |

The `imm0003` term is wrong three ways at once. It is eight bits too high; it is
unsigned where the hardware is signed (`4` decodes as **−1024**, not `+1024`,
so hw0 bit 2 is the sign); and it is one bit too wide — hw0 bit 3 is not part of
the displacement at all but an addressing-mode selector, which is why `58 ec`
reads `d[r0++=…]` rather than a larger offset.

So `imm24` should be, exactly as the sibling form two constructors down at
line 120 already has it:

```
[ imm11s = (imm0002s << 8) | (imm2427 << 4) | (imm1819 << 2); ]
```

and the operand is an 11-bit signed value (−1024…+1020, step 4), not a 24-bit
one — the name `imm24` is itself a misnomer.

### Already fixed in PR #1, and the fix is right

[PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1) arrives at the
identical expression independently, and it works: with that branch's spec
compiled into Ghidra, Ghidra matches the vendor on every case including the
signed boundary.

| encoding | vendor | main | PR #1, in Ghidra |
|---|---|---|---|
| `51 ec 00 00` | `d[r0+256]` | `[r0 + 0x10000]` ❌ | `[r0 + 0x100]` ✅ |
| `51 ec 04 00` | `d[r0+260]` | `[r0 + 0x10004]` ❌ | `[r0 + 0x104]` ✅ |
| `51 ec 00 01` | `d[r0+272]` | `[r0 + 0x10100]` ❌ | `[r0 + 0x110]` ✅ |
| `54 ec 00 00` | `d[r0+-1024]` | *no decode* ❌ | `[r0 + -0x400]` ✅ |
| `51 ec 02 00` | `d[++r0=256]` | *no decode* ❌ | `[++r0=0x100]` ✅ |

### What is still missing, in main *and* in PR #1

The `0xc5` block is **fourteen** renderings, of which `main` has one and PR #1
has four.

A first pass at this said eight, with the register-indexed modes as a single
load/store pair. That was wrong because it was probed with halfword 0's
displacement bits clear, which collapses three distinct register-indexed modes
into one row. Sweeping halfword 0's low nibble against `imm1617` instead shows
two families that read that nibble differently.

**Immediate**, `imm11s = (imm0002s << 8) | (imm2427 << 4) | (imm1819 << 2)`.
Bit 3 selects post-increment; bits 0–2 are the displacement's high part.

| hw0[3] | `imm1617` | rendering | `main` | PR #1 |
|---|---|---|---|---|
| 0 | 0 | `edregA = d[eregB + imm11s]` | ✅ wrong value | ✅ |
| 0 | 1 | `d[eregB + imm11s] = edregA` | ❌ | ✅ |
| 0 | 2 | `edregA = d[++eregB = imm11s]` | ❌ | ✅ |
| 0 | 3 | `d[++eregB = imm11s] = edregA` | ❌ | ✅ |
| 1 | 0 | `edregA = d[eregB++ = imm11s]` | over-matched | ❌ |
| 1 | 1 | `d[eregB++ = imm11s] = edregA` | ❌ | ❌ |

**Register-indexed**, `eregC` at hw1[11:8]. Here hw0 bits 0–2 are *not* a
displacement: bit 0 must be 0, and bits 2:1 select `00` plain, `10` pre- and
`11` post-increment, with `01` rejected. All eight are missing from both.

| hw0[3:0] | `imm1617` | hw1[3] | rendering |
|---|---|---|---|
| `1000` | 2 | 0 | `edregA = d[eregB + eregC]` |
| `1000` | 2 | 1 | `edregA = d[eregB + eregC<<3]` |
| `1000` | 3 | 0 | `d[eregB + eregC] = edregA` |
| `1000` | 3 | 1 | `d[eregB + eregC<<3] = edregA` |
| `1100` | 2 | 0 | `edregA = d[++eregB = eregC]` |
| `1100` | 3 | 0 | `d[++eregB = eregC] = edregA` |
| `1110` | 2 | 0 | `edregA = d[eregB++ = eregC]` |
| `1110` | 3 | 0 | `d[eregB++ = eregC] = edregA` |

hw1 bit 3 scales the index by the access size (`<<3`) and is accepted only in
the plain mode; `ec5c:010a` and `ec5e:010a` are both rejected. hw1 bit 2 must be
0 throughout.

`eregB` sits at hw1[7:4] and `edregA` at hw1[15:13] as the pair `r(2n+1)_r(2n)`
in both families. hw1 bit 12 is **not** uniform: the immediate family rejects it
(`51 ec 00 10`), the register-indexed family ignores it (`58 ec 22 11` and
`58 ec 22 01` are identical). What it selects is unknown.

Confirmed against the measurement: `main` has no form for any of
`0xec50`–`0xec5f`; PR #1 closes `0xec50`–`0xec57` and leaves `0xec58`–`0xec5f`.
All fourteen decode in `pi32d` from the derived extension layer, which is
evidence for the encodings and operand placement but says nothing about p-code
— which is why none of this is offered upstream as a patch.

---

## 4. 6,249 opcodes have no form at all

**Ghidra:** ✅ by construction — the specification has no production, so Ghidra
cannot decode them either
**Severity:** instructions a compiler routinely emits are invisible

Measured over all 65,536 halfword-0 values against six halfword-1 fillers: the
vendor's assembler decodes 35,703 probes, across 6,249 distinct opcodes, for
which the specification has no form.

These are not exotic. The largest families:

| opcodes | width | form |
| ---: | --- | --- |
| 512 | 2B | `r# = [r#++=r#]` and the store, halfword and byte variants |
| 512 | 2B | `r# = [sp+#]` / `[sp+#] = r#` |
| 96 | 4B | `[r#+#] += #`, `&=`, `^=` — read-modify-write on memory |
| 64 | 4B | `r11_r10 = r# *\|*\|*\|* #` — multiply-accumulate into a pair |

Post-increment-indexed and stack-relative loads and stores are among the most
common instructions a compiler emits.

Full measurement and method: [`docs/SPEC-COVERAGE.md`](SPEC-COVERAGE.md).
Reconstructed forms for 6,233 of them, each verified against the vendor
assembler, are in
[`crates/pi32v2-isa/extensions/derived.ext`](../crates/pi32v2-isa/extensions/derived.ext) —
offered as evidence of what is missing, not as a patch, since they are measured
rather than specified and carry no p-code.

---

## 5. The one parallel-arithmetic form can never be selected

**File:** `data/languages/pi32v2_ins_para_arithops.sinc`, line 11
**Ghidra:** ✅ by construction — no `group` value reaches 6, so nothing matches
**Severity:** cosmetic; the file is dead, and would misbehave if revived

```
:sub regAl, regBl, regCxl is group=6 & ins0912=0xF & regAl & regBl & regCxl
```

`group` is a 3-bit context field (`pi32v2.slaspec:53`). The `parainst` table is
the only thing that assigns it, and it covers every prefix:

| `pi32v2.slaspec` | prefix | assigns |
|---|---|---|
| 420 | `prefix<6` | `group=prefix` → 0‥5 |
| 431 | `prefix=6` | `group=0` |
| 445, 455 | `prefix=7` | `group=7` |

Nothing assigns `group=6`, so `group=6` matches nothing. This is the pi32v2
language's only `group=6` form, and the whole file is that one form. (The
`pi32_ins_*.sinc` and `q32s_ins_*.sinc` files also contain `group=6` forms, but
`pi32v2.slaspec` does not include them, and those languages were not examined.)

It goes unnoticed because `pi32v2_ins_arithops.sinc:202` is the same form at
`group=0`, which is what actually matches, and `parainst` supplies the `||`
marker and `delayslot(1)` itself. So `00 de` renders as `|| sub r0, r0, r0`
either way.

Reviving the form on its own would be wrong, though: the `group=6` production
also calls `delayslot(1)` (line 14), so together with `parainst`'s own call at
line 434 the delay slot would be counted twice. Either delete the file, or drop
its `delayslot(1)` and give `group=6` a producer.

---

## 6. PR #1's two `iff` constructors cannot match any accepted encoding

Found while checking whether PR #1 already specified the blocks my own derived
layer could not cover. It mostly does — the register lists and vector compares
are correct there, confirmed in Ghidra — but the `iff` pair is not reachable.

`pi32v2_ins_extra.sinc:270` and `:286` both require `imm2223=3`. The hardware
rejects every encoding with halfword 1 bits 6..7 set, in both blocks:

| encoding | vendor |
|---|---|
| `15 e8 c2 0a` | *invalid instruction encoding* |
| `1f e8 fe 0f` | *invalid instruction encoding* |
| `15 ea c2 0a` | *invalid instruction encoding* |
| `1f ea fe 0f` | *invalid instruction encoding* |

`iff` is `imm2223=2`: `10 e8 82 00` is `iff (r0 == r0) {` and `10 ea 82 00` is
`iff (r0 != r0) {`.

Two further errors sit behind that one. `ins0003=0` pins what is actually the
first register operand — `11 e8 82 00` is `iff (r1 == r0) {` and `1f e8 82 00`
is `iff (r15 == r0) {` — so 15 of each block's 16 opcodes would still have no
form. And the operands are single registers, not pairs: `eregC` at bits 8..11
is right, but `eregA` at bits 12..15 feeds nothing, since `10 e8 82 f0` and
`10 e8 82 00` render identically.

One asymmetry worth knowing, and the reason this is the single block the
derived layer leaves alone. In the `!=` block only, `imm2223=2` with halfword 1
bits 1..5 all zero is a different instruction:

```
10 ea 80 00    if ((r0 & r0) != 0) {
10 ea 82 00    iff (r0 != r0) {
10 ea be 00    iff (r0 != r0) {
```

The `==` block has no such split: `10 e8 80 00` is `iff (r0 == r0) {`. So the
`!=` constructor needs those five bits constrained non-zero. A mask-and-value
form cannot express "anything but zero", which is why `derive` rejects the
block rather than guessing — see
[SPEC-COVERAGE.md](SPEC-COVERAGE.md#the-one-cube-that-cannot-be-split).

---

## How to reproduce any of this

```sh
pi32v2ctl setup                       # fetch and verify the vendor toolchain
pi32v2ctl setup -ghidra-module        # and the SLEIGH module at the same commit
pi32v2ctl gaps                        # the specification against llvm-mc
pi32v2ctl gaps -values                # including operand values
pi32v2ctl gaps -deep 0xff0c           # one opcode, all 65536 halfword-1 values
pi32v2ctl verify -bin b -with-ghidra  # add Ghidra as a third opinion
```

`pi32d --spec` prints the SLEIGH commit and table sizes the decoder was
generated from, and `pi32v2ctl doctor` hashes the installed Ghidra module
against it, so any result above can be tied to an exact specification state.
