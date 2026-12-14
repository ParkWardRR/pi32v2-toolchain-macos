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
| 1c — the inline `bitmask` splice, the same defect in a third place | not yet filed |
| 7 — the carry flag is never produced, and `addc`/`subc` never read it | not yet filed |
| 8 — the four-byte bit test reads a mask where the hardware has a bit index | not yet filed |
| 9 — `jbe` renders `<=` and executes `>=` | not yet filed |
| 10 — `je` zero-extends an immediate its `jne` sibling sign-extends | not yet filed |
| 11 — every register-list row is missing one of its two productions | not yet filed |
| 12 — the `…reglist4` pop unwinds a frame in the order that scrambles it | not yet filed |
| 13 — the `add` immediate is one 14-bit field read as four unrelated rows | not yet filed |
| 14 — a shift count of zero means a full-width shift | not yet filed |
| 15 — `sextra` does not sign-extend | not yet filed |
| 16 — the halfword displacement family reads a store as a load | not yet filed |

Findings 1c and 7 to 12 came out of building an emulator rather than a
disassembler. Five of the seven are invisible to a listing — the mnemonic is
right, the length is right, and only the *meaning* is wrong — so comparing text
against `llvm-mc` could never have found them. What found them was running
compiled C in `pi32emu` and on this host and requiring the same answer; see
[../README.md](../README.md).

One thing this round did *not* produce is a finding. The compare-and-branch
family at `ins0712` 48..=61 looked for a while like a 358-encoding
mis-decode, until `verify -with-ghidra` showed Ghidra reading every one of
them correctly: the bug was this repository's form ranking, which sorted
patterns by how many bits they constrain where SLEIGH orders them by
specialization and leaves unrelated patterns in source order. That is fixed
here, not upstream, which is what the standard below is for.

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
| coverage gap — vendor decodes, spec silent | 35,871 probes / **6,277** opcodes | 1,534 / **357** |
| spec decodes, vendor rejects | 10,835 / 1,972 | 30,795 / **5,344** |
| width disagreement | 96 / **16** | 132 / **28** |

The `main` column is a current measurement; the PR column was taken before
this repository's form-ranking fix, which moved 28 opcodes out of `main`'s
over-match column and into its gap column. The PR's own figures will have
shifted by a comparable margin — the ranking bug affected which form won a
match, not which encodings exist — so the comparison is sound at this
resolution but the PR column should not be quoted to the last opcode without
re-extracting the branch.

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
| 4 — 6,277 missing opcodes | **94% closed.** 6,277 → 357 opcodes. Of the blocks my own derived layer had to work hardest for, the PR already specifies the register lists (`lmia`, `smia`, `smdb`, `push.c`, `pop`) and the vector compares (`simd_all16v_ddd` and siblings), both confirmed against the vendor in Ghidra. |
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

### The missing selector is a hole in the decoder, not only in the constant

Selector 2 having no production at all costs more than a wrong number. SLEIGH
will not select a constructor whose subtable cannot produce anything, so every
form that takes a `packedimm12` operand — twenty-nine of them, including
`if`, `ifs`, `add`, `sub`, `mul`, `and`, `or` and `xor` — simply fails to
decode at selector 2. `b0 ee 53 02` is an ordinary `ifs (rA <= #imm)` that
`llvm-mc` reads as four bytes and the specification reads as nothing, so a
linear sweep loses two bytes of alignment there and every boundary after it
moves.

`pi32d` therefore widens that one guard when the extension layer is on
(`pi32v2-dis/src/lib.rs`, `packed_selector_2`): the length comes back, so the
sweep stays aligned, while the printed constant still comes from the
specification's own productions and so is still wrong in exactly the way this
finding describes. `--pure-sleigh` keeps the hole, because that is what Ghidra
does. `pi32emu` is unaffected either way: its semantics read
`sub::packedimm12_vendor_value`, which matches the vendor at all sixteen
selectors.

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

## 4. 6,277 opcodes have no form at all

**Ghidra:** ✅ by construction — the specification has no production, so Ghidra
cannot decode them either
**Severity:** instructions a compiler routinely emits are invisible

Measured over all 65,536 halfword-0 values against six halfword-1 fillers: the
vendor's assembler decodes 35,871 probes, across 6,277 distinct opcodes, for
which the specification has no form.

(Filed as 6,249 opcodes / 35,703 probes. That measurement was taken before
this repository's own form-ranking bug was fixed, and it undercounted: 28 of
the register-list encodings in [finding 11](#11-every-register-list-row-is-missing-one-of-its-two-productions)
were being matched by a form that should not have won, so they were counted as
over-matches rather than as gaps.)

These are not exotic. The largest families:

| opcodes | width | form |
| ---: | --- | --- |
| 512 | 2B | `r# = [r#++=r#]` and the store, halfword and byte variants |
| 512 | 2B | `r# = [sp+#]` / `[sp+#] = r#` |
| 96 each | 4B | `[r#+#] += #` and `[r#+#] &= #`; 64 for `^=` — read-modify-write on memory |
| 64 | 4B | `r11_r10 = r# *\|*\|*\|* #` — multiply-accumulate into a pair |

Post-increment-indexed and stack-relative loads and stores are among the most
common instructions a compiler emits.

Full measurement and method: [`docs/SPEC-COVERAGE.md`](SPEC-COVERAGE.md).
Reconstructed forms for all but 16 of them, each verified against the vendor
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

## 7. The carry flag is never produced, and `addc`/`subc` never read it

**File:** `data/languages/pi32v2_ins_arithops.sinc`, lines 159 and 240, plus
every `add` and `sub` production in the same file
**Ghidra:** ✅ follows directly from the p-code — the bodies are byte-identical
to `add` and `sub`, and no production in the language writes `psr[1,1]`
**Severity:** every 64-bit addition and subtraction in decompiled output is
wrong in its high word, with nothing to indicate it

The specification knows where the carry lives. `clc` and `stc`
(`pi32v2_ins_extra.sinc:781` and `:790`) write `psr[1,1] = 0` and
`psr[1,1] = 1`, and those are the only two forms in the whole language that
mention the bit. Nothing sets it, and nothing reads it.

So `addc` and `subc` are `add` and `sub`:

```
pi32v2_ins_arithops.sinc:150   add    eregA = eregB + eregC;
pi32v2_ins_arithops.sinc:159   addc   eregA = eregB + eregC;     <- identical
pi32v2_ins_arithops.sinc:231   sub    eregA = eregB - eregC;
pi32v2_ins_arithops.sinc:240   subc   eregA = eregB - eregC;     <- identical
```

The vendor names the missing operand in the disassembly itself. At halfword 0
`0xe0b8`, with `eregA=r2`, `eregC=r1`, `eregB=r0`:

| encoding | `llvm-mc` | specification |
|---|---|---|
| `b8 e0 00 21` | `r2 = r0 + r1 + c` | `addc r2, r0, r1` |
| `b8 e0 02 21` | `r2 = r0 - r1 - !c` | `subc r2, r0, r1` |

`- !c` also settles the convention: the flag is *no borrow*, so a borrow-free
subtraction must leave 1 for a multi-word chain to work.

This is not a corner. `clang --target=pi32v2` lowers every 64-bit addition to a
word-wide `add` followed by an `addc`, so `long long` arithmetic is wrong by
the carry out of the low word in any decompilation:

```c
unsigned long long f(unsigned long long a, unsigned c) { return a + c; }
```

```
    add  r0, r1, r0
    addc r2, r2, r2      <- r2 is zero here; its whole job is to receive the carry
    add  r1, r2, r1
```

Reading the specification's p-code, `r2` stays zero and the high word never
increments. `pi32v2ctl exec` reports it as six disagreements in forty generated
programs before the fix and none after.

**Suggested fix.** Give the carry a producer and two consumers. The producer is
the larger part: every `add` and `sub` whose destination is a word-wide
register needs `psr[1,1] = carry(...)`, which is twenty-one productions in
`pi32v2_ins_arithops.sinc`. This repository does it by generating the flag from
the same p-code the body comes from — any form whose body is a single
word-width add or subtract to a register gets a carry — rather than editing
twenty-one bodies by hand; see `emit_carry` in `crates/pi32v2-isa/build.rs`.
The consumers are `addc` and `subc`, which become
`eregA = eregB + eregC + zext(psr[1,1])` and
`eregA = eregB - eregC - zext(!psr[1,1])`.

---

## 8. The four-byte bit test reads a mask where the hardware has a bit index

**File:** `data/languages/pi32v2_ins_progflow.sinc`, line 675
**Ghidra:** ✅ follows from the p-code — the operand is the token field
`imm2531`, used directly as a mask
**Severity:** a branch that can never be taken; every `switch (x & 1)` compiled
at `-O0` falls through to its `default`

```
jmnz: is group=7 & ins0412=133 & regA ; imm2531 & jaddr9e
    { if ((regA & imm2531) != 0) goto jaddr9e; }
```

Three things are wrong with that one line. The vendor reads halfword-1 bits
11..=15 as a five-bit **bit index**, not bits 9..=15 as a mask; it takes the
*sense* from bit 9, so this is two instructions and not one; and bit 10, which
the specification swallows into the mask, selects a different instruction
altogether.

| encoding | `llvm-mc` | specification |
|---|---|---|
| `50 e8 09 00` | `if ((r0 & 1) == 0) goto 18` | `jmnz r0, #0x0, 0x16` |
| `50 e8 09 02` | `if ((r0 & 1) != 0) goto 18` | `jmnz r0, #0x1, 0x16` |
| `50 e8 00 08` | `if ((r0 & 2) == 0) goto 0` | `jmnz r0, #0x4, 0x4` |
| `50 e8 00 80` | `if ((r0 & 65536) == 0) goto 0` | `jmnz r0, #0x40, 0x4` |
| `50 e8 00 04` | `ifs2ns goto 0 (c)` | `jmnz r0, #0x2, 0x4` |

The masks 1, 2, 4, 16, 256 and 65536 for bit-index fields 0, 1, 2, 4, 8 and 16
are what identify the field as an index; a mask field would print 1, 2, 4, 16,
256 for *consecutive* values, not for powers of two.

The damage is that the specification's reading is not merely a different
number: `imm2531` is zero for the encodings the compiler actually emits, and
`(regA & 0) != 0` is false for every input, so the branch is dead. `clang
--target=pi32v2 -O0` emits `50 e8 09 00` for `switch (a & 1)`, which then
always reaches `default`.

The target is the one part that is right — `jaddr9e`, bits 0..=8 signed and
doubled, agrees with the vendor at every offset tested.

Measured over all 65536 halfword-1 values at `0xe850`: 33758 decode. Of the
eight neighbouring rows with bit 2 of `ins0411` set, none is another bit test —
`0xe950` is a register-list pop, `0xea50` a store, `0xee50` a byte load — so
this is one opcode, not a grid, and one constructor pair is the whole fix.

**Suggested fix.** Replace the `imm2531` operand with a bit-index field over
bits 11..=15, split the constructor on bit 9 for the two senses, and constrain
bit 10 clear so the `ifs2ns` encoding is left for a form of its own.

---

## 1c. The inline `bitmask` splices the payload one byte too high

**File:** `data/languages/pi32v2_ins_move.sinc`, line 109
**Ghidra:** ✅ `60 e0 04 31` reads `mov r3,#0x4000400`
**Severity:** every constant this form loads is 256 times too large

Finding 1 is about `packedimm12`. This is the same mistake in a form that does
not use `packedimm12`: `mov eregA, #bitmask` builds its constant inline.

```
mov: is group=7 & ins0011=96 ; imm2425=1 & imm2627=0 & eregA & imm1623
    [ bitmask = (imm1623 << 24) | (imm1623 << 8); ]
    { eregA = bitmask; }
```

The vendor splices at 16 and 0, not at 24 and 8:

| encoding | `llvm-mc` | specification |
|---|---|---|
| `60 e0 04 31` | `r3 = 0x40004` | `mov r3, #0x4000400` |
| `60 e0 01 31` | `r3 = 0x10001` | `mov r3, #0x1000100` |
| `60 e0 ff 31` | `r3 = 0xff00ff` | `mov r3, #0xff00ff00` |

Swept over all four `imm2425` values against all four `imm2627` values with
four payloads each — 64 encodings — exactly these four disagree, and the value
the specification produces for `imm2425=1` is the one its `imm2425=2` sibling
produces. That is finding 1's signature: a selector carrying its neighbour's
value.

`clang --target=pi32v2 -O1` reaches it compiling `(u64)c << 18`, which wants
`0x00040004` and gets `0x04000400`.

**Suggested fix.** `bitmask = (imm1623 << 16) | imm1623;`

---

## 9. `jbe` renders `<=` and executes `>=`

**File:** `data/languages/pi32v2_ins_progflow.sinc`, line 237
**Ghidra:** ✅ renders `jbe r0,0x22e,0x00000014`, which is right; the p-code is
the problem
**Severity:** a loop bounded above runs its branch inverted, and the listing
gives no hint

```
jbe: is group=7 & ins0712=57 ; imm0406 & regA ; imm2531 & jaddr9e
    { if (regA >= imm10) goto jaddr9e; }      <- a copy of jae's body, line 215
```

The display line says `jbe`, the vendor says `if (r0 <= 558) goto 16`, and the
body says `>=`. Every input where the two differ — every input but equality —
takes the wrong path.

| encoding | `llvm-mc` | specification renders | specification executes |
|---|---|---|---|
| `c0 fc 08 5c` | `if (r0 <= 558) goto 16` | `jbe r0, 0x22e, 0x14` | `r0 >= 558` |

**Suggested fix.** `if (regA <= imm10) goto jaddr9e;`

---

## 10. `je` zero-extends an immediate its `jne` sibling sign-extends

**File:** `data/languages/pi32v2_ins_progflow.sinc`, line 190
**Ghidra:** ✅ `40 f8 08 5c` reads `je r0,0x22e,0x00000014`
**Severity:** every comparison against a negative constant tests a different
constant — 64 of the 128 encodings in the row

Line 190 takes `imm0406` where line 251's `jne` takes `imm0406s`:

```
pi32v2_ins_progflow.sinc:190   je   ... imm0406  & regA ... { if (regA == imm10)  ... }
pi32v2_ins_progflow.sinc:251   jne  ... imm0406s & regA ... { if (regA != imm10s) ... }
```

`imm10` is the ten-bit field whose high three bits are `imm0406` and whose low
seven are `imm2531`. Sign-extended it covers -512..511; zero-extended, 0..1023.

| encoding | `llvm-mc` | specification |
|---|---|---|
| `40 f8 08 5c` | `if (r0 == -466) goto 16` | `je r0, 0x22e, …` — 558 |
| `c0 f8 08 5c` | `if (r0 != -466) goto 16` | `jne r0, #-0x1d2, …` — -466 ✓ |

Swept over all fourteen rows of the family with `imm0406` 2, 4 and 7: the four
unsigned inequalities (`jae`, `jb`, `ja`, `jbe`) print 302, 558 and 942 and the
six signed and equality rows print 302, -466 and -82. So the sign line the
vendor draws is "equality and signed comparisons sign-extend", and `jne`,
`jge`, `jl`, `jg` and `jle` all follow it. `je` alone does not.

`if (a == -1504)` in a generated C program is what found it.

**Suggested fix.** `imm0406s`, matching line 251.

---

## 11. Every register-list row is missing one of its two productions

**File:** `data/languages/pi32v2_ins_stack.sinc`, lines 229, 242, 265, 276 and 288
**Ghidra:** ✅ decodes nothing at all for the 37 encodings — confirmed
instruction by instruction with `pi32v2ctl verify -with-ghidra`
**Severity:** `clang --target=pi32v2` opens any function that uses r4 upwards
with one of these, so a prologue and its epilogue are simply absent from a
listing

The register lists come in two shapes, driven by the `counter` context field:
`…reglist3` counts from `counter` up to r3 and needs `counter <= 3`;
`…reglist4` counts from r4 up to `counter` and needs `counter >= 4`. Each row
of the table needs both, because `counter` is the instruction's low nibble and
spans 0..15. **No row has both.**

```text
ins0412  row     production                       nibbles with no derivation
  67     0x43_   popreglist4 (+ rets)             0..=3     (4 encodings)
  68     0x44_   popreglist3                      4..=15   (12 encodings)
  69     0x45_   popreglist4 (via poppcregs)      0..=3     (4 encodings)
  70     0x46_   pushreglist3, and only for a     0, 4..=15 (13 encodings)
                 non-zero nibble
  71     0x47_   pushreglist4 (via pshretsregs)   0..=3     (4 encodings)
```

`66 04` is the witness and the reason this matters: `llvm-mc` reads it
`[--sp] = {r6-r4}`, it is what `-O1` emits to save r4, r5 and r6, and Ghidra
produces no instruction there. Its matching epilogue `46 04` — `{r6-r4} =
[sp++]` — is equally absent. A function whose prologue and epilogue are both
missing from the listing is not a small gap.

Row `0x46_` has a second, separate cause. Its one production carries
`ins0003 > 0`:

```
push: is group=0 & ins0412=70 & ins0003 > 0  [ counter = ins0003 & 15; ]
    { mult_addr = sp; build pushreglist3; sp = mult_addr; }
```

so nibble 0 — `[--sp] = {r3-r0}`, pushing the whole low half — falls through
it as well, while its `pop` twin at `ins0412=68` has no such bound and decodes
nibble 0 fine. Nothing in the encoding distinguishes the two; the bound looks
like a guard written for a `counter` that cannot be zero, which `counter` can.

The machinery is already in the file; only the second constructor of each pair
is missing. Row `0x43_` shows the shape:

```
pop: is group=0 & ins0412=67 & ins0003 >= 4  [ counter = ins0003 & 15; ]
    { mult_addr = sp; popreg(rets); build popreglist4; sp = mult_addr; }
```

**Suggested fix.** Five constructors, each a copy of its sibling with the
other list and the complementary `ins0003` range: `ins0412=67 & ins0003 <= 3`
building `popreglist3`, `ins0412=68 & ins0003 >= 4` building `popreglist4`,
`ins0412=69 & ins0003 <= 3` building `popreglist3` plus `popreg(pc)`,
`ins0412=70 & ins0003 >= 4` building `pushreglist4`, and
`ins0412=71 & ins0003 <= 3` building `pushreglist3` plus `pushreg(rets)`. The
existing productions then need `ins0003` bounded the other way, or they will
claim the new nibbles too — and `ins0412=70`'s `ins0003 > 0` wants to become
`ins0003 <= 3`, which is the bound it was presumably reaching for.

Fixing the decode leaves [finding 12](#12-the-reglist4-pop-unwinds-a-frame-in-the-order-that-scrambles-it) —
row `0x43_` restores the wrong registers even where it does decode.

---

## 12. The `…reglist4` pop unwinds a frame in the order that scrambles it

**File:** `data/languages/pi32v2_ins_stack.sinc`, lines 127 and 229
**Ghidra:** ✅ same p-code — both are direct readings of a constructor body,
and `pi32emu --faithful` reproduces both
**Severity:** a function prologue and epilogue pair that does not restore the
registers it saved. `pop {pc, r4-rX}` — the epilogue `clang --target=pi32v2
-O1` emits for any function that uses r4 upwards — is affected

`pushreg` pre-decrements `mult_addr` and stores; `popreg` loads and
post-increments. So within one frame the register a push stores *first* lands
at the **highest** address, and the pop that mirrors it must read that
register **last**. Three of the four list recursions obey that. One does not,
and one row obeys it for the list but not for the extra register it pops
alongside.

### a. `poprl4` recurses the same way `pshrl4` does

```
pshrl4: ... is counter > 4 ... { build rlpshreg; build pshrl4; }   # line 121
poprl4: ... is counter > 4 ... { build rlpopreg; build poprl4; }   # line 127
```

Both build the *current* register first and then recurse toward r4. For the
push that is right: with `counter = 6`, r6 is stored first and ends highest,
r4 last and lowest. For the pop it is backwards: r6 is read first, from the
**lowest** address — the slot r4 was stored in.

`poprl3` and `pshrl3`, the other pair, do mirror. `poprl3` builds the current
register first and `pshrl3` recurses first, so both put the lowest-numbered
register at the lowest address. `poprl4` is the only list in the file whose
layout disagrees with its own push.

### b. Row `0x43_` pops `rets` from the low end too

The specification's `poppcregs` gets the extra register right:

```
poppcregs: ... { build popreglist4; popreg(pc); }
```

Row `0x43_` is written the other way round:

```
pop: is group=0 & ins0412=67 & ins0003 >= 4  [ counter = ins0003 & 15; ]
    { mult_addr = sp; popreg(rets); build popreglist4; sp = mult_addr; }
```

`popreg(rets)` runs before the list, so `rets` is read from the lowest
address — which is where `push {rets, …}` at line 288 put r4. 12 encodings.

Measured with `75 04` then `35 04` (`[--sp] = {rets, r5, r4}` and
`{rets, r5, r4} = [sp++]`), starting from r4 = 0x11, r5 = 0x22,
rets = 0xdead0000:

| | r4 | r5 | rets |
| --- | --- | --- | --- |
| before | `0x11` | `0x22` | `0xdead0000` |
| after the pair, `pi32emu --faithful` | `0x22` | `0xdead0000` | `0x11` |
| after the pair, vendor reading | `0x11` | `0x22` | `0xdead0000` |

A three-way rotation, which is what reading an N+1-word frame off by one word
produces. With (a) fixed and (b) left alone the rotation stays, just in the
other direction; both are needed.

**Suggested fix.** In `poprl4`, recurse before building: `{ build poprl4;
build rlpopreg; }`, the mirror of `pshrl4`. In row `0x43_`, move
`popreg(rets)` after `build popreglist4`, matching `poppcregs`. The same order
then has to be used for the `ins0003 <= 3` constructor
[finding 11](#11-every-register-list-row-is-missing-one-of-its-two-productions)
asks for.

---

## 13. The `add` immediate is one 14-bit field read as four unrelated rows

`pi32v2_ins_arithops.sinc:81`, `:90`, `:99`, `:109` — `ins0411 = 0x10..=0x13`.

Four constructors sit side by side in the file, and they are the four quarters
of a single signed fourteen-bit immediate: the low twelve bits are halfword-1
bits 0..=11 and the high two are halfword-0 bits 4..=5 — which is to say the
low two bits of `ins0411` itself. Three of the four are right. Measured against
`llvm-mc` with the twelve-bit field held at `0x400`:

| `ins0411` | bits 4..=5 | vendor | specification | |
| --- | --- | --- | --- | --- |
| `0x10` | `00` | `+0x400` | `imm1627` | agrees |
| `0x11` | `01` | `+0x1400` | `imm1627 + 4096` | agrees |
| `0x12` | `10` | `-0x1c00` | `-(((imm1627 \| (imm0405<<12))^0x3fff)+1)` | agrees |
| `0x13` | `11` | `-0xc00` | `imm1627s` | **wrong** |

Line 99 builds its quarter the general way, out of `imm1627` spliced with
`imm0405`. Line 90 reaches for the stock

```
imm1627s = (0,11) signed
```

subtable instead, which sign-extends twelve bits and so throws away the quarter
the row is in. The correct value for this row is `imm1627 - 4096`, always in
`-4096..=-1` and never positive.

`sext12(imm)` and `imm - 4096` are the same number whenever bit 11 of the field
is set, so the row is accidentally right for half its encodings and off by
exactly +4096 for the other half:

```
$ pi32v2ctl gaps -values -deep 0xe130
    agree                32768  (50.0000%)
    operand value        32768  across 1 opcodes
    e130   value 32768  r0 = r0 + -4096  [4B]   add r0, r0, #0x0  [4B]
```

The same sweep over the three siblings reports `agree 65536 (100.0000%)` for
each. Over all sixteen `regA` values the row is 524,288 wrong encodings out of
1,048,576.

Ghidra reproduces it, on the commit `pi32d`'s tables were generated from:

```
  addr      bytes              pi32d                   ghidra
  00000000  30 e1 00 00        add r0, r0, #0x0        add r0,r0,#0x0      (vendor: -4096)
  00000008  30 e1 00 04        add r0, r0, #0x400      add r0,r0,#0x400    (vendor: -3072)
  0000000c  30 e1 ff 07        add r0, r0, #0x7ff      add r0,r0,#0x7ff    (vendor: -2049)
  00000010  30 e1 00 08        add r0, r0, #-0x800     add r0,r0,#-0x800   (vendor: -2048, agrees)
  00000014  30 e1 ff 0f        add r0, r0, #-0x1       add r0,r0,#-0x1     (vendor: -1, agrees)
  00000018  20 e1 00 04        add r0, r0, #-0x1c00    add r0,r0,#-0x1c00  (vendor: -7168, agrees)
```

The other three uses of `imm1627s` in this specification — the `+=` to memory
at `arithops.sinc:128` and the two conditional-block rows at
`ifthenelse.sinc:9` and `:157` — were swept the same way and are genuinely
twelve-bit signed fields. `gaps -values -deep` reports `100.0000%` agreement
for all three. The defect is this one row.

**Suggested fix.** Give line 90 the same disjoint-field treatment line 99
already has:

```
:add regA, eregA, #imm14n is group=7 & ins0411=0x13 & regA ; eregA & imm1627
[ imm14n = imm1627 - 4096; ]
{
    regA = eregA + imm14n;
}
```

Or, better, collapse all four rows into one constructor over `ins0411=0x10` with
`imm0405` free and the immediate built once, which is what the hardware does.

**How it was found.** `pi32v2ctl gaps -values` had been listing this row as
`e130  value 4/6` all along, one line in a report of several hundred; nobody
chased it, because a wrong constant in a listing is easy to read past. What
forced it was execution: a generated `r = a - 716` compiled at `-O1` to
`30 e1 d0 04` after clang folded a shift, and `pi32v2ctl exec` found the
emulator and the host computing different answers for the same function. A
disassembler can ship a wrong constant for years; a simulator cannot.

---

## 14. A shift count of zero means a full-width shift

`pi32v2_ins_shiftrot.sinc:26`, `:81`, `:132`, `:163` (two bytes) and `:50`,
`:89`, `:140`, `:179` (four bytes).

### a. The count field is biased, and read raw

A five-bit field cannot express 1..=32, so the hardware spends its zero on the
count it could not otherwise reach:

```
$ llvm-mc --disassemble --triple=pi32v2
13 a0        ->  r3 = r1 << 32
13 a1        ->  r3 = r1 << 1
13 a2        ->  r3 = r1 << 2
13 b0        ->  r3 = r1 << 16
```

Every constructor reads the field raw, so the one count that matters most —
the one that clears the register — executes as an identity:

```
  addr      bytes        pi32d                ghidra            llvm-mc
  00000000  13 a0        lsl r3, r1, 0x0      lsl r3,r1,0x0     r3 = r1 << 32
  00000004  93 a0        lsr r3, r1, 0x0      lsr r3,r1,0x0     r3 = r1 >> 32
  00000008  1b a0        qasl r3, r1, 0x0     qasl r3,r1,0x0    r3 = r1 <<< 32
  0000000c  9b a0        qasr r3, r1, 0x0     qasr r3,r1,0x0    r3 = r1 >>> 32
```

Group 5 is these four forms and nothing else — halfword-0 bit 7 picks the
direction and bit 3 the arithmetic variant — so the affected set is exactly
`0xa000..=0xa0ff`: **256 encodings**, eight destinations by eight sources by
four operators.

The four-byte form at `ins0011=0x1c0` splices the same field out of two pieces,
`imm6 = (imm2425 << 4) | imm1619`. `imm2425` only reaches {0,1} — 2 and 3 are
`pfetch` and `rep` — so it is the same 1..=31-plus-32 field rather than the six
bits it looks like:

```
$ pi32v2ctl gaps -values -deep 0xe1c0
    agree                31744  (48.4375%)
    operand value         1024  across 1 opcodes
```

1024 at `0xe1c0` and the same 1024 at `0xf1c0`, halfword-0 bit 12 being free.
**2,304 encodings in total.**

`qasr`'s answer is not zero but the sign bit replicated, so for the arithmetic
right shift an identity is wrong in a second way.

**Suggested fix.** Debias the field where it is read, in both widths:

```
:lsl regAl, regBl, shamt is group=5 & ins0707=0 & ins0303=0 & regAl & regBl & imm0812
[ shamt = (imm0812 == 0) ? 32 : imm0812; ]
```

SLEIGH has no conditional in a disassembly action, so in practice this wants
two constructors per operator — one with `imm0812=0` and the count written as
a literal 32, one with `imm0812 != 0` — or a `shamt` subtable with those two
productions, which is tidier and is the shape the specification already uses
for `packedimm12`.

### b. Two of the four-byte operators list as their left-shift siblings

The same file, independently of the count:

```
  addr      bytes              pi32d                 llvm-mc
  00000000  c0 e1 01 08        lsl r0, r0, 0x1       r0 = r0 >> 1
  00000004  c0 e1 01 0c        qasl r0, r0, 0x1      r0 = r0 >>> 1
```

Line 89 is declared `:lsl` and its body is `>>`; line 179 is declared `:qasl`
and its body is `s>>`. The semantics are right and only the display name is
wrong, so a listing shows a left shift where the program shifts right —
16,384 encodings across the two halfword-0 values. `pi32v2ctl gaps` does not
flag these, because it compares extracted operand values rather than rendered
text; they were found by reading the four constructors side by side after (a).

**Suggested fix.** Rename `:lsl` to `:lsr` at line 89 and `:qasl` to `:qasr` at
line 179, matching the two-byte forms at lines 81 and 163 which have it right.

---

## 15. `sextra` does not sign-extend

`pi32v2_ins_logicops.sinc:272`.

The signed bitfield extract is its unsigned twin's body with one `sext` added:

```
:uextra regA, eregA, imm2327, imm1822 is ... & imm1617=0 ...
{
    dmask = ((1 << imm1822) - 1) & 0xffffffff;
    smask = (dmask << imm2327) & 0xffffffff;
    regA =      (eregA & smask) >> imm2327;
}

:sextra regA, eregA, imm2327, imm1822 is ... & imm1617=1 ...
{
    ... identical ...
    regA = sext((eregA & smask) >> imm2327);
}
```

and that `sext` does nothing. SLEIGH's `sext` extends to the size its context
demands; here the operand is already four bytes and so is the destination
register, so the two constructors compile to the same p-code and the signed
extract returns its field zero-extended. The bit that needs extending is
`len - 1` of the *extracted field*, which no width in the expression mentions.

**This one is not an inference.** `clang --target=pi32v2 -O1` lowers
`((a * c) << 4) >> 5` — an arithmetic shift in C — to a single instruction:

```
0000001a <arith4>:
      1a: 10 1b          r0 *= r1
      1c: b0 e1 ed 00    r0 = sextra(r0, p:1, l:27)
      20: 80 00          rts
```

so the compiler's own choice of this instruction is the statement that it
sign-extends. With `a = 1`, `c = -2` the register holds `0xfffffffe`, the host
returns -1, and the specification's reading returns `0x07ffffff`. Every bit
above the field is wrong whenever the field's top bit is set, which is half the
inputs, for all 32 positions and all 31 non-empty lengths.

**Suggested fix.** Extract into a sized temporary and let `sext` have something
to extend:

```
    local field:4 = (eregA & smask) >> imm2327;
    regA = (field << (32 - imm1822)) s>> (32 - imm1822);
```

or, if a variable shift in the body is unwelcome, give `sextra` a `len`
subtable whose productions carry the width as a literal.

A `len` of zero is left alone here. The field is empty, there is no bit to
extend from, and whether the hardware reads zero as zero or — as the shift
count in [finding 14](#14-a-shift-count-of-zero-means-a-full-width-shift) does
— as the full width is not something any oracle available here can answer.

---

## 16. The halfword displacement family reads a store as a load

`pi32v2_ins_loadstore.sinc:285` (`lh.z`), `:331` (`lh.s`), `:650` (`sh`), and
`:275`/`:320` (the two post-increment rows).

Eight opcodes, one grid. Halfword-0's low three bits carry the displacement's
high bits and the load's signedness; halfword-1 bit 0 says whether the
instruction is a load or a store:

| `ins0011` | sign | halfword-1 bit 0 = 0 | bit 0 = 1 |
| --- | --- | --- | --- |
| `0xd50` | `(u)` | `rA = h[rB+0]` | `h[rB+0] = rA` |
| `0xd51` | `(u)` | `rA = h[rB+256]` | `h[rB+256] = rA` |
| `0xd52` | `(u)` | `rA = h[rB-512]` | `h[rB-512] = rA` |
| `0xd53` | `(u)` | `rA = h[rB-256]` | `h[rB-256] = rA` |
| `0xd54` | `(s)` | `rA = h[rB+0]` | `h[rB+0] = rA.h` |
| `0xd55` | `(s)` | `rA = h[rB+256]` | `h[rB+256] = rA.h` |
| `0xd56` | `(s)` | `rA = h[rB-512]` | `h[rB-512] = rA.h` |
| `0xd57` | `(s)` | `rA = h[rB-256]` | `h[rB-256] = rA.h` |

0, +256, -512, -256 is a **signed two-bit field at weight 256** — the same
shape as [finding 13](#13-the-add-immediate-is-one-14-bit-field-read-as-four-unrelated-rows)'s
quarters, one opcode nibble over. The remaining displacement is in halfword-1,
weighted 2, 4, 8 from bits 1..=3 and 16, 32, 64, 128 from bits 8..=11; that
part the specification reads correctly.

### a. The loads read one bit of a two-bit field

```
:lh.z eregA, [eregB + imm9] is ... & ins0203=0 & imm0000 ; ... & imm2427 & eregB & imm1619
[ imm9 = (imm0000 << 8) | (imm2427 << 4) | imm1619; ]
```

`imm0000` is `(0,0)` — halfword-0 bit 0 alone. Bit 1 is left unconstrained and
unread, so `0xd52` decodes as `0xd50` and `0xd53` as `0xd51`:

```
  bytes              pi32d / ghidra          llvm-mc
  52 ed 00 00        lh.z r0, [r0 + 0x0]     r0 = h[r0+-512] (u)
  53 ed 00 00        lh.z r0, [r0 + 0x100]   r0 = h[r0+-256] (u)
```

`lh.s` at line 331 is the same constructor with `ins0203=1` and has the same
`imm0000`.

### b. The store's signed field has its sign bit constrained away

```
:sh eregA, [eregB + imm9s] is ... & ins0203=0 & imm0002s ; ... & imm1719 & imm1616=1
[ imm9s = (imm0002s << 8) | (imm2427 << 4) | (imm1719 << 1); ]
```

This one gets the halfword-1 side right — `imm1616=1` pins the store bit and
`imm1719 << 1` reads the rest — and it *declares* a signed displacement. But
`imm0002s` is `(0,2) signed`, so its sign bit is halfword-0 bit 2, and this
constructor's own `ins0203=0` forces that bit to zero. The field can therefore
never be negative:

```
  bytes              pi32d / ghidra          llvm-mc
  52 ed 01 00        sh r0, [r0 + 0x200]     h[r0+-512] = r0
  53 ed 01 00        sh r0, [r0 + 0x300]     h[r0+-256] = r0
```

0, 256, 512, 768 where the vendor has 0, 256, -512, -256 — the upper half off
by 1024. The field wanted is `imm0001s`, `(0,1) signed`, which this
specification already declares and already uses in `jaddr12`.

### c. The signed half has no store at all, and the loads swallow its selector

For `ins0203=1` there is no `sh` constructor. Combined with (a) — the loads
reading `imm1619`, halfword-1 bits 0..=3, *including* bit 0 — every halfword
store in the signed half lists as a load:

```
  bytes              pi32d / ghidra          llvm-mc
  54 ed 01 00        lh.s r0, [r0 + 0x1]     h[r0+0] = r0.h
  56 ed 01 00        lh.s r0, [r0 + 0x1]     h[r0+-512] = r0.h
  d4 ed 01 00        lh.s r0, [r0++=0x1]     h[r0++=0] = r0.h
  d0 ed 01 00        lh.z r0, [r0++=0x1]     h[r0++=0] = r0
```

A read where the program writes, at an odd address a halfword access cannot
have — and the odd displacement is the tell, since `imm1719 << 1` in the store
constructor says the real field is even.

The post-increment rows `0xdd1..=0xdd3` and `0xdd5..=0xdd7` are *not* affected:
this repository's `pi32v2ctl derive` reconstructed them from the vendor
assembler, stores included, so only the two rows the specification itself owns
are wrong there.

Measured, as the share of each opcode's 65,536 halfword-1 values that agree
with `llvm-mc` including operands:

```
$ for h in ed50 ed51 ed52 ed53 ed54 ed55 ed56 ed57; do pi32v2ctl gaps -values -deep 0x$h; done
    ed50  100.0000%     ed54   50.0000%
    ed51  100.0000%     ed55   50.0000%
    ed52    0.3906%     ed56    0.0000%
    ed53    0.3906%     ed57    0.3906%
```

326,912 halfword-1 values across the eight, and the same again at `0xfd5_`,
halfword-0 bit 12 being free.

**Suggested fix.** Three edits, all of them small:

1. In both load constructors, `imm0000` → `imm0001s` and `imm1619` →
   `imm1719`, with the shift the store already uses and `imm1616=0` added:

   ```
   :lh.z eregA, [eregB + imm9s] is ... & imm0001s ; ... & imm1719 & imm1616=0
   [ imm9s = (imm0001s << 8) | (imm2427 << 4) | (imm1719 << 1); ]
   ```

2. In the `sh` constructor, `imm0002s` → `imm0001s`, so the sign bit is bit 1
   rather than the bit `ins0203` has already spent.

3. Add the missing `sh` with `ins0203=1`, writing `eregA:2` the same way.

The post-increment rows at lines 275 and 320 need (1) and (3) too; their
displacement has no high bits, so (2) does not arise.

**Not corrected in `pi32emu`.** Unlike findings 7–15 this is a defect in *which
instruction* an encoding is, not in what a known instruction does, and the
specification does decode these encodings — wrongly — rather than leaving a
gap. This repository's extension layer can fill a gap but cannot replace a
specification form, so closing it needs that mechanism first. `clang
--target=pi32v2` does not reach the wrong half: it emits stores at `0xd50`
and `0xd51`, where the specification is right, and loads with halfword-1 bit 0
clear. The thirty-seed semantic differential therefore stays green either way —
which is the honest limit of a differential whose only program source is one
compiler.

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
