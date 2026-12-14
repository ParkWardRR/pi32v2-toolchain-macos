<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# Changelog

## Unreleased

**The README, restructured — and one number it had been publishing wrong.**

The file had grown by accretion, one appended section per release, so its
order reflected the development history rather than anything a reader needs. It
now opens with what each of the four binaries answers, gathers the four
independent cross-checks under one heading with a summary table, and states the
upstream findings once instead of across two overlapping tables.

Fixed, all found while verifying claims rather than while writing prose:

- **The exhaustive sweep's published verdict counts were stale.** "Not an
  instruction" and "forced 2-byte" were printed as 1,123,971,072 and
  2,962,620,416; the sweep actually produces 1,127,641,088 and 2,958,950,400 —
  3,670,016 encodings had moved between those two categories. The other four
  rows were exact and the total still partitioned 2³², which is why it read as
  consistent.
- **Nothing pinned those counts**, which is why they drifted.
  `the_published_verdict_counts_are_what_the_sweep_produces` now sweeps all 2³²
  and asserts each verdict exactly, in `cargo test --release` (2 s). The only
  other copy of the stale pair was `go/cmd/pi32v2ctl/sweep_test.go`, which
  feeds a frozen report string to the *parser*: it pins the output format and
  can never notice the counters changing underneath it. It now says so.
- **The findings count was wrong in the reader's favour.** The README said
  "sixteen defects, six filed, ten unfiled"; the table has seventeen rows and
  eleven are unfiled, as `docs/UPSTREAM-FINDINGS.md` has recorded all along.
- **The quick start did not work.** It said `cargo build --release` and then
  `./pi32d firmware.bin`, but cargo puts the three Rust binaries in
  `target/release/`, so the first command succeeded and the fourth failed.
- **Attribution of how the findings were found was overstated** — 1c and 7–12
  came out of building the emulator (five of those seven invisible to any
  listing), 13/14a/15 out of the semantic differential, and only 14b and 16 out
  of reading. The README had credited the emulator with all eleven.
- **A self-referential measurement had rotted.** "4 KiB of this README decodes
  at 99.7%" became 99.9% when the README was rewritten, which breaks the point
  it was making — prose no longer ties with compiled code, it *beats* it. Said
  that way now, in the README and in `class.rs`, whose doc comment still
  concluded the opposite.
- **The render benchmark was stale and unsourced.** Published as 24.7
  ns/instruction and 106 MB/s; five runs on the same M4 give 29.9 ns and 94
  MB/s. The old pair's implied bytes-per-instruction matches no committed
  input, so it was taken on a file that no longer exists in the repository. Now
  measured on `crates/pi32v2-fw/testdata/code.bin` with the command quoted, so
  the next reader can reproduce it rather than trust it.
- Smaller: `54 of 256 high bytes instead of 220` one sentence before `54/221`;
  the `$PI32D` lookup described in the wrong order; a six-bit count field
  described as five-bit, and the `iff` form it wrongly accepted described as a
  rotate; `pi32fw base`'s region-selection line missing from a transcript.

Also in `docs/GOTCHAS.md`: "A fixture that pins a format looks exactly like a
test that pins a number", which is how the sweep counts drifted for three
releases with a green suite.

## v0.4.0 — 2026-12-13

**Adds a firmware layer.** The repository could compile pi32v2, disassemble it
and run it. It could not answer the first question a real image asks, which is
not about any instruction: sixteen megabytes arrive off a flash chip, and
*where in them is the code?* `pi32fw` answers that one, and the five that
follow it — what address the image was linked at, what the functions are, what
hardware it talks to and how, what changed since the last dump, and what is
inside the container.

Everything in it is measured against a fixture compiled by the real vendor
`pi32v2-clang`, because the central claim — "this region is compiled pi32v2 and
that one is not" — is exactly the claim a synthetic stand-in cannot test.

Two negative results are load-bearing and are documented as findings rather
than hidden as implementation details. **Entropy cannot find code on this
architecture**, and neither can "does it decode": two-byte forms blanket the
encoding space, so the decoder recognises **82.9%** of a linear sweep over
`/dev/urandom` and **99.7%** of one over this repository's README — the same
figure, to three significant figures, that real vendor-compiled code scores.
And **branch
targets carry no information about the load address**, since every `jaddr`
operand is pc-relative — there is a test named `branch_targets_are_no_help`
that asserts it, because it is the first idea anyone has.

See [docs/FIRMWARE.md](docs/FIRMWARE.md) for the whole layer.

### Added

- **`pi32fw`, a firmware-image analyser**
  ([`crates/pi32v2-fw`](crates/pi32v2-fw), [`crates/pi32v2-fw-cli`](crates/pi32v2-fw-cli))
  — `info · base · map · strings · funcs · callgraph · mmio · diff · unpack ·
  carve · dis`, each with `--json`. No runtime dependencies, like the rest of
  the workspace; the JSON writer is hand-written.

- **Region classification with a null model.** Six measurements — recognition,
  parallel-marking rate, instruction-width mix, boundary lift, mnemonic spread
  and branch-target alignment — of which five are heuristics with a measured
  justification and one is a statistic.

  **Boundary lift** is the statistic. Sweep a region and you have a set of
  instruction boundaries; decode its branches and you have a set of targets. In
  real code every in-region target lands *on* a boundary; in data the two sets
  are unrelated. The naive hit rate does not work — when a sweep is almost all
  two-byte instructions nearly every even address is a boundary, and garbage
  scores 0.93 for arithmetic reasons — so it is divided by boundary *density*,
  the hit rate random targets would achieve. The null model predicts 1.000 for
  anything without real control flow. Measured: **1.408** for vendor-compiled
  code, **0.998** for random bytes. The composite score separates code at
  **0.964** from the best non-code region at **0.527**, which is where the
  threshold has somewhere uncontroversial to sit.

  Reproduce the whole table with
  `cargo test -p pi32v2-fw -- --ignored --nocapture report`. It is printed by a
  test, not typed into the documentation.

- **Load-address recovery by pointer-table self-consistency.** A raw dump says
  nothing about where it was linked, and until you know, every absolute pointer
  in it reads as a wild value. Counting pointer-shaped constants does not work:
  `.bss` pointers outnumber `.rodata` pointers, so the cluster centres on RAM
  and *excludes* the true base — a test named
  `the_immediate_method_alone_is_not_trusted_and_the_test_says_why` pins that
  failure so the documentation cannot drift away from it.

  What works: the relative offsets between string starts are known exactly from
  the bytes, a pointer table holds their absolute addresses, and the gaps must
  match. Indexing those gaps bidirectionally across non-adjacent pairs — the
  linker reorders string literals, so a real table's first gap is frequently
  negative and skips strings — proposes candidate bases, each verified by
  counting how many words of the run land on a string start under it. Pins
  `0x02000120` exactly on the fixture and `0x01ffd120` exactly on a 30 KB
  synthetic image with the code at an arbitrary offset.

- **Function recovery on stripped code.** Recursive descent from given entries,
  ELF symbols (`--elf` takes names and entries only; the bytes analysed stay
  the image's) or the call targets a linear prepass finds. On the fixture's 14
  compiled symbols: **11 of 14 at exact addresses from the prepass alone**, 12
  with `main` seeded, 14 with the symbol table. The two the walk never reaches
  have no direct call to them anywhere in the region — one was inlined at its
  only call site, the other is reached through `main`'s single indirect branch
  — so the test asserts that property rather than a score.

- **Device-protocol recovery, static then dynamic.** `pi32fw mmio` lists the
  pages the code materialises constants pointing into and the image does not
  contain. `pi32emu --trace-mmio` then prints every access a run makes to a
  watched window, and `pi32fw mmio --trace` groups the trace into the
  command/data sequences a bus driver emits.

  The end-to-end test maps *every* candidate window, runs the fixture's panel
  initialisation, derives the command and data registers from the write
  histogram, and asserts the grouped result equals the fixture's `init_seq[]`
  byte for byte — with no hardware present and no register map supplied. There
  is no built-in register map and there will not be one, because every entry in
  it would be a guess; `--map-file` takes yours.

- **Image diffing that survives a relink** — functions matched by an FNV-1a
  fingerprint over the `(mnemonic, length)` sequence, which is invariant under
  relocation, so a moved function reports as *moved* rather than as a rewrite.
  The interesting row is "same shape, different bytes": identical instruction
  sequence, changed constants.

- **Container-directory discovery by over-determination** — `pi32fw unpack`
  searches record strides and field positions, and reports a reading only when
  five independent constraints hold at once across at least three consecutive
  records. Five constraints over three records is enough that a wrong reading
  essentially cannot survive. It is not an unpacker for anybody's format and a
  reading is not a parse; when the records are obfuscated it returns nothing,
  which is the right answer. `-o` extracts, with entry names sanitised before
  they become paths.

- **A watch list in the emulator** ([`crates/pi32v2-emu`](crates/pi32v2-emu))
  — `Emu::watch` and `Emu::watcher`, called on every data access with pc,
  direction, address, width and value. `pi32emu --watch <addr>:<len>` and
  `--trace-mmio` expose it; without `--watch`, the watched windows default to
  the ones `--map` created, which is the useful default for a firmware routine
  whose device window had to be mapped anyway.

- **A firmware-shaped fixture** — [`samples/firmware-shaped.c`](samples/firmware-shaped.c)
  (a bus driver, an init sequence, CRC, a string table, a dense switch, a
  dither table, a ring buffer, a key/value lookup),
  [`samples/build-testdata.sh`](samples/build-testdata.sh) which builds it with
  the pinned vendor compiler, and the committed results under
  `crates/pi32v2-fw/testdata/` with a `MANIFEST` recording compiler version,
  flags, link base, sizes and SHA-256s.

- **[`docs/FIRMWARE.md`](docs/FIRMWARE.md)** — the layer end to end, with every
  number measured rather than quoted and every method that *doesn't* work named
  alongside the test that pins its failure.

### Known-wrong input

Specification finding 16 — the halfword displacement family reading a store as
a load in the signed rows — is documented and deliberately uncorrected, because
fixing it needs the extension layer to be able to *replace* a specification
form rather than only fill a gap. The vendor compiler never emits those
encodings, so the compiled-C differentials stay green, but hand-written
firmware may contain them. Until that is fixed, treat the direction of a
halfword access in a `--trace-mmio` trace as unverified.

### Honesty about what this is

The classifier is a weighted score calibrated against one compiler at one
optimisation level. It will be wrong on hand-written assembly, on a different
compiler, and on anything that has been through a packer. What it is not is a
guess: every threshold has a measurement behind it, every measurement is
reproducible from the committed fixtures by a test in this repository, and the
one case where the first draft asserted something the fixture then disproved —
that compiled code never marks an instruction parallel; it marks 1.6% of them —
is recorded in the module documentation next to the corrected claim.

## v0.3.1 — 2026-12-13

**Four more specification defects, three of them fixed.** v0.3.0 shipped with
fourteen seeds of the semantic differential green. Twenty seeds — 3,471
programs and 47,881 calls — were not: five of them reported 22 disagreements,
across two encodings. Chasing those two led to the `gaps -values` report's long
tail, which had been carrying a third and a fourth defect in plain sight.

### Found upstream

- **The `add` immediate is one 14-bit field read as four unrelated rows**
  (`pi32v2_ins_arithops.sinc:81/:90/:99/:109`, `ins0411 = 0x10..=0x13`). Four
  constructors sit side by side and are the four quarters of a single signed
  fourteen-bit immediate, whose high two bits *are* the low two bits of
  `ins0411`. Three splice or offset correctly. The fourth reaches for the stock
  `imm1627s = (0,11) signed` subtable, which throws away the quarter the row is
  in. Because `sext12(imm)` and `imm - 4096` coincide whenever bit 11 of the
  field is set, the row is accidentally right for half its encodings and off by
  exactly +4096 for the other half:
  `pi32v2ctl gaps -values -deep 0xe130` reports `agree 32768 (50.0000%)`, and
  the same sweep over each of the three siblings reports `100.0000%`. Over all
  sixteen `regA` values that is 524,288 wrong encodings out of 1,048,576. The
  other three uses of `imm1627s` in this specification were swept the same way
  and are genuinely twelve-bit signed fields, so the claim is this one row.
  Real Ghidra reproduces it. Finding 13.

  It had been sitting in `pi32v2ctl gaps -values` as `e130  value 4/6` since
  the first coverage run — one line in a report of several hundred, never
  chased, because a wrong constant in a listing reads as fine. What forced it
  was a generated `r = a - 716`, which `clang -O1` folds into `30 e1 d0 04`:
  the emulator and the host returned different numbers for the same function.

- **`sextra` does not sign-extend** (`pi32v2_ins_logicops.sinc:272`). The
  signed bitfield extract is its unsigned twin's body with one `sext` added,
  and that `sext` does nothing: SLEIGH's `sext` extends to the size its context
  demands, and here the operand is already four bytes and so is the destination
  register. The two constructors therefore compile to the same p-code, and the
  signed extract returns its field zero-extended. The bit that needs extending
  is `len - 1` of the extracted field, which no width in the expression
  mentions.

  Not an inference: `clang -O1` lowers `((a * c) << 4) >> 5` — an arithmetic
  shift in C — to the single instruction `sextra(r0, p:1, l:27)`, so the
  compiler's own choice says it sign-extends. With `a = 1`, `c = -2` the host
  returns -1 and the specification's reading returns `0x07ffffff`. Wrong
  whenever the field's top bit is set, for all 32 positions and all 31
  non-empty lengths. Finding 15, and the second of the two encodings the
  twenty-seed soak caught.

- **A shift count of zero means a full-width shift**
  (`pi32v2_ins_shiftrot.sinc`, all eight single-register shifts). A five-bit
  field cannot express 1..=32, so the hardware spends its zero on the count it
  could not otherwise reach: `llvm-mc` reads `13 a0` as `r3 = r1 << 32` and
  `13 a1` as `r3 = r1 << 1`. All eight constructors read the field raw, so the
  one count that clears the register executes as an identity — and for `qasr`
  the answer is not zero but the sign bit replicated, so an identity is wrong
  in a second way. 256 encodings in group 5 and 2,048 in the four-byte form;
  `gaps -values -deep 0xa000` reports `agree 0 (0.0000%)`. Real Ghidra
  reproduces it. Finding 14a.

  Reading the four four-byte constructors side by side also turned up
  finding 14b: line 89 is declared `:lsl` with a `>>` body and line 179 `:qasl`
  with `s>>`, so 16,384 encodings list as a left shift and execute as a right
  one. `gaps` does not flag that, because it compares extracted operand values
  rather than rendered text.

- **The halfword displacement family reads a store as a load**
  (`pi32v2_ins_loadstore.sinc:285/:331/:650`, and `:275`/`:320`). Found by
  triaging the same `gaps -values` tail. Three causes in one grid: the load
  constructors read `imm0000`, one bit of a two-bit displacement field, so
  `0xd52` decodes as `0xd50`; the `sh` constructor declares a *signed*
  `imm0002s` whose sign bit is halfword-0 bit 2, which its own `ins0203=0`
  pins to zero, so 0/256/512/768 replaces 0/256/-512/-256; and the signed half
  has no `sh` constructor at all while its loads read halfword-1 bit 0 — the
  store selector — as the displacement's low bit. Every halfword store in that
  half therefore lists as a load, at an odd address a halfword access cannot
  have. 326,912 halfword-1 values across eight opcodes, and the same again at
  `0xfd5_`. Real Ghidra reproduces all three. Finding 16.

  **Not corrected in `pi32emu`.** This is a defect in *which instruction* an
  encoding is rather than in what a known instruction does, and the
  specification decodes these encodings — wrongly — rather than leaving a gap,
  so the extension layer cannot reach it: it can fill a gap but not replace a
  specification form. `clang --target=pi32v2` emits its halfword stores at
  `0xd50`/`0xd51`, where the specification is right, so the differential stays
  green either way — which is the honest limit of a differential whose only
  program source is one compiler.

### Fixed

- `pi32emu` runs the vendor's reading for all three, and the specification's
  under `--faithful`. `pi32emu --divergences` now lists **38 forms**, up from
  29 — nine new entries for three defects, because the sweep reports one per
  specification form and the shifts are eight constructors of one mistake.

- Three new tests pin the arithmetic to what was measured:
  `the_add_immediate_is_one_fourteen_bit_field`,
  `a_shift_count_of_zero_shifts_by_the_whole_width` and
  `the_signed_extract_extends_from_the_fields_top_bit`. Each also asserts what
  is *not* claimed — the three correct `add` quarters, every non-zero shift
  count, and `uextra`, which is run through the specification's own p-code in
  the same test and must still produce the unsigned answer.

- **A bug in this repository, not upstream: `pi32d` printed `bitset` with no
  mnemonic.** `pi32v2_ins_bitops.sinc` has `:bitset ...` and `pi32v2.slaspec`
  has a *context variable* also called `bitset`, and `sleigh-mini` resolves
  bare identifiers in a constructor's display against the field, subtable and
  action-target name sets — so the mnemonic resolved to the variable and
  rendered as nothing. Real Ghidra prints `bitset [r0 + 0x0],r0` for
  `66 e8 00 00`; `pi32d` printed ` [r0 + 0x0], r0`. Two forms affected, 32,768
  encodings.

  A root-table constructor's first identifier is its mnemonic and is printed
  text, never an operand — except when it names a *subtable*, which is SLEIGH's
  way of letting one constructor stand for a whole table, and which `parainst`
  and `cdtinst` genuinely use. `resolve_display_operands` now makes exactly
  that distinction, and the committed IR is regenerated. Guarded by
  `a_mnemonic_that_names_a_context_variable_is_still_printed`, which also pins
  `bitclr` next door so an over-applied fix would show, and by
  `no_form_renders_without_a_mnemonic`, which asserts the general invariant
  over every specification form the sweep reaches.

- `a_group_other_than_seven_is_never_claimed` renamed to
  `only_the_three_groups_with_defects_are_claimed` and made exhaustive. It
  probed one halfword-0 pattern per group and passed for groups 0 and 5 by
  landing outside both claims — the reassurance it existed to give, which it
  was not giving. It now sweeps all 8,192 encodings of each unclaimed group.

### Measured

| | v0.3.0, 14 seeds | v0.3.0, 20 seeds | v0.3.1, 30 seeds |
|---|---|---|---|
| programs built both ways | 1,804 | 3,471 | 5,209 |
| calls compared | 24,812 | 47,881 | 71,525 |
| semantic disagreements | 0 | **22, in 5 seeds** | 0 |

The lesson is in the middle column: a differential is only as strong as the
number of seeds it was run with, and "zero disagreements" is a statement about
the programs that were generated, not about the ISA.

## v0.3.0 — 2026-12-13

**Adds an emulator.** `pi32emu` runs pi32v2 code, with semantics generated from
the specification's own p-code — the same SLEIGH bodies Ghidra's decompiler
reads — so the emulator and the disassembler are two views of one extracted IR
rather than two independent readings of an undocumented ISA. `pi32v2ctl exec`
checks it the only way an emulator can be checked: generate C, compile it for
pi32v2 and for this host, run every function both ways with the same arguments,
and require the same answer.

That differential found seven defects in the specification — five of them
invisible to a listing, because the mnemonic and the length are right and only
the *meaning* is wrong — and one in this repository's own decoder that no
amount of text comparison had found. Details under **Found upstream** and
**Fixed** below.

Also closes all but 16 opcodes of the specification's coverage gap by deriving
the missing instruction forms from the vendor assembler and verifying every one
of them. Agreement with the vendor over the whole opcode space goes from **88.10%
to 97.17%**, and the gap itself from 35,871 probes across 6,277 opcodes to
**48 across 16**. The stricter claim, and the one worth quoting: over those
same 393,216 probes, no derived form renders an encoding differently from the
vendor. What remains besides those 16 is the specification's own width
disagreements and over-matches, which no derived form can reach.

### Added

- **`pi32emu`, an emulator**
  ([`crates/pi32v2-emu`](crates/pi32v2-emu), [`crates/pi32v2-emu-cli`](crates/pi32v2-emu-cli))
  — loads an ELF or a raw blob, runs it, and dumps registers, memory or a
  per-instruction trace. The register space is the specification's own, at its
  own offsets; so are the 2/4/6-byte widths, the conditional- and repeat-block
  structures and the delay slots. The 21 `define pcodeop` userops have no
  bodies in the specification, so they are surfaced by name instead of guessed
  at, and an instruction the derived extension layer renders but nothing can
  execute traps as `no semantics` with its text rather than running something
  plausible.

  The semantics are *generated*, not written. `sleigh-mini` now parses the
  p-code bodies and the register-space layout into the IR, and
  `pi32v2-isa/build.rs` emits one `exec` arm per form from them. What is
  hand-written is what SLEIGH expresses as recursion over context registers —
  the register lists — and what the specification gets measurably wrong.

- **`pi32v2ctl exec`, the semantic differential** — generates C, compiles it
  with `clang --target=pi32v2` and for this host, runs each function in
  `pi32emu` and natively with the same arguments, and compares the results.
  Both sides get `-fwrapv`: without it the generated programs overflow signed
  arithmetic, `(r * c) / c` folds to `r` under one optimiser and not the
  other, and the tool reports a disagreement that is nobody's bug. A 64-bit
  division runtime is compiled in, because a missing `__udivdi3` costs every
  probe in the translation unit rather than the one that needed it, and the
  device's mmio window is mapped with `pi32emu --map` so a store to it is a
  store and not a fault.

- **An encoding diagram** ([`docs/img/`](docs/img/), shown in the README) —
  the halfword layout, the prefix-to-group dispatch and one real instruction
  taken apart. pi32v2 has no public documentation, so the one thing a reader
  cannot look up anywhere is the shape of an instruction. Every figure in it is
  measured from the committed IR rather than drawn to look right; the worked
  example is `pi32d`'s own output for `c1 ff 00 80 c0 01`, chosen because
  halfwords 1 and 2 combine into the immediate `0x1c08000` and so *show*
  halfword 2 being pure data instead of asserting it. Light and dark variants
  behind a `<picture>`.

- **[`docs/ISA-COMPARISON.md`](docs/ISA-COMPARISON.md)** — where pi32v2 sits
  among Thumb-2, Blackfin, MSP430, SH-2, RV32IMC, AArch64 and x86-64, written
  to answer "which of my instincts transfer and which mislead" rather than
  "is it ARM". The centrepiece is verified rather than asserted: pi32v2's
  twelve-bit packed immediate is ARM's `ThumbExpandImm`, and all four splat
  cases agree exactly — measured here at halfword 0 `0xe0e0` with payload
  `0xAB`, and read off LLVM's `getT2SOImmValSplatVal`, which cites ARM ARM
  A6.3.2. Recognising that progression is what made finding 1 findable.

  Provenance is kept explicit throughout, because the two halves of the
  comparison have very different standing: every pi32v2 figure is measured
  against the vendor toolchain with a command to reproduce it, while the other
  ISAs come from their manuals. Primary-source verification was attempted and
  mostly failed — vendor PDFs would not yield text — so the four claims that
  were machine-verified are listed with URLs and the rest are marked as not
  re-verified. Two hunches did not survive and are absent as claims: Blackfin's
  register file is R0–R7 plus P0–P5 rather than a flat sixteen, and the
  `reti`/`rete`/`retx`/`rets` naming could not be sourced.

  New measurements made for it: mean instruction length **2.685 bytes** over
  the 148,464-instruction fuzz corpus, and opcode-space utilisation of
  **74.15%** of halfword-0 values under the specification alone, **83.23%**
  with the derived layer.

- **Two gotchas from using this toolchain on a real firmware trace**
  ([`docs/GOTCHAS.md`](docs/GOTCHAS.md)). First, a recipe for disassembling a
  raw firmware window **at its true load address** — `.incbin` plus an `ld.lld`
  linker script — because the existing `.byte`-reassembly remedy lands the blob
  at address 0, where every `call` target is meaningless and a function cannot
  be matched against a pointer read out of the image. `llvm-objcopy` is not an
  alternative: it rejects `-O elf32-pi32v2`. Second, that a compressed firmware
  member (JieLi flags bit `0x40` — typically the SPL and the OTA updaters, but
  not the app) answers a string search with silence that is indistinguishable
  from absence; enumerate members, check the flag, search the decoded form.

- **`pi32v2ctl derive`** — reconstructs instruction forms for the opcodes the
  SLEIGH specification has no form for, by probing the vendor assembler one
  encoding bit at a time: flip a bit, see which rendered operand moved and by
  how much, and that is the bit's weight in that operand's field. Fields are
  recorded as a map from bit to weight rather than a `lo..hi` range, because
  pi32v2 does not always lay an operand out contiguously — the rotate count in
  `r_r <>= n` is six bits split across halfword 1 bits 0..3 and 8..9.

  3,918 forms, covering 6,758 of the 6,774 opcodes the specification cannot
  fully decode and 386,200 of the 386,662 (halfword 0, filler) probes it
  fails.

- **A register-list operand model.** `{r15, r13, r5-r0} = [r0++]` holds a
  16-bit bitmap, one bit per register, printed in descending order with runs of
  three or more collapsed into a range and `rets` and friends named rather than
  numbered. This model fails differently from the others: a bitmap derives and
  verifies perfectly well as a linear field with its halfword pinned as opcode
  bits. It is simply one form per bitmap, and there are 65,536 of those.
  Modelling the spelling rather than the value turns the `0xeb30`–`0xeb7f`
  block from 65,536 forms into one. The renderer exists twice, in Go for
  derivation and in Rust for decoding, and `reglist_test.go` pins it against 32
  renderings read off the vendor assembler — including the run-length 2-vs-3
  boundary, where the vendor switches from `r5, r4` to `r5-r3`.

- **Nothing is accepted on the strength of the derivation.** Single-bit
  probing describes each bit in isolation, which is a complete description
  only if the bits are independent, and nothing promises that for an
  undocumented ISA. Every form must therefore reproduce the oracle's exact
  output on random encodings it was *not* derived from, with many bits set at
  once. A form that fails is absent rather than guessed. Checked at 512
  samples per form across three seeds — 317,692 probes each — as well as the
  256 used for the committed table.

- **`pi32d --pure-sleigh`** — decode with the specification alone. The default
  now includes the derived forms, so this is what to use whenever the output
  has to match Ghidra. `--xcheck` is pure whatever the flag says, since it
  exists only for that comparison.

- **`pi32v2ctl gaps -pure`** — defaults to true, measuring the specification;
  `-pure=false` measures `pi32d` as shipped.

### Fixed

- **Forms were ranked by how many bits they constrain, where SLEIGH ranks them
  by *specialization*.** Bit count is a total order and specialization is only
  a partial one: pattern A beats pattern B when A constrains every bit B does
  to the same value and at least one more, and two patterns that constrain
  disjoint bits are not ordered at all — SLEIGH leaves those in source order.
  Counting bits invents an order between unrelated patterns, and gets it wrong
  whenever the more specific pattern happens to constrain fewer bits.

  The cost was 422 of the 1,792 compare-and-branch encodings at `ins0712`
  48..=61: `jmz` constrains 12 bits and the general `ldw` form it has to beat
  constrains 13, so `jmz` lost and a conditional branch disassembled as a load.
  This looked for a while like a 358-encoding upstream mis-decode — until
  `verify -with-ghidra` showed Ghidra reading every one of them correctly,
  which is what makes it a bug here rather than upstream. The whole
  extension-layer workaround built for it was removed.

  The ranking is now a stable topological sort (Kahn's algorithm, earliest
  defined among the forms with no remaining predecessor) over the
  specialization relation. Two traps inside that, both hit on the way:
  insertion sort is not a topological sort — "insert each form before the
  first one it specializes" fixes the direct pair and reorders an unrelated
  third — and the group is part of the pattern, so a `specializes` that
  ignores it invents edges across groups and delays `jb` past `ldw`. See
  [docs/GOTCHAS.md](docs/GOTCHAS.md). The blast radius was measured before the
  change rather than after: 29 of 4,041 random encodings moved, all in one
  family, and a 2,827-row Ghidra regression after it shows 7 cosmetic
  pre-existing mismatches and 0 substantive.

- **`pi32v2ctl exec` compiled the host side with signed overflow left
  undefined.** The generated C does arithmetic on random inputs, so a program
  that overflows a signed `int` is comparing two compilers rather than a
  compiler and an emulator. Both sides now get `-fwrapv`.
  `arith2([32 -2147483648])` is the case that forced it.

- **`derive` searched too narrow a slice of halfword 1 to find whole
  addressing modes.** It shared `gaps`' six fillers, which reach halfword 1's
  low-nibble selector values 2 and 3 only through `0xaaaa` and `0xffff` — and
  those set every other bit too. Where the hardware only accepts a mode with
  some of those bits clear, the oracle rejects the probe, the opcode never
  becomes a candidate, and a form that derives cleanly is never attempted.

  The double-word register-offset store at `0xec58` was invisible for exactly
  that reason: the vendor rejects both `0xec58:ffff` and `0xec58:5555`, while
  `0xec58:0003` decodes without trouble.

  `derive` now sweeps the whole low nibble on top of the six — group-7 blocks
  put mode and shift selectors in those four bits — which takes the table from
  1601 forms to 3700 and the run from 17s to 54s. `gaps` keeps the original six
  deliberately: its percentages are a published baseline that has been quoted
  upstream, and widening the sample would silently move every one of them.

- **Verification sampled randomly and so missed the values the operand models
  exist for.** A count field holding 1..2^w spells 2^w as zero, which is the
  one value the linear model gets wrong — and a five-bit field is zero in one
  encoding of 32, so 64 random draws miss it often enough to matter. The
  read-modify-write block's four shift forms are the proof: `<<=`, `>>=` and
  `>>>=` all came out with the count correctly modelled, and `<<<=` came out as
  a plain linear field with identical weights, so `6c e8 01 00` rendered
  `[r0+0x0] <<<= 0x0` where the vendor says `[r0+0] <<<= 32`. Nothing
  distinguished the four but which encodings the sampler drew.

  Verification now drives each field to all-clear and all-set on top of the
  random draws, one field at a time so the counterexample stays legible. A
  rejected *boundary* is skipped rather than failed, unlike a rejected random
  sample: plenty of sound forms have a corner the hardware does not accept, and
  the mask-too-wide check belongs on a fair draw from what the form claims.

  This cost 16 opcodes of coverage, all of `0xea10`–`0xea1f`, whose forms had
  been accepted on exactly that luck and would have rendered a bit-test as a
  block opener. A missing form is better than a confident wrong one.

- **One pass of derivation could not cover a rendering reachable from two
  disjoint cubes.** A pass produces at most one form per (rendering, cube),
  derived from one filler the oracle was seen to decode that cube under.
  Derivation then narrows the form onto whichever cube of the selector field
  that filler landed in, and every other filler rendering the same way is left
  with no form at all.

  The vector compares are the clear case: a four-bit condition in halfword 1
  selects the operator, and the six values it has no name for all print `??` —
  in two disjoint groups, 4..7 and 14..15. Deriving from condition 15 fixes the
  bits separating {6,7,14,15} from the named operators around them, and
  conditions 4 and 5 then match nothing. 8,192 of `0xe538`'s 65,536 halfword-1
  values, exactly one eighth, had no form.

  `derive` now iterates: after each pass it re-derives from the probes the
  accepted forms miss, from a base inside the part that was left out. Probes
  whose opcode has no form at all are excluded, since re-deriving those would
  reject them again for the same reason. Five passes settle the whole space.
  This also picked up `iff (rX != rY)`, which the previous entry recorded as
  the one form in the space that was not derivable: a second pass starting from
  a different filler splits the shared cube that the first could not.

- **`derive` reported only the flattering one of its two coverage figures.** It
  printed opcodes covered — an opcode counts once any form matches its
  halfword 0 — and so read **6,251 of 6,251 (100.0%)** while 127 opcodes still
  had gap probes, because a form narrowed during derivation covers its opcode
  without covering every encoding of it. The probe figure is now printed beside
  it, in both the run summary and the `derived.ext` header, with a note on
  which is the stricter. This is the third member of a family of bugs in this
  release, all of them a count compared against the wrong denominator.

- **Two places called a probe count an opcode count.** `Result.Candidates` is
  one per (halfword 0, filler) pair, and both its doc comment and the
  `derived.ext` header described it as halfword-0 values — so the header
  claimed "6251 of 120222 coverable halfword-0 values", comparing opcodes
  against probes. Same class of error as the coverage ratio fixed earlier in
  this entry; the header now reports both numbers under their own names.

### Measured

The emulator against the vendor's own compiler, over fourteen seeds:

| | |
| --- | ---: |
| programs built for both targets | 1,804 |
| calls compared | 24,812 |
| calls that trapped | 10 |
| semantic disagreements | **0** |

Decoding, over all 65,536 halfword-0 values against six halfword-1 fillers:

| | specification alone | pi32d as shipped |
| --- | ---: | ---: |
| agree | 346,414 (88.10%) | 382,069 (97.17%) |
| width disagree | 96 / 16 opcodes | 96 / 16 opcodes |
| gap | 35,871 / 6,277 opcodes | **48 / 16 opcodes** |
| over-match | 10,835 / 1,972 opcodes | 11,003 / 2,000 opcodes |

The width disagreements are untouched, necessarily: there the specification
*has* a form and decodes, just at the wrong length, so a derived form is never
reached. Only the gap was ever a gap. The over-match column moves by 28
opcodes, the parallel-prefixed register lists the widened-guard pass follows
into group 0; see
[docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md#results).

Read the probe figure, not the opcode one. `derive` prints both:

```
verified           3954 forms, covering 6758 of 6774 opcodes (99.8%)
                         and 386200 of 386662 probes (99.9%), in 5 pass(es)
```

An opcode counts as covered once any form matches its halfword 0; a probe
counts only if the exact encoding the oracle was seen to decode would be
decoded. The first read a flat 100% for a while, when 127 opcodes still had
gap probes.

`gaps -deep 0x<hw0>` sweeps all 65,536 halfword-1 values for one opcode and is
the only measurement here that settles a block exhaustively rather than by
sample. Zero gap probes, of 65,536, for every block that needed new machinery
this release:

| opcode | what it is |
| --- | --- |
| `0xec58` `0xec59` `0xec5c` `0xec5e` | double-word load/store, found by the wider filler sweep |
| `0xe538` | vector compare, the disjoint `??` condition cubes |
| `0xeb10` `0xe8d1` | register lists, one form per instruction instead of 65,536 |

The exception is `0xea10`–`0xea1f`, the 16 opcodes still in the gap. Three
instructions share that cube, and what separates two of them is whether a
five-bit block count is *non-zero* — five cubes, not one, and a form is a mask
and a value over bits. See
[docs/SPEC-COVERAGE.md](docs/SPEC-COVERAGE.md#the-one-cube-that-cannot-be-split).

More forms were attempted (3,954 verified) than are written (3,918): once the
bitmap halfword is free, every candidate for one list instruction derives the
identical form, so the table is deduplicated on everything but the evidence.

### Found upstream

- **`packedimm12` decodes two of its four selectors wrong.** The
  specification's twelve-bit expanded immediate is ARM's `ThumbExpandImm`, and
  it mislabels one case: selector 1 carries the value belonging to selector 2,
  and selector 2 has no production at all. So an encoding with selector 1
  disassembles to the wrong constant, and one with selector 2 does not
  disassemble. Measured at halfword 0 `0xef80` with the byte `0xAB`, the
  hardware gives `0xAB`, `0xAB00AB`, `0xAB00AB00`, `0xABABABAB`; the
  specification gives `0xAB`, `0xAB00AB00`, nothing, `0xABABABAB`.

  `notpackedimm12` repeats both mistakes, and separately complements twice —
  once in the disassembly action and again in the p-code — for five of its six
  productions, so its listing and its semantics disagree about what the
  instruction does. The sixth complements once. At most one of those can be
  intended.

  This was found by the derivation failing: the expanded immediate was the one
  thing in the ISA that would not fit a linear field model, and reading the
  specification's own definition of it did not match the hardware either.

- **The same off-by-one-byte splice in a third place** (`pi32v2_ins_move.sinc:109`).
  The inline `bitmask` action in `mov eregA, #bitmask` places the eight-bit
  payload at bits 24 and 8 where the vendor places it at 16 and 0, so selector
  1 produces selector 2's constant — a factor of 256 on every constant the
  form loads. Witness `60 e0 04 31`: the specification says `#0x4000400`, the
  vendor says `0x40004`. 4 of the 64 swept encodings disagree.

- **The carry flag is never produced, and `addc`/`subc` never read it.** No
  form in the specification writes a carry out, so `addc` and `subc` are
  identical to `add` and `sub` and multi-word arithmetic silently loses the
  chain. Witnesses `b8 e0 00 21` and `b8 e0 02 21`.

- **The four-byte bit test reads a mask where the hardware has a bit index**
  (`pi32v2_ins_progflow.sinc:675`). Witness `50 e8 09 00`: the specification
  tests `r0 & 9`, the vendor tests bit 9.

- **`jbe` renders `<=` and executes `>=`** (`pi32v2_ins_progflow.sinc:237`).
  Its body is a copy of `jae`'s at line 215, so a loop bounded above reads
  correctly and runs inverted — for every input but equality. Witness
  `c0 fc 08 5c`.

- **`je` zero-extends an immediate its `jne` sibling sign-extends**
  (`pi32v2_ins_progflow.sinc:190`), reading the high three bits through
  `imm0406` where line 251 reads `imm0406s`. 64 of the row's 128 encodings are
  affected: every one with bit 9 of the immediate set. `if (a == -1504)` in a
  generated program is what found it. Witness `40 f8 08 5c`.

- **Every register-list row is missing one of its two productions**
  (`pi32v2_ins_stack.sinc` 229, 242, 265, 276, 288). The list shape is chosen
  by the instruction's low nibble — count down to r3, or up from r4 — and each
  of the five rows specifies only one, so 37 encodings have no form at all and
  Ghidra decodes nothing for any of them, confirmed instruction by instruction
  with `verify -with-ghidra`. `clang --target=pi32v2 -O1` opens any function
  that uses r4 upwards with one of these. Row `0x46_` adds a second cause: its
  one production carries `ins0003 > 0`, so `[--sp] = {r3-r0}` falls through it
  while its `pop` twin decodes.

- **The `…reglist4` pop unwinds a frame in the order that scrambles it**
  (`pi32v2_ins_stack.sinc` 127 and 229). `pshrl4` and `poprl4` recurse the
  same way, so the register a push stores first — at the highest address — is
  the one the pop reads first, from the lowest. Row `0x43_` repeats the
  mistake for `rets`, which it pops before the list rather than after, where
  the specification's own `poppcregs` pops `pc` after it. A prologue and
  epilogue pair rotates its registers instead of restoring them; measured with
  `75 04` then `35 04`.

### Fixed

- **Hex immediates were spelled with the wrong case**, which had been
  silently rejecting correct derived forms: a form rendering `0x1ee000`
  against an oracle saying `0x1EE000` looks like a derivation failure and is
  the same number. Measured over all 65,536 halfword-0 values against four
  fillers: 2124 hex literals with a letter digit, every one uppercase, never a
  `0X` prefix.

- **Derivation coverage was reported as a sum of per-form member counts**,
  which double-counts two forms split apart on a bit of halfword 1 and
  over-counts a form narrowed during derivation. One run reported covering
  101.2% of its own candidates. It is now a union over the candidate set.

- **The coverage ratio divided opcodes by probes.** Candidates are one per
  (halfword 0, filler) pair; both sides of the ratio now count opcodes.

- **`pi32v2ctl derive` would have read its own output as specification
  coverage** on a second run, because it asks `pi32d --classify` what the
  specification can decode and the default `pi32d` now answers for the
  extensions too. It passes `--pure-sleigh` explicitly.

### Provenance

The derived forms are *not* the specification, and a listing made with them is
not a faithful rendering of it. They live in a separate table, are consulted
only after every specification form has been rejected, and
`extensions_never_change_a_specification_decode` checks that over all 65,536
halfword-0 values against four fillers: wherever the specification has an
answer, the two decoders must produce an identical `Insn`. A companion test
requires the extensions to fire somewhere, so the first cannot pass by the
table being empty.

Every form in `crates/pi32v2-isa/extensions/derived.ext` carries the encoding
it was derived from, what the oracle said about that encoding, and how many
random encodings its rendering was checked against.

Verified unchanged on the pure path: 88.0976% agreement, matching the figure
published for v0.2.0 exactly, and `llvm-objdump` and
`pi32d` still agree on all 36 instruction boundaries of the cross-check
sample.

Where this was tested: the authoritative `cargo test --workspace` (246 tests),
`cargo clippy -D warnings`, `gofmt`, `go vet` and `go test ./...` (111 tests)
all ran on the project's Linux build host, the Go side inside a rootless
`golang:1.25` container. Everything that cannot run there stayed on an Apple
Silicon Mac and is marked as such: the `llvm-mc` oracle is a macOS-arm64 build
of the vendor toolchain, Ghidra headless is installed locally for the third
opinion, and the Metal sweep and the NEON paths are Apple-only by
construction.

## v0.2.0 — 2026-12-12

Measures how complete the ISA specification actually is, and hardens the
install path. Prebuilt binaries for macOS arm64 and Linux x64 ship with this
release.

### Added

- **`pi32v2ctl gaps`** — measures how much of the instruction set the SLEIGH
  specification actually covers, by submitting the opcode space itself to
  llvm-mc and comparing verdicts encoding by encoding. Where `verify` asks
  "is a listing of this firmware correct" and `fuzz` widens that to randomly
  generated programs, this asks "what does the specification not know about",
  over all 65,536 halfword-0 values rather than over whatever a compiler
  happened to emit. 393,216 probes in 4.3 s.

  `-deep` then exhausts halfword 1 for a single opcode, all 65,536 values.
  `-dump` prints every probe's two verdicts including the agreements, which is
  what deriving a replacement form needs.

- **`pi32d --classify`** — classifies encodings read one per line from stdin,
  each independently at offset 0. The listing modes walk a stream and so
  cannot answer "is *this* encoding an instruction" one encoding at a time,
  which is what a per-encoding comparison against another disassembler needs.

- **`internal/oracle`** — runs llvm-mc as a bulk disassembly oracle, with the
  stream accounting that makes its answers attributable. See below.

- **`docs/SPEC-COVERAGE.md`** — the measurement, what it covers, what it does
  not, and the evidence that the defects it finds are upstream.

### Measured

The specification and the vendor's own disassembler agree on **88.1%** of the
393,216 encodings probed. Grouped by instruction form, it is missing 1,742
distinct instructions, over-accepts 206, and disagrees about the *length* of
4 forms across 16 opcodes.

The length disagreements are the serious ones, because a wrong length shifts
every byte that follows rather than mangling one line. All 16 are in the
`0xff__` conditional-branch block, and `-deep` shows each of them never agrees
with the vendor for **any** halfword-1 value: 1,048,576 encodings read wrongly
in total. The cause is that the specification's branch table has productions
for only 8 of the 16 condition codes, and an over-permissive 4-byte
`or [regA+offset], #imm` form matches wherever it has none.

Real Ghidra, verified to hash-match the same specification commit, agrees with
pi32d on all 9,395 boundaries they both decode on a blob of one representative
per form — which is what establishes these as defects in the specification
rather than in this repository's extractor.

This supersedes the "58 uncovered opcodes" figure from differential fuzzing.
That was never a measurement; it was however many the fuzzer happened to
reach.

### Fixed

- `pi32d --classify`'s hole, truncated, malformed and empty lines put the
  verdict in the text field and left field 3 empty, so a reader indexing by
  position read `""` as the verdict. Every line now has five fields whatever
  the verdict, pinned by a test.

### Gotchas found

- `llvm-mc --disassemble` reads its whole input as **one continuous byte
  stream**. Newlines are whitespace between hex bytes, surviving only as a
  warning's line number, so two bytes on one line and two on the next decode
  as one four-byte instruction. "One probe per line" does not isolate probes.
  Probes now go in fixed 12-byte zero-padded slots — zeros decode as two-byte
  `nop`s, so the stream realigns — and the parser replays the stream from byte
  zero to *check* that every slot boundary was landed on, rather than trusting
  it.

- Sending llvm-mc's stderr to `/dev/null` loses the two-byte skip for each
  rejected encoding and misattributes every decode after the first rejection.
  Two hand-rolled attempts at mapping the `0xff__` block produced two
  different and equally wrong answers this way before the work went through
  the checked path.

### Security

The install path downloads and unpacks a compiler, and had no tests. It now
has 24, and writing them found three real problems:

- **`SafeJoin` was decorative.** Its doc comment said it guarded extraction;
  nothing on the extraction path called it, which shells out to `tar -xf` and
  left containment to whichever tar the host ships. bsdtar does refuse `..`
  entries and exit non-zero, so a hostile archive already aborted the install
  on macOS — verified rather than assumed — but that is one implementation's
  behaviour. The entry list is now read with `tar -tf` and every name goes
  through `SafeJoin` *before* anything is written, so extraction only begins
  if the whole archive is contained. One extra decompression pass, 1.14 s on
  the real 34 MB archive.

- **Symlinks were unchecked.** An entry can be contained and still point
  outside, and `tar -tf` does not report link targets. `auditSymlinks` now
  walks the result and rejects any link resolving outside the install
  directory. The real toolchain's 24 internal links are accepted.

- **The download cache was not keyed by release.** Asset names carry the
  version, not the release, so `LLVM_REL=<other>` was a silent no-op: the
  cached archive matched the expected name, and the previous release's
  `SHA256SUMS` then verified it. Downloads now live under
  `$PREFIX/downloads/<release>/`.

Redirects are also now followed only to HTTPS — Go's default policy would
follow one down to plain HTTP — and downloads are capped at 1 GiB.

### Binaries

`pi32d` and `pi32v2ctl` for macOS arm64 and Linux x64, as a tarball per
platform with `SHA256SUMS`. Both pairs were built and tested on their own
platform: the Linux pair on an x86-64 host, where `pi32d --spec` reports
`neon paths scalar` and produces byte-identical decode tables (322 forms,
3482 candidates) to the Apple Silicon build.

## v0.1.0 — 2026-12-11

First release. The repository went from three shell/Python/Java scripts to a
native disassembler generated from the ISA specification, and the evidence
that it is correct went from 36 instructions to 4.29 billion encodings.

### The headline

`pi32d`, a pi32v2 disassembler whose decode tables are **generated from**
Quarkslab's `ghidra-jieli` SLEIGH specification at build time. The
cross-check that used to take 4.5 seconds of Ghidra headless now takes
**2.2 ms** with no JVM, no 400 MB processor module and no project directory.

### Added

- **`sleigh-mini`** — a parser for the SLEIGH subset a disassembler needs:
  tokens, bitfields, `attach variables`, the context register, patterns,
  recursive subtables, and disassembly-action blocks. Extracts all **326**
  forms in the pi32v2 specification with none unaccounted for, and records
  every construct it declined, with a reason.
- **`pi32v2-isa`** — `build.rs` turns the extracted IR into decode tables, a
  bucket index, and one render arm per form carrying its SLEIGH source line.
  The IR is committed, so `cargo build` needs no Ghidra, no JVM and no
  network.
- **`pi32v2-dis`** — the decoder. Group dispatch, bucketed candidate matching,
  subtable guards, if/else block framing, and the exhaustive sweep.
- **ARM NEON paths** for candidate matching (`vld1q_u16` + `vceqq_u16` +
  `vshrn_n_u16` to test eight forms at once) and hex formatting (`vqtbl1q_u8`,
  `vst2q_u8`), with scalar fallbacks and tests that the two agree over all
  65,536 halfwords.
- **`pi32d`** — listing, `--xcheck`, `--stats`, `--sync`, `--bench`,
  `--sweep`, `--spec`, `--sources`, `--export-tables`.
- **`pi32v2ctl`** (Go, **zero third-party dependencies**) — `setup`,
  `doctor`, `verify`, `fuzz`, `sweep`, `bench`.
- **Differential fuzzer** — generates C, compiles it with the vendor's own
  `clang` at random optimisation levels, compares `pi32d` against
  `llvm-objdump`. **302,848 instructions across three seeds, 0 decoder
  disagreements.**
- **Exhaustive encoding-space sweep**, on the CPU and in **Metal**, with the
  GPU result cross-checked against the CPU one counter by counter.
  4,294,967,296 encodings: CPU 1.75 s, GPU 0.49 s on an M4.
- **`tests/corpus/`** — committed reproducers, each documented.
- CI on macOS arm64 (NEON + Metal) and Linux x64 (scalar fallbacks), each
  asserting it got the code path it was added for.

### Fixed

Three real decoder bugs, all found by differential fuzzing and none reachable
from the original 36-instruction sample:

- **Subtable-contributed halfwords were invisible to length resolution**, so
  `call jaddr23` decoded as 2 bytes instead of 4 and `call jaddr32` as 4
  instead of 6. Fixing it also needed a recursion guard, because
  `pshmapregs` is self-referential.
- **A form's own constraints are not always enough to reject an encoding.**
  `or [eregA+offset], #packedimm12` constrains halfword 1 only *through* the
  `packedimm12` subtable, which has no production for every bit pattern.
  Forms now carry guards: the disjunction of the invoked subtable's
  productions. Without this, `0c ff 3f 02` decoded as an `or` that Ghidra
  does not recognise at all, desynchronising everything after it.
- **`verify -bin` never worked**, because it passed `-b binary` to
  `llvm-objdump` — a GNU objdump flag this LLVM does not have.

And one hole in the verification itself:

- **The Ghidra comparison's premise was unchecked.** `git rev-parse HEAD` in
  the installed module directory returned a Homebrew commit, because the
  module is not a checkout and git walked up to the enclosing repository. The
  assumption held when tested — all 12 specification sources hash-identical —
  but it had never been tested. `pi32v2ctl doctor` now hashes them, and
  `verify -with-ghidra` refuses to run against a module that does not match.

### Removed

- `setup.sh` and `verify.sh`. Replaced by `pi32v2ctl setup` and
  `pi32v2ctl verify`.
- A length prefilter that was never shipped. Mapping a halfword's high byte to
  an instruction length when all candidate forms agree looked like a free 3×
  on bulk scanning, and is unsound: an encoding matching *no* form is 2 bytes.
  A test caught it (`0xe020`: hint 4, actual 2). The sound rule covers 54 of
  256 high bytes instead of 220, which is not worth a fast path. Both numbers
  are pinned by a test so it cannot come back.

`ghidra/DumpAsm.java` stays. It is the only Java left, it is on the optional
third-opinion path, and Ghidra is Java regardless.

### Findings for upstream

All upstream observations, not bugs here; `pi32d` reproduces the
specification faithfully in each case.

- **1 unreachable form** — `sub regAl, regBl, regCxl is group=6`
  (`pi32v2_ins_para_arithops.sinc:11`), the specification's only parallel
  arithmetic form. Nothing can select it: `parainst` assigns `group=0` for
  prefix 6 and never 6. Found by sweeping the whole encoding space.
- **1 over-match** — halfword `0xff0c` matches `or [eregA+offset],
  #packedimm12` as 4 bytes where the vendor reads a 6-byte signed
  compare-and-branch. Verified against Ghidra on 9 encodings.
- **58 coverage gaps** — opcodes the vendor's own compiler emits that have no
  form in the specification at all.

### Known limitations

- No C ABI. It was on the plan and nothing needs it; shipping an unused FFI
  surface would mean a stable layout to maintain for no caller.
- The sweep holds halfword 2 at zero. That is exhaustive rather than a
  sample only because no form constrains it — a test asserts this, and if
  upstream adds such a form the claim fails loudly rather than silently.
- Only macOS arm64 is fully exercised. Linux x64 is built and tested in CI
  for its scalar paths; other hosts are untested, not known-broken.
