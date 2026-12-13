<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# Changelog

## Unreleased

Closes all but 16 opcodes of the specification's coverage gap by deriving the
missing instruction forms from the vendor assembler and verifying every one of
them. Agreement with the vendor over the whole opcode space goes from **88.10%
to 97.17%**, and the gap itself from 35,703 probes across 6,249 opcodes to
**48 across 16**. The stricter claim, and the one worth quoting: over those
same 393,216 probes, no derived form renders an encoding differently from the
vendor. What remains besides those 16 is the specification's own width
disagreements and over-matches, which no derived form can reach.

### Added

- **`pi32v2ctl disasm`** — disassembles a window of a firmware image **at its
  true load address**, closing [#1](https://github.com/ParkWardRR/pi32v2-toolchain-macos/issues/1).
  `verify -bin` lands a raw blob at address 0, which is right for a boundary
  comparison and useless for reading firmware: every `call` and `goto` resolves
  relative to 0, so no target means anything and a disassembled function cannot
  be matched against a pointer read out of a table in the image. This places
  the bytes with `.incbin` and an `ld.lld` linker script — `llvm-objcopy` is not
  a way in, it rejects `-O elf32-pi32v2` — and does the
  `file_offset = vaddr - load_base` carve itself, since getting that
  subtraction wrong by hand is the other easy way to produce a confident, wrong
  listing. The carve it performed is printed above the listing. `-pi32d`
  decodes with this repository's own disassembler instead, needing no installed
  compiler and printing branch targets as absolute addresses rather than as
  `<.text+offset>`.

  Addresses must be written `0x…`: a bare `0200d9d8` is refused rather than
  read as decimal, and an odd `-at` is warned about, because pi32v2
  instructions are 2, 4 or 6 bytes wide and a listing from a non-boundary is
  fiction rather than one wrong line.

- **`pi32v2ctl members` and `pi32v2ctl cat`** — enumerate a JieLi image's
  members and emit one decoded, closing
  [#2](https://github.com/ParkWardRR/pi32v2-toolchain-macos/issues/2). A string
  or symbol search over a *compressed* member returns silence that is
  indistinguishable from the symbol being absent; that cost two published,
  wrong findings, both traced to the same missed decode step. `members` lists
  every member with its offset, size and attribute byte, descending into
  directory members, and ends by naming each compressed one and printing the
  `cat` command for it. `cat` decodes **by default** — an opt-in flag would
  leave the silent-wrong-answer path as the one you get by typing the obvious
  thing — with `-raw` for the stored bytes.

  The container and the codec are in [`go/internal/jlfs`](go/internal/jlfs).
  Two things there are not obvious and are pinned by tests. An absent flag does
  not mean uncompressed: the updaters inside `ota.bin` are standalone blobs
  with no entry of their own to carry bit 6, so a payload is also recognised
  structurally, by walking its block chain and requiring the descriptors to
  tile it exactly. And compression can *expand*: `uart_update.bin` stores
  17,827 bytes and decodes to 17,676, so any rule based on the output being
  smaller is wrong on real data. The codec is a 32-byte descriptor then a chain
  of separately-sized LZ4 blocks, **linked** — a match reaches back into an
  earlier block's output, so decoding each into a fresh buffer fails at the
  first cross-block match. A decode that does not reach exactly the size the
  header states is an error, never a short buffer returned as success.

  Two traps in the container itself, both now gotchas of their own: 32 zero
  bytes pass every check a JLFS entry has, since CRC-16 of thirty zeros is
  zero, so a zeroed region of flash walks as a run of invented members; and
  taking the first member-list base that parses is wrong, because base `0x20`
  lands on the *second* entry of a list that starts at 0 and yields a list
  silently missing its head.

  Verified against a stock AC791N e-reader image: the member table and both
  CRCs agree with the format description, and the three updater log strings
  whose absence produced the original wrong finding return zero hits on the
  compressed member and are present in the decoded one.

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

  3,671 forms, covering 6,235 of the 6,251 opcodes the specification cannot
  fully decode and 119,950 of the 120,222 (halfword 0, filler) probes it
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
  reject them again for the same reason. Four passes settle the whole space.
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

Over all 65,536 halfword-0 values against six halfword-1 fillers:

| | specification alone | pi32d as shipped |
| --- | ---: | ---: |
| agree | 346,414 (88.10%) | 382,069 (97.17%) |
| width disagree | 96 / 16 opcodes | 96 / 16 opcodes |
| gap | 35,703 / 6,249 opcodes | **48 / 16 opcodes** |
| over-match | 11,003 / 2,000 opcodes | 11,003 / 2,000 opcodes |

The width disagreements and over-matches are untouched, necessarily: in both
the specification *has* a form and decodes, just wrongly, so a derived form is
never reached. Only the gap was ever a gap.

Read the probe figure, not the opcode one. `derive` prints both:

```
verified           3707 forms, covering 6235 of 6251 opcodes (99.7%)
                         and 119950 of 120222 probes (99.8%), in 4 pass(es)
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

More forms were attempted (3,707 verified) than are written (3,671): once the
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

Verified unchanged on the pure path: 88.0976% agreement and 35,703 gap probes,
matching the figures published for v0.2.0 exactly, and `llvm-objdump` and
`pi32d` still agree on all 36 instruction boundaries of the cross-check
sample.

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
