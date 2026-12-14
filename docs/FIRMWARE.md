<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->
# Working on a firmware image

A disassembler answers "what is this instruction". A firmware image asks a
different set of questions first, and none of them are about one instruction:

- Sixteen megabytes arrived off a flash chip. **Where in them is the code?**
- Found it. **What address was it linked at?** Nothing in the bytes says so,
  and every absolute pointer in the image is wrong until you know.
- **What are the functions?** The image is stripped; there is no symbol table.
- **What hardware does it talk to, and how?** There is no register map for
  this SoC family, and no datasheet.
- **What changed between this dump and the one from before the update?**

`pi32fw` answers those. It is the layer above `pi32d`: the disassembler is its
instrument, not its output. Everything here is static analysis of bytes, plus
one optional dynamic step that runs the code in `pi32emu` to watch what it
does to a device window.

```sh
cargo build --release          # builds pi32d, pi32emu and pi32fw
./target/release/pi32fw info firmware.bin
```

`pi32fw --help` lists every subcommand and option. `--json` on any of them
emits the same analysis as machine-readable output.

---

## 1. Finding the code

> `pi32fw info` · `pi32fw map` · `crates/pi32v2-fw/src/class.rs`

### Why the obvious methods fail

**Entropy does not work.** Compiled pi32v2 code, a zlib stream, and a
scrambled region all sit in the same entropy band — and those three are
exactly the things you most want to tell apart.

**"Does it decode?" does not work either**, and this one is worth measuring
rather than asserting. Two-byte forms blanket this ISA's encoding space, and a
region of printable text is a region of bytes in the range the common
load/store forms occupy, so almost everything decodes:

```sh
head -c 4096 /dev/urandom | pi32fw map - --window 4096
head -c 4096 README.md    | pi32fw map - --window 4096
```

| fed to the decoder | instructions it recognises |
|---|---|
| 4 KiB of `/dev/urandom` | **82.9%** |
| 4 KiB of NUL-separated log strings (the `text` fixture) | **96.4%** |
| 4 KiB of this repository's README | **99.7%** |
| real vendor-compiled code | **99.7%** |

English prose and real compiled code score the same to three significant
figures. A region at 0.83 recognition is not code; above that, recognition
tells you nothing. It is nearly free on this architecture, and it is not
evidence.

### What is evidence

Six measurements, weighted. Five are heuristics with a measured
justification; one is a statistic with a null model.

1. **Recognition** (0.20) — the floor test above.
2. **Parallel marking rate** (0.20) — a `prefix` of 6 makes a group-0
   instruction parallel, so one first-halfword value in eight is marked and
   random bytes come out marked at **14%**. The vendor compiler *does* use
   parallel issue, but sparingly: **1.6%** of the reference fixture. So this
   is scored as a band, not as a presence test.
3. **Width mix** (0.20) — real code is a mixture (64% two-byte, 31%
   four-byte, 5% six-byte on the fixture). Garbage sweeps almost entirely
   two-byte — random 92%, ASCII text 100% — because the longer forms have
   more constrained bits to satisfy.
4. **Boundary lift** (0.20) — below.
5. **Mnemonic spread** (0.10) — normalised entropy of the mnemonic
   histogram. ASCII text decodes to a handful of mnemonics over and over
   (`lw` was 43% of one sample); code spreads out.
6. **Target alignment** (0.10) — seven of the eight `jaddr` operands shift
   their displacement left by one and so cannot produce an odd address. An
   odd branch target is a decoding of something that is not a branch.

### Boundary lift

The one component that is not a threshold somebody liked.

Sweep a region linearly and you get a set of instruction boundaries. Decode
its branches and you get a set of targets. In real code, every target landing
inside the region lands **on** one of those boundaries — that is what it means
for the sweep to have recovered the real instruction stream. In data the two
sets are unrelated.

The naive statistic — "what fraction of in-region targets hit a boundary" —
does not work, and it looks like it should. When a sweep is almost all
two-byte instructions, almost every even address *is* a boundary, so garbage
scores 0.93 for arithmetic reasons that have nothing to do with control flow.
So divide by that. Boundary **density** is the fraction of the region's even
addresses that are boundaries, which is the hit rate you would expect from
targets thrown at random:

```text
lift = hit_rate / density
```

Code lifts above 1. Data sits at 1 by construction, whatever its width mix.

### What it measures

Reproduce this table with
`cargo test -p pi32v2-fw -- --ignored --nocapture report`. It is printed by
the test, not typed in from memory.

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

Three rows reward a second reading. Recognition runs 0.83–1.00 across every
region *including the ones that are definitely not code* — the case for not
trusting it. Boundary lift is **1.408** for code and **0.998** for random
bytes: the null model predicted 1.000 for anything without real control flow,
and 0.998 came back — the case for trusting *it*. And the gap between code at
0.964 and the best non-code region at 0.527 leaves the threshold somewhere
uncontroversial to sit.

Classes are `code`, `data`, `text`, `opaque` (high-entropy: compressed,
encrypted or scrambled), `zero` and `erased` (`0xFF` fill). The order of the
tests matters: zero-fill decodes to a perfect run of `nop`, so the fill test
runs before the code test.

---

## 2. Finding the load address

> `pi32fw base` · `crates/pi32v2-fw/src/loadaddr.rs`

A raw dump has no base address. Until you have one, every absolute pointer
reads as a wild value and no string reference resolves.

**Branch targets are no help.** Every `jaddr` operand on this ISA is
pc-relative, so the same code decodes identically at every base. There is a
test named `branch_targets_are_no_help` that asserts exactly this, because it
is the first idea anyone has.

**Counting pointer-shaped constants is not enough either.** The obvious
method — collect every materialised constant, find the interval they cluster
in — is defeated by `.bss`: RAM pointers outnumber `.rodata` pointers, so the
cluster centres on RAM and excludes the true base. A test named
`the_immediate_method_alone_is_not_trusted_and_the_test_says_why` pins that
failure so this document cannot drift away from it.

**What works is self-consistency.** Find the string starts in the image: runs
of printable bytes that are NUL-preceded and NUL-terminated. Their *relative*
offsets are known exactly, and a pointer table in the image holds their
*absolute* addresses. The differences between consecutive table words must
match the differences between string starts. So: index the gaps between pairs
of string starts, look for word pairs in the image with the same gap, and each
match proposes a base. Verify a proposal by counting how many words in the
run land on a string start under it.

The index has to be bidirectional and span non-adjacent pairs — the linker
reorders string literals, so a real table's first gap is frequently negative
and skips strings.

On the reference fixture this pins the base exactly:

```text
$ pi32fw base crates/pi32v2-fw/testdata/image.bin
base              0x02000120
                  from a pointer table, corroborated by the
                  pointer constants in the code region

      base   table at   run  score
  02000120        43c     5      5
```

It also recovers `0x01ffd120` exactly from a 30 KB synthetic image with the
code at an arbitrary offset. The weaker immediate-interval method is still
reported, labelled as corroboration, because when the two agree you have two
independent reasons rather than one.

---

## 3. Recovering functions

> `pi32fw funcs` · `pi32fw callgraph` · `pi32fw dis` ·
> `crates/pi32v2-fw/src/cfg.rs`, `src/xref.rs`

Recursive descent from seeds, where a seed is an entry point you supplied, a
symbol from an ELF (`--elf`, which takes names and entries only — the bytes
analysed are still the image's), or a call target found by a linear prepass.
With no seeds at all, the prepass alone is enough.

Two details of this ISA that the first implementation got wrong:

- **The epilogue is `pop pc`.** `rts` exists, but the compiler returns by
  popping the return address straight into the program counter. A return
  detector that only knows the `rt*` mnemonics finds almost no function ends.
  So: any `pop` whose register list contains `pc` terminates a block as a
  return, and any other instruction writing `pc` is an indirect branch.
- **Block cutting must be two-phase.** Cutting blocks as you walk produces
  overlapping blocks whenever a branch lands inside an already-walked block.
  Phase one collects leaders (branch targets, and the address after every
  terminator) and executed addresses; phase two cuts leader→next-leader.
  Non-overlap then holds by construction rather than by luck.

A `goto` to a known function entry is recorded as a call, not an edge — that
is the tail-call the compiler emits, and treating it as an edge merges two
functions into one.

Each recovered function reports whether it is **complete**: no dead-end block,
no gap between its blocks. `--incomplete` lists only the ones that are not,
which is the list worth opening by hand.

On the stripped reference fixture, which compiles to 14 function symbols:

| seeds | functions recovered, at exact addresses |
|---|---|
| nothing at all — the linear prepass only | **11 of 14** |
| `main` alone | **12 of 14** |
| the ELF symbol table (`--elf`) | 14 of 14, with names |

The two the walk never reaches are `message` and `kv_find`, and the reason is
not a failure to follow: **no direct call to either exists anywhere in the
region.** `message` is external, so the compiler kept an out-of-line copy and
then inlined its only call site; `kv_find` is reached only through `main`'s one
indirect branch. A stripped recovery cannot see those, no amount of walking
would find them, and saying so is the honest result. So rather than assert a
score, the test asserts the stronger property: every unrecovered symbol has no
direct call to it anywhere in the region, and every call target the prepass
found became a function.

```sh
pi32fw funcs firmware.bin --base 0x02000120 --code-region 0x0:0x400
pi32fw callgraph firmware.bin --dot | dot -Tsvg > calls.svg
```

---

## 4. Recovering a device protocol

> `pi32fw mmio` · `pi32emu --trace-mmio` ·
> `crates/pi32v2-fw/src/mmio.rs`

This is the part with no datasheet behind it. There is no built-in register
map for this SoC family, and `pi32fw` does not ship one, because every entry
in it would be a guess.

### Statically: which windows exist

A **candidate device window** is a page the code materialises a constant
pointing into, where the image itself does not contain that address. RAM
shows up here too — a window is "an address the code uses that is not in the
file", which `.bss` satisfies as readily as a peripheral does.

```text
      page     lowest    highest  refs  name
  02000000   02000600   020006a4     4  win_02000000
  01c08000   01c08000   01c08008     3  win_01c08000
  00001000   00001021   00001234     2  win_00001000
```

The busiest window in that listing is **not** the peripheral — it is `.bss`.
That is the honest result and the tests assert it. Static reference counting
tells you where to look; it does not tell you which one is hardware.

### Dynamically: what is done to them

`pi32emu` gained a watch list and a watcher hook on every memory access:

```sh
pi32emu fw.elf --entry panel_init --map 01c08000:1000 --trace-mmio > trace.txt
```

Each line is `mmio <pc> <r|w> <addr> <width> <value>` — fixed-width hex, so
the file sorts and greps. `pi32fw mmio --trace trace.txt` summarises it, and
with `--cmd`/`--data` groups it into the command/data sequences a bus driver
emits.

The write histogram is what identifies the registers. A command register gets
many distinct values written to it; a status register gets read in a tight
loop and never written. You do not have to know which window is the bus in
advance — map every candidate, run, and let the histogram say.

The end-to-end test does precisely that against the reference fixture: map
every likely window, run the panel initialisation routine, derive the command
and data registers from the histogram, and assert that the grouped sequences
equal the fixture's `init_seq[]` byte for byte. No hardware in the room, and
no register map supplied.

> [!WARNING]
> **One known-wrong input.** Specification finding 16 (see
> [UPSTREAM-FINDINGS.md](UPSTREAM-FINDINGS.md)) is that the halfword
> displacement family reads a *store* as a *load* in the signed rows. The
> vendor compiler never emits those encodings, so compiled-C differentials
> stay green — but hand-written firmware may well contain them, and if it
> does, a halfword store to a device register will appear in the trace as a
> read. Finding 16 is documented and deliberately uncorrected, because
> fixing it needs the extension layer to be able to *replace* a specification
> form rather than only fill a gap. Until then, treat a halfword access in a
> `--trace-mmio` trace as direction-unverified.

---

## 5. Diffing two images

> `pi32fw diff` · `crates/pi32v2-fw/src/diff.rs`

Byte diffing an image against the one from before the update is useless the
moment anything moved: a relink shifts everything and every byte differs.

So functions are matched by a **fingerprint** — an FNV-1a hash over the
sequence of `(mnemonic, length)` pairs, with a block separator. That is
invariant under relocation: the same function at a different address, with
different immediates in its pointer loads, fingerprints the same. Matching
uses the fingerprint only when it is unique on both sides, and falls back to
address otherwise.

The result separates:

- **unchanged** — same address, same bytes
- **moved** — same shape, different address (a relink)
- **same shape, different bytes** — the interesting row: same instruction
  sequence, changed constants
- **added** / **removed**

---

## 6. Unpacking a container

> `pi32fw unpack` · `pi32fw carve` · `crates/pi32v2-fw/src/container.rs`

Vendor OTA containers put a record table near the front: a stride, and in
each record a name, an offset and a length. The field layout is not
documented, so `pi32fw` searches for it — but a search over (stride, three
field offsets) has far too many degrees of freedom to trust a single hit.

What makes it tractable is **over-determination**: a reading is only reported
when five constraints hold simultaneously across at least three consecutive
records — the name field is printable and NUL-padded within its extent, the
offsets are monotonic and in range, the lengths are in range, and the records
tile without overlapping. Five constraints over three records is enough that
a wrong reading essentially cannot survive.

Two things the implementation learned the hard way:

- The name's extent must stop at whichever of the offset/length/stride
  boundaries comes next, not run to the end of the record — otherwise it
  swallows the offset and length words and fails its own NUL-padding test.
- A reading can be **genuinely ambiguous**: the same table read four bytes
  early with every field shifted by four is a consistent reading of a padded
  directory. The tests therefore assert on the recovered *entries*, not on
  the field offsets, and the ambiguity is documented rather than papered
  over.

`unpack -o <dir>` extracts. Entry names are sanitised before they become
paths — the bytes came out of an untrusted image.

`carve` is the fallback for an image with no table: it writes every
classified region out as its own file.

---

## The reference fixture

Every number above is measured against committed fixtures, not quoted from
anywhere:

| file | what it is |
|---|---|
| `samples/firmware-shaped.c` | deliberately ordinary firmware-shaped C: a bus driver, an init sequence, CRC, a string table, a dense switch, a dither table, a ring buffer, a key/value lookup |
| `samples/build-testdata.sh` | builds it with the real vendor `pi32v2-clang` and `ld.lld` |
| `crates/pi32v2-fw/testdata/*.bin` | the committed results — `.text`, `.rodata`, the linked image, the ELF |
| `crates/pi32v2-fw/testdata/MANIFEST` | compiler version, flags, link base, sizes and SHA-256s |

The fixture exists because the classifier's entire claim is about telling
*real vendor-compiled pi32v2* from everything else. A synthetic stand-in
would have made every measurement in this document meaningless. `image.bin`
is specifically **not** the concatenation of `code.bin` and `rodata.bin` — the
real linked layout differs by two bytes, and the pointer-table search is
sensitive to exactly that.

## Honesty about what this is

The classifier is a weighted score with one principled component and five
measured heuristics. It is calibrated against one compiler at one optimisation
level. It will be wrong on hand-written assembly, on a different compiler, and
on code that has been through a packer.

What it is not is a guess: every threshold in it has a measurement behind it,
every measurement is reproducible from the committed fixtures by a test in the
repository, and the one case where the first draft asserted something the
fixture then disproved is recorded in the module documentation next to the
corrected claim.
