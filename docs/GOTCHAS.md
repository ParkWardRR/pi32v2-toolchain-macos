# Gotchas

Things that cost an afternoon, so they shouldn't cost you one. All are encoded
in the code; this is the explanation.

## Tooling traps

### `git rev-parse HEAD` in a non-checkout walks up and answers anyway

Asking which revision an installed Ghidra module was at:

```
$ git -C /opt/homebrew/opt/ghidra/libexec/Ghidra/Processors/JieLi rev-parse HEAD
80d61bb6f2...
```

That is a real commit hash. It is **Homebrew's**. The module is a plain
directory of files, not a checkout, so git walked up to the enclosing
`/opt/homebrew` repository and reported its `HEAD` with no indication that it
had done so. There is no error, no warning, and the answer is the right shape.

This made an unverified module look verified. `pi32v2ctl` now hashes the
module's specification sources against the ones `pi32d`'s tables were
generated from, which answers the question that actually matters and works
however the module was installed. If you must use git, compare
`rev-parse --show-toplevel` against the directory you asked about.

### `llvm-objdump` has no `-b binary`

```
$ llvm-objdump -D -b binary -m pi32v2 text.bin
llvm-objdump: error: unknown argument '-b'
```

`-b`/`--target` is GNU `objdump`. LLVM's equivalent for raw bytes is
`llvm-mc --disassemble`, which takes hex on stdin and prints **no addresses
and no byte columns** — so it cannot feed a boundary comparison. `pi32v2ctl
verify -bin` reassembles the blob as `.byte` directives and compiles it, so a
raw blob goes through the identical `llvm-objdump` path as a compile.

### Reassembling at address 0 hides every call target

The `.byte`-reassembly remedy above is right for a boundary comparison and
wrong for *reading* firmware. The blob lands at address 0, so every
`call`/`goto` resolves relative to 0 and none of the targets mean anything:
you cannot follow a call, and you cannot match a disassembled function against
a pointer you read out of a table in the image.

To disassemble a window **at its real load address**, place it with a linker
script. `llvm-objcopy` is not a way in — it rejects the output format:

```
$ llvm-objcopy -I binary -O elf32-pi32v2 win.bin win.elf
llvm-objcopy: error: invalid output format: 'elf32-pi32v2'
```

`.incbin` plus `ld.lld` works:

```sh
printf '.section .text\n.incbin "win.bin"\n'            > w.s
printf 'SECTIONS { . = 0x0200d900; .text : { *(.text) } }\n' > w.ld
clang --target=pi32v2 -c w.s -o w.o
ld.lld -T w.ld w.o -o w.elf          # "cannot find entry symbol _start" is harmless
llvm-objdump -d --triple=pi32v2 \
  --start-address=0x0200d9d8 --stop-address=0x0200da40 w.elf
```

Now branch targets print as real firmware addresses and `--start-address`
accepts the address you read from a pointer table. Carve the window with
`file_offset = vaddr - load_base` for the image you are reading.

### A firmware component can be compressed, and a string search just says nothing

Not a toolchain bug, but it has cost more than any bug here. JieLi images mark
compressed members with **flags bit `0x40`**: in a typical e-reader image the
SPL and the OTA updaters are compressed and the main app is not. Search a
compressed member for a symbol and you get silence — which reads exactly like
"this firmware does not contain that".

Searching the compressed updater and the SPL for a set of updater log strings
returned zero hits and produced a confident, published, wrong conclusion that
the strings came from some other device. All of them were in the *decompressed*
updater.

Before treating an absence as a finding: enumerate the members, check which
carry the compression flag, and search the **decoded** form of each. "Not
found" is only evidence about the artifact you actually searched.

### `gen` is a reserved keyword in Rust 2024

```
error: expected identifier, found reserved keyword `gen`
```

A variable called `gen` compiles fine in edition 2021 and not at all in 2024.

### A fixture that pins a format looks exactly like a test that pins a number

`go/cmd/pi32v2ctl/sweep_test.go` holds a copy of the sweep report and checks
the parser pulls the right fields out of it. That is a good test of the parse.
It is not a test of the sweep, because nothing in it runs one — but it contains
the verdict counts, formatted identically to real output, under a name that
reads like coverage of them.

So when the sweep's verdicts moved, the fixture did not fail, and nothing else
was watching: the README had quoted the same two numbers for several releases
while the real sweep had shifted 3,670,016 encodings from *forced 2-byte* to
*not an instruction*. The total still came to exactly 2³² and the other four
rows were unchanged, so the stale pair stayed internally consistent and read as
correct.

Two habits come out of this. **Pin a number where it is produced, not where it
is parsed** — `the_published_verdict_counts_are_what_the_sweep_produces` sweeps
the whole space and asserts each verdict, which costs two seconds. And **say in
the fixture that it is one**, because the next reader will otherwise assume the
numbers in it are checked. A test that cannot fail is worse than no test: it
occupies the place where a real one would have gone.

## Ghidra

### Project paths cannot contain a dot-prefixed element

```
ERROR Abort due to Headless analyzer error:
      Path element starting with '.' is not permitted
```

So `~/.cache/pi32v2-verify` is rejected — which is the first place anyone would
put a scratch directory. Nothing in the message points at the path, and the
stack trace lands in `ProjectLocator`, so it reads like a bug in your
invocation. `pi32v2ctl` defaults to `~/pi32v2-verify` for this reason alone.

### Script bundles resolve through a real path

Run `analyzeHeadless` with `-scriptPath /tmp/...` on macOS and you get:

```
ERROR Failed to find script in any script directory: /private/tmp/.../DumpAsm.java
      ... ClassNotFoundException: Failed to find source bundle containing script
```

`/tmp` is a symlink to `/private/tmp`; Ghidra canonicalises the path and then
fails to match it against the script directory it was given. The error says
"class could not be found", which sends you looking for a Java compile problem
that does not exist. Work outside `/tmp`.

### A raw-binary import contains no instructions

Importing a `.bin` with `-processor pi32v2:LE:32:default` and letting analysis
run reports "Analysis succeeded" — and a script that iterates
`getListing().getInstructions(true)` finds **nothing**. The analyzer did not
mark the bytes as code, because for a headerless blob it has no entry point to
believe in.

`ghidra/DumpAsm.java` therefore walks the memory block and calls
`disassemble(addr)` at each undefined address, rather than trusting the
analyzer to have done it.

### `-noanalysis` with a missing project directory

`analyzeHeadless` will not create its own project parent:

```
ERROR Abort due to error: Directory not found: .../proj
```

`mkdir -p` it first.

## The two decoders

### Syntax differs by design — don't normalise it

| bytes | llvm-objdump | ghidra |
|---|---|---|
| `10 1c` | `r0 = r1 + r0` | `add r0,r1,r0` |
| `81 a5` | `r1 = r0 >> 5` | `lsr r1,r0,0x5` |
| `90 60` | `[r1+0] = r0` | `sw r0,[r1 + 0x0]` |
| `00 4f` | `if (r0 == 0) goto 30` | `jz r0,0x00000052` |

LLVM's pi32v2 backend prints assignment-style; Ghidra's SLEIGH module prints
mnemonic-style. Both are faithful. A cross-check that tried to map one spelling
onto the other would be encoding one tool's opinion of the other and would stop
being independent evidence — so `pi32v2ctl verify` compares **boundaries and
operands** and prints the text side by side for a human.

### Register pairs are written in opposite order

A 64-bit multiply result:

```
f8 e1 20 21    llvm:   r3_r2 = r2 * r1 (u)
               ghidra: mul r2_r3,r2,r1
```

Same instruction, same bytes, same registers — `r3_r2` vs `r2_r3`. Neither is
wrong; they name the pair high-first and low-first respectively. Worth knowing
before you conclude the two disagree.

### SLEIGH does not rank patterns by how many bits they constrain

This one cost 358 wrong instructions before `verify -with-ghidra` found it.

When two constructors both match an encoding, SLEIGH orders them by
*specialization*: A beats B when A constrains every bit B does, to the same
values, and at least one bit more. That is a **partial** order. Patterns whose
masks overlap without either containing the other are not ordered at all, and
SLEIGH leaves them in source order.

Sorting by bit count instead looks like the same thing and is not. pi32v2 has a
large family where it differs:

```text
ins0712   halfword-0 bits  7..=12   6 bits    the compare-and-branch family
ins0411   halfword-0 bits  4..=11   8 bits    the conditional-block grid
ins0011   halfword-0 bits  0..=11  12 bits    loads, stores, register lists
```

None of the three contains another. By bit count the loads win every
collision; by SLEIGH's rule the branch wins, because it is first in the file
and nothing specializes it. Real Ghidra reads `50 fe 08 5c` as
`jg r0,#-0x152,0x00000014`; this repository read it as
`lb.z r5, [r0 + 0xc08]` until the ordering was replaced with a stable
topological sort over the specialization relation (`specializes` in
`crates/pi32v2-isa/build.rs`).

Two traps inside the fix, both of which bit:

- **Insertion sort is not a topological sort.** "Insert each pattern before the
  first one it specializes" hoists a load that specializes some unrelated
  general form above a branch it has no relation to. Kahn's algorithm —
  repeatedly emit the earliest-defined pattern nothing unemitted specializes —
  gives the right answer.
- **The group is part of the pattern.** If the group selector is kept beside
  the mask rather than in it, forms in different groups appear to specialize
  each other, and one spurious edge is enough to delay a pattern past one it
  should precede.

### Instruction widths are 2, 4 and 6 bytes

In one small sample: `80 00` (2), `35 e4 01 01` (4), `c1 ff 00 80 c0 01` (6).
This is *why* boundary agreement is the property worth testing. A decoder that
takes a 6-byte instruction for a 4-byte one does not emit one wrong line — it
resynchronises mid-instruction and produces a completely fictional listing that
still looks like plausible code.

## The compiler

### `--print-targets` is the quick sanity check

```
$ clang --print-targets | grep pi32
    pi32v2 - JieLi pi32v2
```

An ordinary LLVM build will not list it, which is the fastest way to tell you
picked up the wrong `clang` from `PATH`.

### It is a cross compiler with no target libc

`-ffreestanding` is not optional. There is no libc, no libm and no CRT in the
toolchain; the vendor SDK supplies a newlib built for pi32v2 separately. For a
`-c` compile this does not matter, which is all the cross-check needs.

## The specification

### A form's own constraints may not be enough to reject an encoding

```
:or [eregA+offset], #packedimm12 is group=7 & ins0411=0xf0 & imm0003 ; eregA & packedimm12
```

Read the pattern and halfword 1 looks unconstrained — nothing on the left of
the `;` touches it, and `packedimm12` is just an operand. But `packedimm12` is
a *subtable*, and SLEIGH will not select a form whose subtable has no
applicable production. Its productions require `imm2427` in {0,1,3} or
`imm2627` in {1,2,3}, so halfword 1 is constrained after all, indirectly.

A generator that ignores subtable-internal constraints over-matches. Observed
consequence: `0c ff 3f 02` decoded as a 4-byte `or` that Ghidra does not
recognise at all, desynchronising the listing after it. Forms therefore carry
**guards**: the disjunction of each invoked subtable's productions.

### Field names already name their token

`imm2427` is declared in `instr2`, which *is* halfword 1. So a subtable's
field indices are absolute, not relative to wherever the subtable is invoked.
Adding the invocation's segment index shifts every guard into the wrong
halfword — and because the wrong halfword is often zero-masked, the guard then
passes trivially and the bug looks like the fix never applied.

### `group=6` can never match

`parainst` assigns `group=0` for prefix 6 (and sets the parallel flag). So a
form written `is group=6 & ...` is unreachable. There is exactly one in the
pi32v2 specification, and it is the only parallel arithmetic form there is.
Found by sweeping the whole encoding space and asking which forms nothing
selects.

### Nothing constrains halfword 2

In all 31 six-byte forms the third halfword is pure immediate data. This is
what makes an exhaustive sweep feasible: the 2^32 combinations of the first
two halfwords are the entire decision space, rather than a sample of 2^48.
`pi32v2-dis` has a test asserting it, because an upstream change here would
quietly invalidate the completeness claim.

### A coverage figure measures the decoder, not just the specification

`gaps` classifies each probe by what `pi32d --classify --pure-sleigh` says, so
"the specification has no form here" really means "no form here won the
match". Those differ whenever the ranking is wrong: 28 register-list encodings
were being claimed by a form that should have lost, which put them in the
**over-match** column instead of the **gap** column. Fixing the ranking moved
them, and the published pure-path figures moved with them — 6,249 gap opcodes
became 6,277 and 2,000 over-match opcodes became 1,972, against an unchanged
specification at an unchanged commit.

The lesson is not to distrust the measurement; it is that a number labelled
"what upstream is missing" is only as good as the decoder that produced it,
and a number quoted upstream has to be corrected when the decoder is. The
agreement percentage, 88.0976%, did not move at all: a form matching where it
should not and a form not matching where it should are both disagreements with
the vendor, so only the *attribution* changed.

### A guard on a counter field can exclude the counter's own floor

`pi32v2_ins_stack.sinc`'s `push {reglist3}` carries `ins0003 > 0` where its
`pop` twin carries nothing, so `[--sp] = {r3-r0}` — the whole low half, nibble
zero — has no form while `{r3-r0} = [sp++]` decodes. A bound that reads like a
sanity check on a count is a bound on an opcode field, and the field reaches
zero.

Worth checking for in any table where a context variable is assigned from an
instruction field: the assignment makes the field's whole range meaningful,
including the end the guard was written to exclude.

### A push and its pop must be read as a pair, not as two bodies

`pushreg` pre-decrements and stores; `popreg` loads and post-increments. So a
list's push order and its pop order have to be *opposite* for the frame to
round-trip, and reading either constructor on its own tells you nothing about
whether they do. `poprl4` recurses the same way `pshrl4` does — which looks
right line by line and rotates the registers in practice. Three of the four
lists in that file mirror correctly; the one that does not is the one a
compiler emits in every prologue.

The test that catches this is a round trip (`push`, clobber, `pop`, compare),
not a reading. It also wants distinct values in every register: the first
attempt here looked like an identity because the two registers involved both
held the emulator's uninitialised-register poison.

### Adjacent constructors can be quarters of one field, and only one is wrong

`add regA, eregA, #imm` occupies `ins0411 = 0x10..=0x13`, four constructors in
twenty-eight lines of one file. They are not four addressing modes: they are
the four quarters of one signed fourteen-bit immediate, whose top two bits
*are* the low two bits of `ins0411`. Three splice or offset correctly. The
fourth reaches for the stock twelve-bit signed subtable, which throws away the
quarter the row is in — and because `sext12(imm)` and `imm - 4096` coincide
whenever bit 11 is set, it is right for half its encodings and off by exactly
4096 for the other half.

Two things to take from it. First, when a selector field's low bits also feed
an immediate, read all of its values together: one row's constructor is only
checkable against its siblings. Second, a defect that is right half the time is
the hardest kind to notice — a spot check lands on the agreeing half with even
odds, and `pi32v2ctl gaps -values -deep` over the whole halfword is what makes
the 50% visible.

### A wrong constant in a listing survives review; a wrong answer does not

This one had been in `pi32v2ctl gaps -values` output as `e130  value 4/6` for
the entire life of this repository, one line in a report of several hundred.
Nobody chased it. What forced it was `pi32v2ctl exec`: a generated `r = a - 716`
compiled to that encoding and the emulator returned a different number than the
host.

A decoder's output is prose, and prose with one wrong digit reads as fine. An
emulator's output is a number that is either equal or not. If a project has a
long tail of "operand value" findings it has not triaged, running the code is
the cheapest triage there is.

What makes that tail hard to triage is worth knowing too. `gaps -values`
compares the *numbers* in the two renderings, as a sorted multiset of
magnitudes, because the two syntaxes are different by design and their text can
never be compared directly. But `llvm-mc` writes expressions, and an expression
carries literals that are not operands: `[r0+0] &= ~(1 << r0)` yields `{0, 1}`
where `bitclr [r0 + 0x0], r0` yields `{0}`, and the two disagree about an
instruction they both decode correctly. Most of the 56,934 flagged probes are
that. A real wrong constant is in there, indistinguishable by shape from the
noise — which is the argument for the differential, not against the sweep.

### A count field that cannot express its own maximum is biased

Five bits reach 0..31; a shift count needs 1..32. The hardware resolves that
the only way it can — zero means 32 — and every constructor in
`pi32v2_ins_shiftrot.sinc` reads the field raw, so the one count that clears
the register executes as an identity. The 64-bit pair shift in this repository
already had `if imm6 == 0 { 64 }` for exactly this reason; the single-register
shifts next to it did not, which is the tell: when one reader of a field
debiases it and another does not, one of them is wrong.

Worth checking wherever a field's width is one short of its useful range. The
symptom is an operand printed as `0x0` by the specification and as the width by
the vendor, and it reads as a boring zero in a listing.

### `sext` needs something to extend

```
regA = sext((eregA & smask) >> imm2327);
```

does nothing. SLEIGH's `sext` extends to the size its context demands, and here
the operand is already four bytes and so is the destination register. The
`sextra` constructor that contains this line is byte-for-byte its `uextra`
twin plus that one word, so the two compile to the same p-code and the signed
bitfield extract returns its field zero-extended.

The general shape: an extension whose source and destination are the same width
is a copy, however it is spelled. If the bit you mean to extend from is not the
operand's top bit — here it is `len - 1` of an extracted field — no sizing of
the expression will reach it, and the fix has to name the width explicitly.

The test that catches this must run the *unsigned* twin as a control. A fix
applied one selector bit too wide looks identical to a correct one from the
signed side alone.

### A field declared signed can have its sign bit constrained away

```
:sh eregA, [eregB + imm9s] is ... & ins0203=0 & imm0002s ...
```

`imm0002s` is `(0,2) signed`, so its sign bit is halfword-0 bit 2 — and
`ins0203=0`, in the same pattern, forces that bit to zero. The displacement is
declared signed, is documented as signed, and can never be negative.

This is the same family as the counter guard above, and the tell is the same:
the field's declared extent overlaps a bit the constructor has already spent.
Reading the `define` and reading the pattern separately both look right; only
the overlap is wrong. Worth a mechanical check — for every `(lo,hi) signed`
field an instruction uses, is bit `hi` left free by that instruction's own
constraints?

### A field read one bit wider than it should be can swallow a selector

The halfword loads read `imm1619`, halfword-1 bits 0..=3, as the displacement's
low bits. Bit 0 is not displacement — it is the bit that says whether the
instruction is a load or a store. The store constructor next door reads
`imm1719 << 1`, which is the same bits shifted into place, so the specification
contains its own correction twelve lines away.

Two generalisations. A displacement that must be even and is read as if it
could be odd is reading one bit too many, and the bit it has taken belongs to
something. And when two constructors over the same opcode disagree about a
field's extent, one of them is wrong — which is a grep, not an insight.

### A mnemonic can collide with a field name, and lose

`pi32v2_ins_bitops.sinc` declares `:bitset ...` and `pi32v2.slaspec` declares a
context variable `bitset`. A display-section resolver that turns every bare
identifier matching a field, subtable or action-target name into an operand
reference turns the mnemonic into one too — and prints nothing where the
mnemonic should be. `pi32d` rendered ` [r0 + 0x0], r0` for two forms until this
was found, with Ghidra's `bitset [r0 + 0x0],r0` as the arbiter.

The trap in the fix is the exception: a mnemonic that names a *subtable* really
is an operand. `:parainst is parainst ...` is how SLEIGH lets one constructor
stand for a whole table, and suppressing it would blank the parallel and
conditional instruction prefixes instead. So the rule is "the mnemonic is
literal text unless it names a subtable", not "the mnemonic is literal text".

It is also a reminder that a sweep comparing operand *numbers* cannot see a
missing *name*. The invariant that catches this class is cheaper and blunter:
no rendered instruction begins with a space.

## Working on a firmware image

### The epilogue is `pop pc`, not `rts`

Both mnemonics exist. The vendor compiler returns by popping the saved return
address straight into the program counter, so the `rt*` family barely appears
in compiled code at all.

A return detector that only knows `rts`/`rti`/`rte`/`rtx` therefore finds
almost no function ends, and a recursive-descent walk runs off the end of each
function straight into whatever the linker put after it. Every function comes
back merged with its neighbour and the call graph is nonsense.

The rule that works: a `pop` whose register list contains `pc` terminates its
block as a return. Any *other* instruction that writes `pc` is an indirect
branch, which is a different thing and has to stay different — an indirect
branch does not end the function, it ends the walk's knowledge of it.

### Cutting basic blocks in one pass produces overlapping blocks

A recursive-descent walk that emits a block when it reaches a terminator looks
correct until a branch lands in the *middle* of a block it already emitted.
That block has to split, and the unsplit version has already been recorded.
What comes out is two blocks that overlap, which breaks every downstream
consumer that assumes the blocks of a function tile it.

It showed up here as `panel_init` holding both `0x2000130..0x2000152` and
`0x2000142..0x2000152`.

Two phases fix it by construction rather than by patching:

1. Walk for **leaders** only — every branch target, and the address after
   every terminator — recording which addresses were executed.
2. Cut blocks from each leader to the next leader.

Non-overlap is then a property of the algorithm instead of a property the
tests have to keep checking.

### A `goto` to a known function entry is a call

The compiler tail-calls. Treating that edge as control flow inside the current
function merges the callee into the caller — which looks, from the recovered
CFG, exactly like the previous gotcha and is not it. If the target is an
address already known to be a function entry, record a call and stop walking.

### Branch targets tell you nothing about the load address

Every `jaddr` operand on this ISA is pc-relative, so a region of code decodes
to identical targets whatever base you assign it. This is the first idea
anybody has for recovering the load address of a raw dump, and it cannot work.
`branch_targets_are_no_help` in `crates/pi32v2-fw/src/loadaddr.rs` asserts it,
so nobody has to rediscover it.

### Clustering pointer-shaped constants finds RAM, not the base

The next idea: collect the constants the code materialises, find the interval
they fall in, and read the base off the bottom of it. It is defeated by
`.bss` — a firmware image points at its own RAM more often than at its own
`.rodata`, so the cluster centres on RAM and *excludes* the true base. It does
not merely lose precision; it returns an interval the right answer is not in.

What works is self-consistency against something whose layout is already
known: the gaps between the image's string starts are fixed by the bytes, and
a pointer table holding their absolute addresses must show the same gaps. The
index of those gaps has to be bidirectional and has to span non-adjacent
pairs, because the linker reorders string literals — a real table's first gap
is frequently negative and skips strings.

### Zero fill decodes to a perfect run of `nop`

Which means "does this region decode cleanly?" scores erased and zeroed flash
*higher* than real code. Any classifier that asks that question has to test
for fill before it tests for code, and the order is load-bearing rather than
stylistic.

### A record-table reading can be genuinely ambiguous

A container directory read four bytes early, with every field offset shifted
by four, is a *consistent* reading of a padded directory: the same entries
come out, from a different claim about where the fields are. There is no
information in the image that resolves it.

So tests over a container reading must assert on the recovered entries, not on
the field offsets. Asserting the offsets pins one arbitrary member of an
equivalence class and fails the day the search enumerates in a different
order.

## Performance traps

### "All candidate forms agree on a length" is not a sound prefilter

Mapping a halfword's high byte to an instruction length, when every form that
could match agrees on that length, looks like a free 3x on bulk scanning. It
is wrong: an encoding matching **no** form is 2 bytes, and the rule does not
know that.

`0xe020` has candidates that all claim 4 bytes, and decodes as 2.

The sound rule — all agree **and** some form is guaranteed to match — covers
54 of 256 high bytes instead of 220. That is not worth a fast path, so there
isn't one. Both numbers are pinned by a test so the unsound version cannot
come back.

### A GPU kernel that is no faster is usually an occupancy problem

The first Metal sweep ran in 1.75 s against 1.75 s for ten CPU threads. Not
because the work was unsuitable, but because:

- **65,536 work items does not fill the machine.** Splitting the second
  halfword across the grid's other dimension: 1.75 s to 1.26 s.
- **A cheap early-out hurts when lanes execute in lockstep.** A halfword-0
  value no form can match costs nothing, but its SIMD group still waits for
  whichever lane took the slow path.
- **An atomic in the innermost loop costs more than the thing it saves.**
  Testing a shared "have we seen this form" bitmap on every one of 3.2 billion
  matches, to learn something that stops changing almost immediately.
  Accumulating per thread and publishing once: 1.26 s to 0.49 s.
