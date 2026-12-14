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
