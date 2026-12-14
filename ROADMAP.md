<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# Roadmap: a native pi32v2 disassembler in Rust, driven from Go, with no JVM

This document is the analysis of where the repository stood, the case for
rewriting it, and the plan that rewrite followed. It is written to be read
before the code, and to stay honest about which parts of the plan are a real
engineering win and which are decoration.

> [!NOTE]
> **Status: all nine phases are done, and the work has since gone past them.**
> This file is kept as written, in the past tense of a plan rather than
> rewritten into a description of the result, because the reasoning is the
> useful part — including §2.1's argument about where Metal is and is not worth
> it, and §2.2's defence that the cross-check still means something. Section 4
> now carries the measured outcomes beside the targets, including the two the
> plan got wrong, and [§4's "Phases beyond the plan"](#phases-beyond-the-plan)
> covers the three that came after: the coverage measurement, the derived
> extension layer, and the findings filed upstream. For what the code actually
> does, read the [README](README.md).

---

## 1. Where we are

The repository as it stands is **three shell/Python/Java scripts and a C
sample**, about 11 files:

| File | Language | Role |
|---|---|---|
| `setup.sh` | bash | fetch + checksum + install both upstream tools |
| `verify.sh` | bash + embedded Python | the cross-check |
| `ghidra/DumpAsm.java` | **Java** | dump `addr\|bytes\|text` from Ghidra headless |
| `samples/instruction-variety.c` | C | the test input |

It works. `./verify.sh` reports **36/36 instruction boundaries agree**, and
that number reproduces on Linux x64 in CI. The intellectual core — *don't
trust a disassembler on an undocumented ISA, cross-check it against the
vendor's own compiler on the same bytes* — is correct and worth keeping.

### 1.1 What is actually wrong with it

The problem is not the shell scripts. It is **what they have to drive**.

```
./verify.sh
  ├─ pi32v2-clang -c           ~40 ms     native arm64, fine
  ├─ llvm-objdump -d           ~10 ms     native arm64, fine
  └─ analyzeHeadless ──────── ~4 400 ms   ← a JVM, a Ghidra project,
       (JVM + Ghidra 12.2)                  an import, an analysis pass,
                                            and a project deletion,
                                            to decode 72 bytes
```

Measured on this machine (M4, 10 cores): **4.5 s wall for 72 bytes of
`.text`.** Essentially all of it is JVM startup and Ghidra project
scaffolding. The disassembly itself is microseconds of work.

That single fact drives everything below:

1. **It does not scale to real firmware.** The whole point is to read
   firmware images — hundreds of kilobytes to megabytes. The current design
   pays Ghidra project overhead and then runs a single-threaded Java
   instruction walk. You cannot sweep an 8 MB image interactively.
2. **It cannot be a library.** `DumpAsm.java` only exists inside Ghidra's
   classloader. Nothing else can call the decoder — not an editor, not a
   loader, not a fuzzer, not CI.
3. **The dependency is enormous and non-hermetic.** A ~400 MB Ghidra install
   plus a JDK, installed by `brew install --cask ghidra`, written into
   `/opt/homebrew/opt/ghidra/libexec` — the script even warns it "may need
   sudo" to drop a processor module into another package's directory. That is
   a mutation of a Homebrew-managed tree that `brew upgrade` will silently
   revert.
4. **Three languages for one 150-line job.** bash orchestrating Python
   orchestrating Java, with data passed as grepped-and-sed'd log lines:
   `grep "DumpAsm.java> GHIDRA|" | sed 's/.*DumpAsm.java> //'`. The
   comparison is a Python heredoc with two regexes. Every layer is a place
   for a quoting bug.
5. **`|| true` on the extraction.** `verify.sh:94` ends the grep pipeline
   with `|| true`, so a change in Ghidra's log format degrades to "decoded
   nothing" rather than a clear error about the log format.

### 1.2 What is worth preserving

Three things, and the rewrite must not lose them:

- **The cross-check philosophy.** Two independently-derived decoders, same
  bytes, compare *boundaries* — not mnemonic spelling, which would be a
  tautology. This is the good idea in the repo.
- **Supply-chain discipline.** Pinned release, SHA-256 verified *before*
  extraction, refuse to extract if `SHA256SUMS` is absent. Keep all of it.
- **The gotchas.** The Ghidra path constraints documented in `docs/GOTCHAS.md`
  cost somebody an afternoon. They stay documented even once the code no
  longer trips over them.

### 1.3 The thing nobody noticed: the ISA is already written down

`ghidra-jieli` ships the pi32v2 ISA as **~105 KB of SLEIGH source** —
`pi32v2.slaspec` plus eleven `pi32v2_ins_*.sinc` files. Not a compiled blob:
readable, auditable text.

```
326  instruction forms      (lines beginning ':')
 60  subtables
215  forms spanning multiple 16-bit tokens  (the ';' operator)
 88  forms with a disassembly-action block  ([ imm8 = (imm0305s << 5) | ... ])
```

Each form is a declarative triple of *constraint*, *field extraction*, and
*display*:

```sleigh
:add regAl, #imm8 is group=1 & ins0607=3 & regAl & imm0305s & imm0812
[ imm8 = (imm0305s << 5) | imm0812; ]
{ regAl = regAl + imm8; }
  └──────────── p-code semantics: a disassembler does not need this ────┘
```

A disassembler needs the first three parts and can discard the `{...}`
semantics entirely. **That makes the ISA mechanically portable.** We are not
reverse-engineering a chip; we are transliterating a spec that Quarkslab
already wrote, and we can keep transliterating it as they update it.

This is the single most important finding of the analysis. It turns "write a
pi32v2 disassembler" from a multi-month RE project into a compiler-for-a-
small-DSL project, and it means the result stays honest: it is *derived from*
the SLEIGH spec, so when it disagrees with llvm-objdump the disagreement is
still meaningful evidence about the ISA rather than a bug in our guesswork.

---

## 2. Where we are going

```mermaid
flowchart TD
    subgraph build["build time (once)"]
        SL["pi32v2.slaspec<br/>+ 11 .sinc files<br/>105 KB SLEIGH"]
        SM["sleigh-mini<br/>Rust parser"]
        IR["isa.json<br/>declarative IR"]
        CG["codegen"]
        RS["decode_tables.rs"]
        SL --> SM --> IR --> CG --> RS
    end

    subgraph run["run time"]
        RS --> DIS["pi32v2-dis<br/>Rust, no_std-able"]
        DIS --> NEON["NEON bulk paths"]
        DIS --> CLI["pi32d binary"]
        DIS --> FFI["C ABI / cdylib"]
    end

    subgraph check["cross-check"]
        CLI --> X["pi32v2ctl verify<br/>Go"]
        LLVM["llvm-objdump"] --> X
        GH["Ghidra<br/>(optional 3rd opinion)"] -.-> X
        X --> V{"boundaries<br/>agree?"}
    end

    style SL fill:#8250df,color:#fff
    style DIS fill:#dea584,color:#000
    style CLI fill:#dea584,color:#000
    style X fill:#00add8,color:#fff
    style GH fill:#b42318,color:#fff,stroke-dasharray: 5 5
    style V fill:#1a7f37,color:#fff
```

### 2.1 Language choices, and the honest reason for each

The request was Rust, Go, Metal and NEON. Three of those four are a clear
win and one is mostly not. Taking them in order:

**Rust — the decoder core.** Correct choice, and not for fashion reasons.
A disassembler is exactly the workload Rust is good at: dense integer
bit-manipulation over a byte buffer, zero allocation on the hot path, a
single `&[u8]` in and a packed struct out. It gives us

- no runtime, no GC pause, no 4.5 s startup — a cold `pi32d` process should
  be sub-millisecond;
- `#![no_std]`-compatible core, so the same decoder can be linked into a
  loader, an editor plugin, or a `cdylib` with a C ABI;
- `std::arch::aarch64` intrinsics for the NEON work, which is where the bulk
  speed comes from;
- a build script, so the SLEIGH→Rust codegen runs as part of `cargo build`
  and cannot drift from the spec it was generated from.

**Go — the CLI and orchestration.** This replaces `setup.sh` +
`verify.sh` + the embedded Python. Go is the right tool here, not Rust,
because this layer is almost entirely *process orchestration, HTTP
downloads, checksum verification and concurrent subprocess management* —
Go's standard library covers all of that with no dependencies at all
(`net/http`, `crypto/sha256`, `archive/tar`, `os/exec`, goroutines). It
compiles to one static binary per platform, so the "needs `gh` CLI,
needs `python3`, needs bash" dependency list collapses to nothing. A
`go.mod` with zero third-party requires is a supply-chain statement in a
repo that already cares about supply chain.

**NEON — a real win, on one specific thing.** Not on decoding a single
instruction; that is already a handful of cycles. The win is **bulk
boundary resolution over a whole firmware image**. Instruction length on
pi32v2 is a function of a small number of bits in the first 16-bit word
(the `prefix` field at bits 13–15, plus a few opcode bits), so the length
of *every* candidate instruction in a megabyte can be computed branchlessly
and 8-at-a-time with `vqtbl1q_u8` table lookups. Likewise hex formatting
of output, which genuinely dominates when you dump a million lines.
Concretely useful for: linear sweep of a whole image, "try every start
offset" code-discovery, and the differential fuzzer. This is measured in
§4, not assumed.

**Metal — honest answer: not for disassembling a file.** Dispatching a
GPU kernel costs tens of microseconds and a buffer round-trip. Decoding a
1 MB `.text` on one NEON-assisted core is faster than the dispatch
overhead alone. Shipping "GPU-accelerated disassembly" would be a benchmark
lie.

There *is* one job in this project that is genuinely, embarrassingly
parallel and GPU-shaped: **exhaustive encoding-space sweeps.** "For every
one of the 2³² possible 32-bit encodings, does this ISA form match, and
what length does it claim?" is a pure function of an integer index with no
memory dependencies — the ideal GPU workload. That gives us two things
nobody has for this chip:

- an **ISA coverage map**: exactly which fraction of the encoding space the
  SLEIGH spec decodes at all, and which holes are undefined;
- a **divergence candidate list**: encodings where our decoder's claimed
  length differs from what a length-only model of llvm-objdump predicts,
  mined from the whole space rather than from whatever a C sample happened
  to emit.

So Metal ships, scoped to `pi32d sweep`, and the README will say plainly
that it is for ISA-space analysis and not for disassembling your firmware.
That is the difference between using the GPU and name-dropping it.

**Java — removed from the required path.** Ghidra stops being a dependency
and becomes an *optional third opinion* (`verify --with-ghidra`). This is
deliberate rather than vindictive: it keeps the original cross-check
available for anyone who wants it, while making `git clone && build && test`
work with no JVM, no 400 MB cask, and no writing into Homebrew's tree.

### 2.2 Does the cross-check still mean anything?

This deserves confronting head-on, because it is the one way the rewrite
could quietly destroy the repository's value.

The current check is *Ghidra's SLEIGH* vs *LLVM*. Two independent
derivations: Quarkslab reverse-engineered the ISA; JieLi's LLVM fork has
vendor-internal knowledge. Agreement between them is real evidence.

The new check is *our Rust decoder* vs *LLVM*. Our decoder is **generated
from** the SLEIGH spec — so is it still independent of Ghidra? Yes, and the
independence that matters is preserved: the Rust decoder inherits
Quarkslab's *ISA knowledge* but not their *implementation*. The lineage is
still "RE'd-by-Quarkslab" against "vendor's own compiler", which is the axis
the test was always measuring. What we lose is cross-checking Ghidra's
SLEIGH *engine* (its pattern matcher, its context machinery) — a real but
different and much less interesting property.

What we gain is worth more: the check goes from 36 instructions out of one C
file to **millions of encodings**, because it now runs in milliseconds
instead of seconds. A cross-check you can run on the whole encoding space is
a stronger instrument than one you run on 72 bytes. And keeping
`--with-ghidra` means the three-way check is still one flag away, for
exactly the cases where the SLEIGH engine itself is in question.

---

## 3. The plan

Nine phases. Each one ends somewhere committable and testable.

### Phase 1 — `sleigh-mini`: parse the spec *(task #2)*

A Rust crate that reads `pi32v2.slaspec` and its includes and emits a
declarative IR. It implements the subset of SLEIGH that a disassembler
needs and **refuses loudly** on anything outside that subset, so an upstream
change cannot be silently half-understood.

Must handle: `@include`, `@define` macros, `define token` with signed/
unsigned bitfields, `attach variables`, constraint expressions
(`=`, `!=`, `<`, `>`, `&`, `|`), the `;` token-concatenation operator,
disassembly-action blocks with their small integer expression language, and
display sections with their literal/operand mix. Must skip: the `{...}`
p-code semantic bodies, `macro` definitions, `define pcodeop`.

*Deliverable:* `isa.json`, 326 forms + 60 subtables, plus a report of
anything unparsed.

### Phase 2 — codegen: IR → Rust decode tables *(task #3)*

A `build.rs` turns the IR into Rust. Dispatch is a two-level jump: the
3-bit `prefix` field selects a group, then a generated `match` on the
discriminating opcode bits selects the form. Operand extraction becomes
inlined shifts and masks; `attach variables` becomes a `&'static [&str]`
lookup; disassembly actions become straight-line integer expressions.

*Deliverable:* `decode_tables.rs`, generated, never hand-edited, with the
spec's source line in a comment on every arm for auditability.

### Phase 3 — the stateful constructs *(task #4)*

Four things in this ISA are not a pure function of the instruction's own
bytes, and SLEIGH expresses them with its context register. They get
hand-written, because an imperative language says them far more clearly than
SLEIGH's recursive-subtable encoding does:

| Construct | SLEIGH mechanism | In Rust |
|---|---|---|
| push/pop register lists | 16-way recursive subtable driven by `counter`/`bitset` | `for i in 0..16 { if map & (1<<i) { … } }` |
| `if/then/else` blocks | `thenbranch`/`elsebranch` counts pushed forward with `globalset` | a small state machine over the instruction stream, emitting `}` / `} else {` |
| repeat blocks | `reploop`/`replen` context | loop-extent tracking |
| parallel execution | `prefix=6` remaps group to 0; `prefix=7` + `ins1112=0b10` | a flag on the decode, group override |

Note for correctness: of these, only the parallel-prefix remap can change an
instruction's *length*. Brackets and reg-lists affect display only — which
is why boundary agreement is testable independently of them.

### Phase 4 — NEON bulk paths *(task #5)*

Scalar decode first, correct and tested; then the SIMD path, with the scalar
one kept as the reference oracle in tests. Both must produce identical
output on every input, enforced by a property test.

- `lengths_neon`: 8 candidate lengths per iteration via `vqtbl1q_u8`.
- `format_hex_neon`: vectorized byte→hex for listing output.
- `scan_targets_neon`: find branch/call opcodes to seed recursive descent.

Gated behind `#[cfg(target_arch = "aarch64")]` with a scalar fallback, so
Linux x64 CI still builds and still cross-checks.

### Phase 5 — Metal sweep *(task #6)*

A compute kernel over the encoding space, producing the coverage map and
divergence candidates described in §2.1. Optional feature; absent Metal the
same sweep runs on CPU threads, slower.

### Phase 6 — `pi32v2ctl` in Go *(task #7)*

Subcommands: `setup` (fetch, verify SHA-256 before extraction, install),
`verify` (the differential cross-check, `--with-ghidra` optional),
`doctor` (what is installed, what is missing), `bench`. Zero third-party
dependencies. Replaces `setup.sh`, `verify.sh`, the Python heredoc and the
`gh`/`python3` requirements.

### Phase 7 — tests and differential fuzzing *(task #8)*

- unit tests per instruction category, from the spec's own comments;
- golden test: the existing 36-instruction sample, byte-for-byte;
- **differential fuzz against `llvm-objdump`** — the headline test, and the
  one that makes this trustworthy at a scale the old design could not reach;
- scalar-vs-NEON equivalence property test;
- round-trip through the C sample so CI still proves the original claim.

### Phase 8 — release v0.1.0 *(task #9)*

Tag, build artifacts for macOS arm64 (and whatever else builds clean), with
the cross-check result reproduced in the release notes rather than asserted.

### Phase 9 — documentation

Rewrite `README.md` for the new architecture; keep `docs/GOTCHAS.md` (the
Ghidra gotchas remain true for the optional path, and gain company);
`NOTICE.md` must now also attribute the SLEIGH spec as the *source of the
ISA data we generate from*, which is a stronger attribution claim than
"a tool we install" and needs to be stated precisely.

---

## 4. How success is measured

Not by "it's in Rust now". By these, all of which were checked in Phase 7–8
and reported with real numbers:

| | Before | Target | **Measured** |
|---|---|---|---|
| Decode 72 B `.text` | 4 500 ms | < 5 ms end-to-end | **2.2 ms** ✅ |
| Decode 1 MB firmware | not practical | < 100 ms | **≈3.5 ms** at 289 MB/s ✅ |
| Required dependencies | JDK + Ghidra 400 MB + bash + python3 + gh | one static binary | **one static binary** ✅ |
| Writes into Homebrew's tree | yes, "may need sudo" | no | **no**, unless you ask for the optional Ghidra module ✅ |
| Callable as a library | no | yes, Rust + C ABI | **Rust yes; no C ABI** ⚠️ |
| Encodings cross-checked | 36 | millions | **302,848 fuzzed, 4,294,967,296 swept** ✅ |
| Boundary agreement | 36/36 | 100 % on every sample, and across the fuzz corpus | **36/36, and 0 decoder disagreements in 302,848 instructions** ✅ |

Two things to say plainly about that table.

**The C ABI was not built.** It was listed as a target and nothing needs it
yet: `pi32d` covers the command-line cases and `pi32v2-dis` covers the Rust
ones. Shipping an unused FFI surface would have meant a stable layout to
maintain for no caller. Not done, and not quietly dropped either.

**The last row's caveat is the real result.** The plan said that a
disagreement with llvm-objdump on an encoding the 36-instruction sample never
reached would be a *finding*, reported with the bytes that triggered it rather
than smoothed over. That is exactly what happened, and it needed a distinction
the plan had not anticipated: a difference from the vendor is one of **four**
things, not two —

| | what fuzzing reached | what the exhaustive measurement found |
|---|---|---|
| decoder disagreement — a bug here | 3, all fixed | 0 remaining |
| specification coverage gap — the spec has no form | 58 opcodes | **6,277 opcodes**, 35,871 probes |
| specification over-match — the spec claims a shorter instruction | 1, at halfword `0xff0c` | **1,972 opcodes**, 10,835 encodings; 16 of them read a 6-byte branch as a 4-byte `or` |
| specification wrong value — right form, wrong constant | not reached | `packedimm12`, two of its four selectors |

The right-hand column is the one to quote, and the gap between the columns is
the point: the fuzz figures were only ever however far 3000 generated programs
happened to see into a 2³²-encoding space. The fourth category did not exist in
the plan at all — it turned up because the derivation in §"Phases beyond the
plan" below could not make a linear field model fit, and reading the
specification's own definition did not match the hardware either.

Collapsing the last three into the first would have made the headline number
look like a pile of bugs here. Collapsing them into "not our problem" without
evidence would have been worse. Each one now requires Ghidra — an independent
implementation of the same specification — to agree with `pi32d` byte for
byte, with a committed reproducer. All five findings have since been filed
upstream; see [docs/UPSTREAM-FINDINGS.md](docs/UPSTREAM-FINDINGS.md).

### Phases beyond the plan

Five pieces of work came after the nine phases, each because the one before it
raised a question it could not answer. The fourth of them reverses a decision
this plan made explicitly, which is the most interesting kind, and the fifth is
what that reversal was for.

**The sweep answered more than it was scoped for.** Phase 5 was a coverage map.
It also settled whether the specification determines every instruction width, or
whether some widths depend on SLEIGH's tiebreak rule, or on nothing at all. Of
4.29 billion encodings, 1,966,080 are decided by the tiebreak and **zero** are
undetermined. Finding that required separating "several forms match" from
"several forms match and the rule does not decide", which is a distinction worth
having.

**Measuring the specification against the vendor** (`pi32v2ctl gaps`, v0.2.0).
The sweep asks what the specification says; it cannot ask whether that is
*right*. Submitting the opcode space itself to `llvm-mc` and comparing verdicts
encoding by encoding can, and it is what replaced the fuzz figures in §4 with
measured ones. This is where the 6,277-opcode gap and the 16 wrong-length
opcodes came from.

**The derived extension layer** (`pi32v2ctl derive`, v0.3.0). Knowing which
6,277 opcodes the specification cannot decode invites reconstructing them, by
probing the vendor assembler one encoding bit at a time. 3,918 forms, agreement
over the whole opcode space going **88.10% → 97.17%** and the coverage gap
from 6,277 opcodes to 16. The discipline that makes
it worth anything is that single-bit probing describes each bit in isolation,
which is a complete description only if the bits are independent — so no form is
accepted on the strength of its derivation. Each must reproduce the oracle's
exact output on random encodings it was not derived from, and one that fails is
absent rather than guessed. These forms are *not* the specification, so they live
in a separate table behind `--pure-sleigh`, and a test over all 65,536 halfword-0
values checks that they never change an answer the specification already has.

**The p-code semantics, after all.** Phase 1 above is unambiguous: *"Must skip:
the `{...}` p-code semantic bodies, `macro` definitions, `define pcodeop`."*
That was right for a disassembler and is quoted in §1.3 as the reason the ISA is
mechanically portable — a disassembler needs the constraint, the field
extraction and the display, and nothing else. A consumer that has to *execute*
an instruction needs exactly the part that was thrown away, so `sleigh-mini` now
parses it: 481 constructors, 434 of them with semantics, 839 statements, with
macros expanded and kept beside their expansions so the expansion can be
audited.

The discipline is the same one that made the original parser trustworthy —
what is modelled is what this specification actually uses, measured rather
than assumed, and anything outside that set is an error rather than a guess.
The semantic expression type is deliberately *not* shared with the
disassembly-action type, because actions are evaluated once at decode time over
integers while semantics are evaluated at run time over machine state, and
sharing the type is how a decode-time constant ends up read as a run-time
register. Decoding is untouched, and the pure path re-measures at 88.0976%,
identical to before.

**An emulator, and the oracle nobody had** (`pi32emu` and `pi32v2ctl exec`,
v0.3.0). Every measurement above compares *text*. A form can render the
right mnemonic with the right operands at the right length and still describe
the wrong operation, and no listing-versus-listing comparison will ever show
it — which is exactly where the remaining defects turned out to live. The
vendor ships no simulator and Ghidra cannot execute, so there is no oracle for
semantics to buy. There is one to *build*: generate C, compile it twice — once
with `clang --target=pi32v2` and once for this host — run every function both
ways with the same arguments, and require the same answer. 1,804 programs over
fourteen seeds, 24,812 calls compared, zero disagreements.

That differential found seven defects in the specification, five of them
invisible to a listing: the carry flag with no producer and no consumer, a
four-byte bit test reading a mask where the hardware has a bit index, `jbe`
rendering `<=` and executing `>=`, `je` zero-extending an immediate its `jne`
sibling sign-extends, an inline `bitmask` splice 256× too high, five
register-list rows each missing one of their two productions, and a pop that
unwinds a frame in the order that scrambles it. It also found one defect in
*this* repository that four earlier phases of text comparison had not — the
form ranking, which sorted patterns by how many bits they constrain where
SLEIGH orders them by specialization. Ghidra, run as the third opinion, is
what separated those two cases, and it changed the verdict twice: once
reclassifying a 358-encoding "upstream finding" as a local bug, once
confirming 37 encodings as genuine specification holes.

The plan's instinct in §2.2 — that the cross-check's value is in the *axis* it
measures, RE'd-by-Quarkslab against the vendor's own tools — is what all five
rest on. None of them would mean anything if the vendor assembler were not
standing in for documentation that does not exist.

---

## 5. Risks

**The SLEIGH subset is bigger than it looks.** 60 subtables include recursive
ones. *Mitigation:* `sleigh-mini` fails loudly on unknown constructs rather
than guessing; the hairy four are hand-written by design (Phase 3).

**Divergence from llvm-objdump on untested encodings.** Fully expected, and
the point. *Mitigation:* it is a reported finding, with the triggering bytes,
and the fuzzer's corpus is committed so it reproduces.

**Upstream SLEIGH changes.** Quarkslab may update the spec. *Mitigation:*
regeneration is a `cargo build`; CI pins the upstream commit and a drift
check reports when the spec moved.

**Metal being decorative.** Addressed by scoping it to the one workload where
the GPU genuinely wins, and saying so in the README (§2.1).

---

## 6. What the risks actually did

**The SLEIGH subset was bigger than it looked** — in a way the mitigation did
not cover. `sleigh-mini` failing loudly on unknown constructs worked, but the
failures that cost time were the ones where it did *not* fail: 24 forms whose
display section prints a literal `{`, so naive brace counting swallowed the
next definition; and `;` inside a multi-line `[...]` action block looking like
a statement terminator. Both produced a parse that was quietly short, not an
error. What saved it was counting forms against the specification's own total
and refusing to proceed on a mismatch.

**Divergence from llvm-objdump happened, and was the point.** Three real
decoder bugs, all found by the fuzzer, none reachable from the 36-instruction
sample. The one that mattered most — forms needing guards for the subtables
they invoke — would never have shown up without generated C.

**Upstream SLEIGH changes** are still a `cargo build`, and the pin is now by
commit *and* by per-file SHA-256, printable with `pi32d --sources`. That
turned out to matter for a reason the plan did not foresee: the installed
Ghidra module's revision could not be read reliably from git, so the hashes
are what make the three-way comparison's premise checkable instead of assumed.

That regeneration claim has since been exercised rather than asserted. Upstream
[PR #1](https://github.com/quarkslab/ghidra-jieli/pull/1) is open and more than
doubles the form count, 326 → 838; extracting its branch into the same IR and
rebuilding `pi32d` from it took no code changes, and re-running the probe set
against it is what makes the findings in §4 reportable — a finding you cannot
measure against the work already in flight is a finding you should not file.
The spec moving is the expected case, not the risk; the risk was only ever
tracking it by hand.

**Metal was decorative at first, and measurably so.** The first kernel ran in
1.75 s against 1.75 s for ten CPU threads — scoping it to the right workload
was necessary but not sufficient. Two occupancy fixes got it to 0.49 s, and
the honest version of the claim is 3.5x on one workload, with every counter
cross-checked against the CPU implementation.
