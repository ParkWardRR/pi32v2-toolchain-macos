<!-- SPDX-License-Identifier: BlueOak-1.0.0 -->

# Changelog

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
