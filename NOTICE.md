# Notice — what is mine and what is not

Three upstream projects make this repository possible. One of them is a
**dependency of the generated code in this repository**, which is a stronger
relationship than the first version of this file described, and the most
important thing on this page.

## The ISA data is derived from ghidra-jieli

- **Author:** [Quarkslab](https://github.com/quarkslab)
- **Source:** https://github.com/quarkslab/ghidra-jieli
- **Licence:** Apache-2.0
- **Pinned at:** `e1bd0707874b77b759401555d24839ad43af1267`
- **What it is:** a Ghidra processor module containing reverse-engineered
  SLEIGH specifications for JieLi's `pi32`, `pi32v2` and `q32s` cores.

`pi32d` does not call Ghidra, and does not ship Ghidra's code. But its decode
tables are **generated from** `ghidra-jieli`'s SLEIGH specification:

- `crates/sleigh-mini` parses the `.slaspec` and `.sinc` sources;
- `crates/pi32v2-isa/isa/pi32v2.isa.json` is the extracted result, **committed
  to this repository**, carrying the upstream commit and a SHA-256 for each of
  the 12 source files it was derived from;
- `crates/pi32v2-isa/build.rs` turns that into Rust decode tables, and emits
  each form's originating SLEIGH source line into the generated code.

So every instruction `pi32d` recognises, every bit pattern it matches, and
every operand it renders traces back to somebody else's reverse engineering.
`pi32d --spec` prints the commit; `pi32d --sources` prints the per-file
hashes.

**The hard part is theirs.** Deriving a bit-exact model of an undocumented
proprietary ISA is the work. Reading that model quickly is not. Please credit
and star the upstream.

Apache-2.0 is satisfied by attribution and by preserving the licence notice;
this file, the generated tables' header comment, and the `provenance` block in
the committed IR all carry it. No Apache-2.0 source file is vendored here —
only data extracted from them, which is why the pin is by content hash as well
as by commit.

## The compiler is installed, not included

- **Author:** [Jonas Vitkauskas](https://github.com/jvitkauskas)
- **Source:** https://github.com/jvitkauskas/pi32v2-llvm
- **Licence:** Apache-2.0 with LLVM exceptions (it is an LLVM fork; see the
  `LICENSE.TXT` in the release you download)
- **Pinned at:** release `pi32v2-23.1.7-3`
- **What it is:** LLVM with a real backend for JieLi's pi32v2 — `clang`,
  `ld.lld`, `llvm-objdump`, the lot. Without this there is no way to build
  code for the part at all.

Nothing from it is vendored. `pi32v2ctl setup` fetches the release from its
author, verifies its SHA-256 against upstream's `SHA256SUMS` before
extracting, and refuses to extract if that file is missing.

It is also the **reference decoder** for the cross-check: `llvm-objdump` from
this toolchain is the vendor's own answer, and `pi32v2ctl verify` compares
`pi32d` against it.

## The JLFS container format is somebody else's reverse engineering

- **Author:** [kagaimiq](https://github.com/kagaimiq)
- **Sources:** https://github.com/kagaimiq/jielie (`datafmt/jlfs.md`, the format
  description) and https://github.com/kagaimiq/jl-misctools
  (`firmware/mkjlfs.py`, MIT, which writes images in that format)
- **What it is:** the layout of a JieLi flash image — the 32-byte flash header,
  the 32-byte member entries, the attribute bits, the CRC and the "ENC" cipher.

`go/internal/jlfs` is an independent Go implementation written against that
description and checked against `mkjlfs.py`'s behaviour. No code is vendored
from either project, and no firmware is. But the format is not documented by
JieLi, and knowing that attribute bit 6 means "compressed" — which is the whole
reason `members` and `cat` exist — is their finding, not ours. Credit and star
the upstream.

What is *not* theirs, because nobody had written it down: the compressed-member
codec. JieLi's own unpacker records `compressed = True` and stops. The block
chain in `go/internal/jlfs/compress.go` was identified from the SPL's own
decompressor and verified against stock artifacts, as described there.

## Ghidra

- **Source:** https://ghidra-sre.org/
- **Licence:** Apache-2.0
- **Required:** no.

Ghidra is needed only for the optional third opinion, `verify -with-ghidra`.
That opinion is load-bearing but not routine: when `pi32d` and `llvm-objdump`
disagree, asking a second independent implementation of the *same*
specification is the only way to tell a bug in this repository from a defect
in the specification. See the spec-defect registry in
`go/internal/xcheck/specdefect.go`.

## Mine, under Blue Oak 1.0.0

- `crates/sleigh-mini` — the SLEIGH-subset parser and IR
- `crates/pi32v2-isa` — the table generator, hand-written subtables, and the
  table export format
- `crates/pi32v2-dis` — the decoder, its NEON paths, block framing, and the
  exhaustive sweep
- `crates/pi32v2-cli` — `pi32d`
- `go/` — `pi32v2ctl`: setup, verification, differential fuzzer, sweep driver,
  the comparison logic, and the firmware-reading commands (`disasm`,
  `members`, `cat`) with `go/internal/jlfs`
- `metal/sweep.metal`, `metal/sweep.m` — the GPU sweep and its driver
- `ghidra/DumpAsm.java` — headless dump of Ghidra's decode in a diffable form
- `samples/`, `tests/corpus/`, and the documentation

The generated files under `crates/pi32v2-isa/isa/` and in `OUT_DIR` are
derived from Apache-2.0 data as described above.

## On the firmware this was built for

The harness came out of a port of an e-reader firmware to an AC791N/WL82
device. That work is separate and is not in this repository. Nothing here
contains vendor firmware, extracted binaries, or SDK material.
