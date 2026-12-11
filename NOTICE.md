# Notice — what is mine and what is not

This repository is **setup automation and a cross-validation harness**. The two
tools it installs are other people's work, fetched from their authors at pinned
versions. Nothing third-party is vendored here.

## Installed, not included

### pi32v2-llvm — the compiler

- **Author:** [Jonas Vitkauskas](https://github.com/jvitkauskas)
- **Source:** https://github.com/jvitkauskas/pi32v2-llvm
- **Licence:** Apache-2.0 with LLVM exceptions (it is an LLVM fork; see the
  `LICENSE.TXT` in the release you download)
- **What it is:** LLVM with a real backend for JieLi's pi32v2 — `clang`,
  `ld.lld`, `llvm-objdump`, the lot. Without this there is no way to build
  code for the part at all.

### ghidra-jieli — the disassembler

- **Author:** [Quarkslab](https://github.com/quarkslab)
- **Source:** https://github.com/quarkslab/ghidra-jieli
- **Licence:** Apache-2.0
- **What it is:** a Ghidra processor module with SLEIGH specifications for
  JieLi's `pi32`, `pi32v2` and `q32s` cores, reverse-engineered. Ships a
  prebuilt `pi32v2.sla`.

Please credit and star the upstreams. The hard part — a backend for an
undocumented ISA, and an independent SLEIGH model of it — is theirs. All this
repository does is make the two meet on a Mac and check they tell the same
story.

## Mine, under Blue Oak 1.0.0

- `setup.sh` — host detection, pinned fetch, checksum verification, install
- `verify.sh` — the cross-check: compile, strip to raw bytes, disassemble
  twice, compare instruction boundaries and operands
- `ghidra/DumpAsm.java` — headless dump of Ghidra's decode in a diffable form
- `samples/instruction-variety.c`
- the documentation

## On the firmware this was built for

The harness came out of a port of an e-reader firmware to an AC791N/WL82
device. That work is separate and is not in this repository. Nothing here
contains vendor firmware, extracted binaries, or SDK material.
