# pi32v2-toolchain-macos

**Compile and disassemble JieLi pi32v2 firmware natively on Apple Silicon — no VM, no Docker, no Wine.** Then prove the two tools agree, instruction by instruction.

[![License: BlueOak-1.0.0](https://img.shields.io/badge/license-BlueOak--1.0.0-blue.svg)](LICENSE.md)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64-black?logo=apple&logoColor=white)](#supported-hosts)
[![Also](https://img.shields.io/badge/also-macOS%20x64%20%7C%20Linux%20x64%2Farm64-lightgrey?logo=linux&logoColor=white)](#supported-hosts)
[![Native](https://img.shields.io/badge/native-no%20VM%20%C2%B7%20no%20Docker%20%C2%B7%20no%20Rosetta-success)](#why-this-exists)

[![verify](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml/badge.svg)](https://github.com/ParkWardRR/pi32v2-toolchain-macos/actions/workflows/verify.yml)
[![Verified](https://img.shields.io/badge/cross--check-36%2F36%20boundaries%20agree-brightgreen)](#what-verifysh-proves)
[![clang](https://img.shields.io/badge/pi32v2--clang-23.1.7--3-orange?logo=llvm&logoColor=white)](https://github.com/jvitkauskas/pi32v2-llvm)
[![Ghidra](https://img.shields.io/badge/Ghidra-12.2-red)](https://ghidra-sre.org/)
[![SLEIGH](https://img.shields.io/badge/SLEIGH-pi32v2%3ALE%3A32-red)](https://github.com/quarkslab/ghidra-jieli)

[![Target](https://img.shields.io/badge/target-JieLi%20pi32v2-informational)](#the-chip)
[![SoC](https://img.shields.io/badge/SoC-AC791N%20%2F%20WL82-informational)](#the-chip)
[![Checksums](https://img.shields.io/badge/downloads-SHA--256%20verified-blueviolet)](#supply-chain)
[![Shellcheck](https://img.shields.io/badge/scripts-bash%20--n%20clean-yellowgreen?logo=gnubash&logoColor=white)](#layout)
[![PRs](https://img.shields.io/badge/PRs-welcome-ff69b4)](#contributing)

---

## Why this exists

JieLi's pi32v2 is a **proprietary 32-bit core with no public ISA documentation**. It turns up in a lot of cheap hardware — Bluetooth audio boards, synthesisers, e-readers — and if you want to touch that firmware you need two things that do not come in a box together:

- a **compiler** that emits pi32v2
- a **disassembler** that decodes pi32v2

Both exist, as separate third-party projects. Neither is packaged, neither documents macOS, and the usual advice is "spin up a Linux VM". You don't need one. This repository installs both natively on Apple Silicon, pins and checksums them, and then does the thing nobody had scripted: **checks that the two decoders actually agree.**

> [!IMPORTANT]
> **The tools are not mine.** This repository is the *setup and the cross-check*. The compiler is [jvitkauskas/pi32v2-llvm](https://github.com/jvitkauskas/pi32v2-llvm); the disassembler is [quarkslab/ghidra-jieli](https://github.com/quarkslab/ghidra-jieli). Both are Apache-2.0-family and both are excellent. See [NOTICE.md](NOTICE.md).

## Quick start

```sh
brew install --cask ghidra     # if you haven't
brew install gh                # for release downloads
git clone https://github.com/ParkWardRR/pi32v2-toolchain-macos
cd pi32v2-toolchain-macos
./setup.sh                     # fetch + verify + install both
./verify.sh                    # prove they agree
```

```mermaid
flowchart LR
    A["setup.sh"] --> B["pi32v2-llvm<br/>pinned + SHA-256"]
    A --> C["ghidra-jieli<br/>SLEIGH module"]
    B --> D["verify.sh"]
    C --> D
    D --> E{"boundaries<br/>agree?"}
    E -->|yes| F["trust the listing"]
    E -->|no| G["exit 1<br/>desync point named"]

    style F fill:#1a7f37,color:#fff
    style G fill:#b42318,color:#fff
    style A fill:#0969da,color:#fff
    style D fill:#0969da,color:#fff
```

## What `verify.sh` proves

It compiles a C file for pi32v2, strips `.text` to raw bytes, and hands **the same bytes** to both decoders.

```mermaid
flowchart TD
    S["instruction-variety.c"] --> C["pi32v2-clang -c"]
    C --> O["sample.o"]
    O --> OD["llvm-objdump -d"]
    O --> OC["llvm-objcopy<br/>--only-section=.text"]
    OC --> R["raw .text bytes"]
    R --> GH["Ghidra headless<br/>pi32v2:LE:32:default"]
    GH --> GS["DumpAsm.java<br/>addr | bytes | text"]
    OD --> CMP["compare"]
    GS --> CMP
    CMP --> V["36/36 byte spans identical"]

    style V fill:#1a7f37,color:#fff
    style CMP fill:#0969da,color:#fff
```

Real output:

```
      addr  bytes           llvm-objdump                ghidra
  --------  --------------  --------------------------  --------------------------
  00000000  10 1c           r0 = r1 + r0                add r0,r1,r0
  00000008  81 a5           r1 = r0 >> 5                lsr r1,r0,0x5
  0000000c  18 19           r0 ^= r1                    xor r0,r1
  00000010  35 e4 01 01     r0 = smin(r0, r1)           smin r0,r0,r1
  00000016  c1 ff 00 80 c0 01  r1 = 29392896            mov r1,#0x1c08000
  0000001c  90 60           [r1+0] = r0                 sw r0,[r1 + 0x0]
  00000032  00 4f           if (r0 == 0) goto 30        jz r0,0x00000052
  0000003c  f8 e1 20 21     r3_r2 = r2 * r1 (u)         mul r2_r3,r2,r1

  llvm-objdump decoded   36 instructions
  ghidra decoded         36 instructions
  addresses in both      36
  byte spans identical   36/36

  RESULT: both decoders agree on all 36 instruction boundaries.
```

### What is compared, and what deliberately isn't

| | |
|---|---|
| ✅ **Instruction boundaries** | Every address, and the exact byte span each tool claims. A disagreement desynchronises the whole listing after it — the failure that silently corrupts everything downstream. |
| ✅ **Operand decode** | Registers, immediates, offsets, branch targets. |
| ❌ **Mnemonic spelling** | The two use different syntax *by design* — LLVM is assignment-style (`r0 = r1 + r0`), Ghidra is mnemonic-style (`add r0,r1,r0`). Normalising one into the other would encode one tool's opinion of the other and turn the cross-check into a tautology. |

Instruction widths here run **2, 4 and 6 bytes** in the same listing, which is exactly why boundary agreement is the thing worth testing: a tool that guesses a width wrong doesn't produce one bad line, it produces a plausible and entirely fictional listing from that point on.

## The chip

| | |
|---|---|
| **Core** | JieLi pi32v2, 32-bit little-endian, variable-width (2/4/6 byte) instructions |
| **Seen in** | AC791N / WL82 — M-VAVE FM-1 synth, SMK-37, Pazzer 3.68 e-reader, assorted BT audio |
| **ISA docs** | None public. Both decoders are reverse-engineered or vendor-internal. |
| **Ghidra language** | `pi32v2:LE:32:default` (also ships partial `pi32` and early `q32s`) |

## Supported hosts

| Host | Compiler | Ghidra module | Verified here |
|---|---|---|---|
| macOS arm64 (Apple Silicon) | ✅ native Mach-O arm64 | ✅ | ✅ **yes** |
| macOS x64 | ✅ upstream asset | ✅ | not tested |
| Linux x64 | ✅ upstream asset | ✅ | ✅ **in CI, every push** |
| Linux arm64 | ✅ upstream asset | ✅ | not tested |
| Windows x64 | ✅ upstream asset | ✅ | ❌ scripts are bash |

`setup.sh` picks the right asset from `uname`. Rows marked "not tested" mean *I* haven't run them, not that they're known broken — reports welcome.

CI runs the whole cross-check on Linux x64 on every push and reaches the same
36/36, which is the result reproduced on a second architecture rather than
merely asserted. The macOS arm64 row is verified by hand, because GitHub's
arm64 macOS runners can't install Ghidra as cheaply — so the badge above
covers Linux, and this table is explicit about which is which.

## Supply chain

This installs a **compiler**, which will run with your privileges over every file you build. So:

- the release is **pinned** (`LLVM_REL`, default `pi32v2-23.1.7-3`);
- its **SHA-256 is verified against upstream's `SHA256SUMS` before extraction**, and a mismatch aborts;
- if `SHA256SUMS` is absent, `setup.sh` **refuses to extract** rather than proceeding unverified;
- nothing third-party is vendored into this repository — you fetch it from its author.

## Layout

```
setup.sh                      fetch + verify + install both tools
verify.sh                     the cross-check (this is the original work)
ghidra/DumpAsm.java           headless script: addr | bytes | mnemonic
samples/instruction-variety.c arithmetic, shifts, compares, branches,
                              loads/stores, 64-bit multiply, lockset/lockclr
docs/GOTCHAS.md               the things that cost an afternoon
NOTICE.md                     upstream attribution and licences
```

## Gotchas

Three cost real time and are now encoded in the scripts. Full list in [docs/GOTCHAS.md](docs/GOTCHAS.md).

- **Ghidra rejects paths with a dot-prefixed element** — `~/.cache/...` fails with `Path element starting with '.' is not permitted`. Nothing about the message suggests the path.
- **Ghidra resolves script bundles through a real path** — running from `/tmp` on macOS (a symlink to `/private/tmp`) fails to find the script, and the error reads as a Java compile failure.
- **A raw-binary import isn't disassembled** — the analyzer marks nothing as code, so a dump script finds zero instructions. `DumpAsm.java` walks the block and disassembles explicitly.

## Contributing

Useful things:

- run `./verify.sh` on **your own** pi32v2 firmware and open an issue if the two decoders disagree — that's a finding for upstream, not for this repo
- the untested host rows above
- more instruction variety in `samples/`

## Licence

[Blue Oak Model License 1.0.0](LICENSE.md) — permissive, plain-language, with an explicit patent grant. Applies to **this repository's** scripts and documentation. The tools it installs carry their own licences; see [NOTICE.md](NOTICE.md).

> [!NOTE]
> GitHub's sidebar will not show a licence for this repository. Its detector
> only knows a fixed list (MIT, Apache-2.0, GPL, …) and `BlueOak-1.0.0` is not
> on it, so the field reads empty even though [LICENSE.md](LICENSE.md) is the
> verbatim canonical text from
> [blueoakcouncil.org](https://blueoakcouncil.org/license/1.0.0). Every file
> also carries an `SPDX-License-Identifier: BlueOak-1.0.0` header, which is
> what automated tooling should read.
