# Contributing

Small repo, simple rules.

## Most useful contribution

Run the cross-check against **real** pi32v2 firmware and report the result:

```sh
./pi32v2ctl verify -bin <your-firmware-text-blob>
```

The output tells you which of three things you found, and they go to different
places:

- **They agree.** Say so in an issue. Evidence that the ISA model is
  trustworthy on code it has not seen is worth having, and there is very
  little of it about.
- **A decoder disagreement.** Both decoders claim to know an encoding and
  disagree. That is a bug **here**, and the report should come here — with the
  bytes, which is all anyone needs to reproduce it.
- **A specification coverage gap or over-match.** The SLEIGH specification has
  no form for an encoding the vendor's compiler emits, or claims a shorter one
  than the vendor does. That is a finding for
  [ghidra-jieli](https://github.com/quarkslab/ghidra-jieli), not for this
  repository. Please file it with them; linking back here is welcome so others
  can find it.

Add `-with-ghidra` to settle which of the last two you have. When `pi32d` and
`llvm-objdump` differ, Ghidra reading the same specification is the only thing
that distinguishes a bug in this decoder from a defect in the specification it
was generated from.

```sh
./pi32v2ctl setup -ghidra-module    # install the pinned spec into Ghidra
./pi32v2ctl doctor                  # confirm it matches pi32d's tables
./pi32v2ctl verify -bin blob.bin -with-ghidra
```

## Also wanted

- the untested host rows in the README (macOS x64, Linux arm64, Windows)
- more instruction variety in `samples/`, or new generators in
  `go/cmd/pi32v2ctl/fuzz.go` — especially anything that reaches encodings the
  current generators never emit
- the 58 specification coverage gaps and the one unreachable form, upstream
- gotchas, if you hit one that isn't in `docs/GOTCHAS.md`
- SLEIGH constructs `sleigh-mini` skips. It parses the subset a disassembler
  needs and records everything it declined, with a reason, in the IR's
  `skipped` list — that list is the to-do list.

## Before you open a PR

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --release
(cd go && gofmt -l . && go vet ./... && go test ./...)
./pi32v2ctl verify
./pi32v2ctl fuzz -n 200
```

CI runs all of this, gates on `clippy -D warnings`, and asserts that the macOS
job really got the NEON paths and the Linux job really got the scalar ones.

If you touch the decoder or the generator, also run:

```sh
./pi32v2ctl sweep        # 4.29G encodings, GPU against CPU, ~2s
```

## House style

- **Say *why* in a comment when the reason is not obvious from the code.** The
  subtable-guard explanation in `crates/pi32v2-isa/build.rs` and the
  unsound-prefilter note in `crates/pi32v2-dis/src/bulk.rs` are the model: both
  record a specific thing that went wrong, so nobody has to rediscover it.
- **Name a test after what it protects, not what it calls.**
  `the_sound_table_is_much_smaller_than_the_unsound_one` exists so a tempting
  optimisation cannot return; the name says so.
- **A performance claim needs a measurement, and a GPU result needs a
  cross-check.** `pi32v2ctl sweep` runs the Metal kernel and the Rust sweep
  over the same range and fails on any differing counter. A fast number nobody
  checked is not a result.
- **Never widen the spec-defect registry without Ghidra evidence and a
  committed reproducer.** It is the one place a disagreement can be declared
  not-our-bug, which is exactly how a real bug would get buried. Its tests
  enumerate what it must refuse; keep them.
- **Do not vendor the upstream tools, and do not relicense them.** The ISA data
  is Apache-2.0 and pinned by commit *and* by per-file hash. See
  [NOTICE.md](NOTICE.md).
- No third-party Go dependencies, and no runtime Rust dependencies. Both are
  deliberate and both are easy to lose by accident.

## Licence

Contributions are under [Blue Oak 1.0.0](LICENSE.md), same as the rest. Every
file carries an `SPDX-License-Identifier` header; new ones should too.
