# Contributing

Small repo, simple rules.

## Most useful contribution

Run `./verify.sh --bin <your-firmware-text-blob>` against **real** pi32v2
firmware and report the result.

- **They agree** — say so in an issue. Evidence that the Ghidra module is
  trustworthy on code it has not seen is worth having, and there is very
  little of it about.
- **They disagree** — `verify.sh` prints the address and both byte spans. That
  is a concrete bug report for
  [ghidra-jieli](https://github.com/quarkslab/ghidra-jieli) or
  [pi32v2-llvm](https://github.com/jvitkauskas/pi32v2-llvm). **Please file it
  with them**, not here; this repository only measures. Linking the issue back
  here is welcome so others can find it.

## Also wanted

- the untested host rows in the README (macOS x64, Linux arm64)
- more instruction variety in `samples/` — especially anything that makes the
  two decoders diverge
- gotchas, if you hit one that isn't in `docs/GOTCHAS.md`

## House style

- scripts must pass `bash -n`, and `set -euo pipefail`
- say *why* in a comment when the reason is not obvious from the code; the
  Ghidra path constraints in `verify.sh` are the model
- do not vendor the upstream tools, and do not relicense them

## Licence

Contributions are under [Blue Oak 1.0.0](LICENSE.md), same as the rest.
