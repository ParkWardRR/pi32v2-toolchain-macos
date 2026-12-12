# Reproducers

Byte blobs that pin down a specific decoder or specification behaviour. Each
is small enough to reason about by hand and is cited by name from the code or
tests that depend on it.

Decode one with:

    ./target/release/pi32d tests/corpus/<file>.bin

Add `--xcheck` for the machine-readable form, and compare against the vendor's
own decoder with:

    ./pi32v2ctl verify -bin tests/corpus/<file>.bin -with-ghidra

## spec-overmatch-ff0c.bin

    0c ff 5d 06 08 00 80 00

Six bytes that the vendor's `llvm-objdump` reads as one instruction:

    ifs (r0 > 1629) goto 16

...and that the ghidra-jieli SLEIGH specification instead matches as a 4-byte

    or [r0+0x30], #0xdd00000

leaving `08 00` as a stray halfword. Both pi32d and Ghidra produce the 4-byte
`or`, byte for byte, which is what establishes that the specification is
wrong rather than this repository's decoder. Registered as a known upstream
over-match in `go/internal/xcheck/specdefect.go`.

The root cause is that `pi32v2_ins_logicops.sinc`'s
`or [eregA+offset], #packedimm12` form constrains halfword 1 only through the
`packedimm12` subtable. Some halfword-1 values satisfy a `packedimm12`
production while really belonging to this 6-byte compare-and-branch, for
which the specification has no form at all -- `0xff0c` also shows up in the
coverage-gap list for exactly that reason.
