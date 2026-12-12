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

Nine six-byte instructions at halfword `0xff0c`, each followed by `80 00`
(`rts`) so that a desynchronised listing is obvious:

    0c ff 11 0a 07 00    0c ff cf 05 08 00    0c ff ab 04 07 00
    0c ff 59 0d 07 00    0c ff c1 0b 08 00    0c ff 44 06 08 00
    0c ff 4f 07 07 00    0c ff c8 08 07 00    0c ff 5d 06 08 00

The vendor's `llvm-objdump` reads each as a single 6-byte signed
compare-and-branch, e.g. for the last one:

    ifs (r0 > 1629) goto 16

The ghidra-jieli SLEIGH specification instead matches a 4-byte

    or [r0+0x30], #0xdd00000

leaving `08 00` as a stray halfword. pi32d and Ghidra produce the 4-byte `or`
byte for byte on all nine, which is what establishes that the specification is
wrong rather than this repository's decoder. Registered as a known upstream
over-match in `go/internal/xcheck/specdefect.go`.

The root cause is that `pi32v2_ins_logicops.sinc`'s
`or [eregA+offset], #packedimm12` form constrains halfword 1 only through the
`packedimm12` subtable. Many halfword-1 values satisfy some `packedimm12`
production while really belonging to this 6-byte compare-and-branch, for
which the specification has no form at all -- `0xff0c` also shows up in the
coverage-gap list for exactly that reason.

The defect therefore reaches every immediate the `or` form accepts, not a
handful of encodings: 22 distinct ones appeared in a single 1200-program fuzz
run. That is why the registry is keyed on the opcode and the over-matching
mnemonic rather than on byte strings.
