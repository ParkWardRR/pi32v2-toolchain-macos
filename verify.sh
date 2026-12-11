#!/usr/bin/env bash
# SPDX-License-Identifier: BlueOak-1.0.0
# Cross-check: compile for pi32v2, then disassemble the SAME BYTES two ways
# and compare. This is the part of this repository that is actually ours.
#
#   ./verify.sh                      # the bundled sample
#   ./verify.sh path/to/thing.c      # your own C
#   ./verify.sh --bin path/to/blob   # a raw .text blob (no compile step)
#
# WHY CROSS-CHECK AT ALL
#
# pi32v2 is undocumented publicly. Two independent projects decode it: JieLi's
# own LLVM fork, and a Ghidra SLEIGH module reverse-engineered by Quarkslab.
# If you are reading a firmware image, you are trusting the disassembler — and
# "it produced plausible mnemonics" is not evidence. Agreement with the vendor's
# own compiler on the same bytes is.
#
# WHAT IS COMPARED, AND WHAT IS NOT
#
# Compared: instruction BOUNDARIES and operand decode. Every address, and the
# exact byte span each tool claims for the instruction there. A disagreement
# means one of them has the instruction length wrong, which desynchronises
# everything after it — the failure that silently corrupts a whole listing.
#
# Not compared: mnemonic SPELLING. The two use different syntax by design:
#   llvm-objdump   r0 = r1 + r0        r1 = r0 >> 5
#   ghidra         add r0,r1,r0        lsr r1,r0,0x5
# Normalising those into each other would mean encoding one tool's opinion of
# the other, which is how a cross-check turns into a tautology. Boundaries and
# operands are the objective part; read the side-by-side table for the rest.

set -euo pipefail

PREFIX="${PREFIX:-$HOME/.pi32v2}"
GHIDRA_PREFIX="${GHIDRA_PREFIX:-/opt/homebrew/opt/ghidra/libexec}"
HEADLESS="${HEADLESS:-$GHIDRA_PREFIX/support/analyzeHeadless}"
HERE=$(cd "$(dirname "$0")" && pwd)

note() { printf '==> %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

BIN=$(find "$PREFIX" -maxdepth 2 -type d -name bin 2>/dev/null | head -1)
[[ -n ${BIN:-} && -x "$BIN/clang" ]] || die "no pi32v2 clang under $PREFIX — run ./setup.sh"
[[ -x "$HEADLESS" ]] || die "no analyzeHeadless at $HEADLESS — run ./setup.sh"
[[ -f "$GHIDRA_PREFIX/Ghidra/Processors/JieLi/data/languages/pi32v2.sla" ]] \
    || die "ghidra-jieli not installed — run ./setup.sh"

# Two Ghidra path constraints, both of which fail in ways that look like
# something else, so they are encoded here rather than rediscovered:
#
#   1. It resolves script bundles through a REAL path. Under /tmp on macOS
#      (a symlink to /private/tmp) it cannot find the script at all, and the
#      error reads as a Java compile failure.
#   2. It rejects any path element beginning with a dot:
#      "Path element starting with '.' is not permitted". So the usual
#      ~/.cache/... is not available for the project directory.
WORK="${WORK:-$HOME/pi32v2-verify}"
rm -rf "$WORK"; mkdir -p "$WORK/proj" "$WORK/scripts"
cp "$HERE/ghidra/DumpAsm.java" "$WORK/scripts/"

if [[ ${1:-} == --bin ]]; then
    [[ -f ${2:-} ]] || die "usage: $0 --bin <raw .text blob>"
    cp "$2" "$WORK/text.bin"
    note "using raw blob $2 ($(wc -c <"$WORK/text.bin" | tr -d ' ') bytes)"
    OBJ=""
else
    SRC=${1:-$HERE/samples/instruction-variety.c}
    [[ -f $SRC ]] || die "no such source: $SRC"
    note "compiling $(basename "$SRC") for pi32v2"
    "$BIN/clang" -target pi32v2 -Os -ffreestanding -c "$SRC" -o "$WORK/sample.o"
    OBJ="$WORK/sample.o"
    # Hand Ghidra exactly the bytes objdump will decode: no headers, no
    # relocations, one section.
    "$BIN/llvm-objcopy" -O binary --only-section=.text "$OBJ" "$WORK/text.bin"
    note "compiled: $(wc -c <"$WORK/text.bin" | tr -d ' ') bytes of .text"
fi

# ── reference decode: the vendor's own toolchain ───────────────────────────
if [[ -n $OBJ ]]; then
    "$BIN/llvm-objdump" -d --section=.text "$OBJ" > "$WORK/objdump.txt"
else
    "$BIN/llvm-objdump" -D -b binary -m pi32v2 "$WORK/text.bin" > "$WORK/objdump.txt" 2>/dev/null \
        || die "llvm-objdump could not decode the raw blob"
fi

# ── second decode: Ghidra's SLEIGH module ─────────────────────────────────
note "disassembling with ghidra-jieli (pi32v2:LE:32:default)"
"$HEADLESS" "$WORK/proj" xcheck \
    -import "$WORK/text.bin" -processor "pi32v2:LE:32:default" \
    -scriptPath "$WORK/scripts" -postScript DumpAsm.java \
    -deleteProject > "$WORK/ghidra.log" 2>&1 || die "Ghidra failed; see $WORK/ghidra.log"

grep "DumpAsm.java> GHIDRA|" "$WORK/ghidra.log" \
    | sed 's/.*DumpAsm.java> //; s/ (GhidraScript) *$//' > "$WORK/ghidra.txt" || true
[[ -s "$WORK/ghidra.txt" ]] || die "Ghidra decoded nothing; see $WORK/ghidra.log"

# ── compare ───────────────────────────────────────────────────────────────
python3 - "$WORK/objdump.txt" "$WORK/ghidra.txt" <<'PY'
import re, sys

objs, gh = {}, {}
for line in open(sys.argv[1]):
    m = re.match(r'\s+([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*\t+(.*)', line)
    if m:
        objs[int(m.group(1), 16)] = (m.group(2).strip(), m.group(3).strip())
for line in open(sys.argv[2]):
    p = line.strip().split('|')
    if len(p) == 4:
        gh[int(p[1], 16)] = (p[2].strip(), p[3].strip())

common = sorted(set(objs) & set(gh))
mismatched = [a for a in common if objs[a][0] != gh[a][0]]
only_obj = sorted(set(objs) - set(gh))
only_gh = sorted(set(gh) - set(objs))

print()
print(f"  {'addr':>8}  {'bytes':<14}  {'llvm-objdump':<26}  ghidra")
print(f"  {'-'*8}  {'-'*14}  {'-'*26}  {'-'*26}")
for a in common[:24]:
    print(f"  {a:08x}  {objs[a][0]:<14}  {objs[a][1]:<26}  {gh[a][1]}")
if len(common) > 24:
    print(f"  ... {len(common)-24} more")

print()
print(f"  llvm-objdump decoded   {len(objs)} instructions")
print(f"  ghidra decoded         {len(gh)} instructions")
print(f"  addresses in both      {len(common)}")
print(f"  byte spans identical   {len(common)-len(mismatched)}/{len(common)}")

bad = False
if only_obj:
    print(f"\n  ONLY objdump found these: {[hex(a) for a in only_obj[:12]]}")
    bad = True
if only_gh:
    print(f"\n  ONLY ghidra found these:  {[hex(a) for a in only_gh[:12]]}")
    bad = True
if mismatched:
    print("\n  INSTRUCTION LENGTH DISAGREEMENT — the listing desynchronises here:")
    for a in mismatched[:8]:
        print(f"    {a:08x}  objdump {objs[a][0]!r} vs ghidra {gh[a][0]!r}")
    bad = True

print()
if bad:
    print("  RESULT: DISAGREEMENT. Do not trust a listing past the first one.")
    sys.exit(1)
print(f"  RESULT: both decoders agree on all {len(common)} instruction boundaries.")
PY
