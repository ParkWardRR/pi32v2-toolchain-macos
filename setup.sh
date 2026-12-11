#!/usr/bin/env bash
# SPDX-License-Identifier: BlueOak-1.0.0
# Install a native pi32v2 toolchain and disassembler on macOS (Apple Silicon).
#
#   ./setup.sh                 # install both, verify checksums
#   ./setup.sh --check         # report what is already installed
#
# Neither tool is ours. This script fetches them at pinned versions, verifies
# them, puts them where ./verify.sh expects, and tells you what it did.
#   compiler:      jvitkauskas/pi32v2-llvm   (LLVM, Apache-2.0 w/ LLVM exception)
#   disassembler:  quarkslab/ghidra-jieli    (Apache-2.0)
# See NOTICE.md.

set -euo pipefail

LLVM_REL="${LLVM_REL:-pi32v2-23.1.7-3}"
LLVM_VER="${LLVM_VER:-23.1.7-3}"
PREFIX="${PREFIX:-$HOME/.pi32v2}"
GHIDRA_PREFIX="${GHIDRA_PREFIX:-/opt/homebrew/opt/ghidra/libexec}"

note() { printf '==> %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

arch=$(uname -m)
case "$(uname -s)-$arch" in
    Darwin-arm64) PLAT=macos-arm64 ;;
    Darwin-x86_64) PLAT=macos-x64 ;;
    Linux-x86_64) PLAT=linux-x64 ;;
    Linux-aarch64) PLAT=linux-arm64 ;;
    *) die "unsupported host: $(uname -s)-$arch" ;;
esac
note "host: $(uname -s) $arch -> $PLAT"

TOOLCHAIN="$PREFIX/pi32v2-llvm-$LLVM_VER-$PLAT"

if [[ ${1:-} == --check ]]; then
    if [[ -x "$TOOLCHAIN/bin/clang" ]]; then
        note "compiler: $("$TOOLCHAIN/bin/clang" --version | head -1)"
        note "          $(file -b "$TOOLCHAIN/bin/clang")"
    else
        note "compiler: NOT installed (expected $TOOLCHAIN/bin/clang)"
    fi
    if [[ -f "$GHIDRA_PREFIX/Ghidra/Processors/JieLi/data/languages/pi32v2.sla" ]]; then
        note "ghidra-jieli: installed, pi32v2.sla present"
    else
        note "ghidra-jieli: NOT installed under $GHIDRA_PREFIX"
    fi
    exit 0
fi

# ── 1. the compiler ────────────────────────────────────────────────────────
mkdir -p "$PREFIX"
cd "$PREFIX"
ASSET="pi32v2-llvm-$LLVM_VER-$PLAT.tar.xz"

if [[ -x "$TOOLCHAIN/bin/clang" ]]; then
    note "compiler already at $TOOLCHAIN"
else
    if [[ ! -f $ASSET ]]; then
        note "downloading $ASSET"
        command -v gh >/dev/null \
            && gh release download "$LLVM_REL" --repo jvitkauskas/pi32v2-llvm \
                 --pattern "$ASSET" --pattern SHA256SUMS --clobber \
            || die "needs the gh CLI (brew install gh), or download $ASSET by hand"
    fi

    # Verify BEFORE extracting. This is a compiler: it will run with your
    # privileges over every source file you build.
    if [[ -f SHA256SUMS ]]; then
        note "verifying checksum"
        grep "$ASSET" SHA256SUMS | shasum -a 256 -c - \
            || die "checksum mismatch on $ASSET — do not use it"
    else
        die "no SHA256SUMS alongside $ASSET; refusing to extract unverified"
    fi

    note "extracting"
    tar -xf "$ASSET"
fi

[[ -x "$TOOLCHAIN/bin/clang" ]] || die "extracted, but no clang at $TOOLCHAIN/bin"
note "compiler: $("$TOOLCHAIN/bin/clang" --version | head -1)"
"$TOOLCHAIN/bin/clang" --print-targets 2>/dev/null | grep -q pi32v2 \
    || die "this build has no pi32v2 target"
note "pi32v2 target: present"

# ── 2. the disassembler ────────────────────────────────────────────────────
#
# ghidra-jieli is a Ghidra *processor module*: a directory dropped into
# Ghidra's Processors/ tree. It is not a plugin you install from the UI.
if [[ -f "$GHIDRA_PREFIX/Ghidra/Processors/JieLi/data/languages/pi32v2.sla" ]]; then
    note "ghidra-jieli already installed"
else
    [[ -d "$GHIDRA_PREFIX/Ghidra/Processors" ]] \
        || die "no Ghidra at $GHIDRA_PREFIX (brew install --cask ghidra, or set GHIDRA_PREFIX)"
    tmp=$(mktemp -d)
    note "cloning quarkslab/ghidra-jieli"
    git clone --quiet --depth 1 https://github.com/quarkslab/ghidra-jieli "$tmp/gj"
    src=$(find "$tmp/gj" -type d -name JieLi -maxdepth 3 | head -1)
    [[ -n $src ]] || src="$tmp/gj"
    note "installing to $GHIDRA_PREFIX/Ghidra/Processors/JieLi"
    cp -R "$src" "$GHIDRA_PREFIX/Ghidra/Processors/JieLi" \
        || die "could not write to $GHIDRA_PREFIX — may need sudo"
    rm -rf "$tmp"
fi

cat <<MSG

==> ready

    compiler       $TOOLCHAIN/bin/clang
    disassembler   $GHIDRA_PREFIX/Ghidra/Processors/JieLi

    Now prove they agree on this chip:   ./verify.sh

MSG
