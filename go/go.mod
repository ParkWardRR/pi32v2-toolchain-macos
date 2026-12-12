// SPDX-License-Identifier: BlueOak-1.0.0
//
// No third-party requires, and none are wanted. This tool installs a
// compiler and verifies its checksums; its own dependency list is part of
// that argument. Everything it needs is in the standard library:
// net/http, crypto/sha256, archive/tar, compress/xz via os/exec, os/exec.
module github.com/ParkWardRR/pi32v2-toolchain-macos/go

go 1.24
