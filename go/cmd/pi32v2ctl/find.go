// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// repoRoot walks up from this executable and from the working directory
// looking for the repository, so the tool works from either.
func repoRoot() string {
	var starts []string
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	for _, start := range starts {
		d := start
		for i := 0; i < 8; i++ {
			if _, err := os.Stat(filepath.Join(d, "Cargo.toml")); err == nil {
				if _, err := os.Stat(filepath.Join(d, "crates")); err == nil {
					return d
				}
			}
			parent := filepath.Dir(d)
			if parent == d {
				break
			}
			d = parent
		}
	}
	return ""
}

// findPi32d locates the native disassembler.
func findPi32d() (string, error) {
	if p := os.Getenv("PI32D"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("PI32D=%s does not exist", p)
	}
	root := repoRoot()
	var candidates []string
	if root != "" {
		candidates = append(candidates,
			filepath.Join(root, "target", "release", "pi32d"),
			filepath.Join(root, "target", "debug", "pi32d"),
		)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "pi32d"))
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("pi32d not found; run `cargo build --release` or set PI32D")
}

// findSample locates the bundled C sample.
func findSample() (string, error) {
	root := repoRoot()
	if root == "" {
		return "", fmt.Errorf("cannot find the repository; pass -src")
	}
	p := filepath.Join(root, "samples", "instruction-variety.c")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("no sample at %s; pass -src", p)
	}
	return p, nil
}

// findDumpAsm locates the legacy Ghidra script, used only by -with-ghidra.
func findDumpAsm() string {
	root := repoRoot()
	if root == "" {
		return ""
	}
	p := filepath.Join(root, "ghidra", "DumpAsm.java")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// findGhidra locates a Ghidra installation, if one exists. Optional.
func findGhidra() string {
	if p := os.Getenv("GHIDRA_PREFIX"); p != "" {
		if _, err := os.Stat(filepath.Join(p, "support", "analyzeHeadless")); err == nil {
			return p
		}
		return ""
	}
	for _, p := range []string{
		"/opt/homebrew/opt/ghidra/libexec",
		"/usr/local/opt/ghidra/libexec",
		"/opt/ghidra",
	} {
		if _, err := os.Stat(filepath.Join(p, "support", "analyzeHeadless")); err == nil {
			return p
		}
	}
	return ""
}
