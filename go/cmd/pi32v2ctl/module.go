// SPDX-License-Identifier: BlueOak-1.0.0

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ParkWardRR/pi32v2-toolchain-macos/go/internal/toolchain"
)

// # Why any of this still exists
//
// pi32d does not need Ghidra. The decode tables are generated from the SLEIGH
// specification at build time, the generated IR is committed, and `verify`
// proves agreement with the vendor's own toolchain in milliseconds with no
// JVM anywhere.
//
// What Ghidra is still for is the third opinion, and that turns out to be
// load-bearing. When pi32d and llvm-objdump disagree, the only way to tell a
// bug here from a bug in the specification is to ask a second, independent
// implementation of the same specification. That is Ghidra. The spec-defect
// registry in internal/xcheck rests entirely on being able to run it.
//
// Ghidra is Java and there is no way around that on this path. The point was
// never to purge Java from the planet; it was to get it off the path anyone
// has to walk to disassemble a firmware image. It is off that path.

// SpecSource is one specification file and the hash pi32d's tables were
// generated from.
type SpecSource struct {
	File   string
	SHA256 string
	Bytes  int
}

// ModuleCheck is the result of comparing an installed Ghidra module against
// those hashes.
type ModuleCheck struct {
	Dir     string
	Commit  string
	Same    []string
	Differ  []string
	Missing []string
}

// OK reports whether the module really is the specification pi32d was built
// from. Anything else makes a three-way comparison meaningless, because the
// two decoders would be reading different documents.
func (c ModuleCheck) OK() bool {
	return len(c.Differ) == 0 && len(c.Missing) == 0 && len(c.Same) > 0
}

// specSources asks pi32d which files its tables came from. pi32d is the
// authority here: the hashes are compiled into it by the same build that
// produced the tables, so they cannot describe a different generation.
func specSources(pi32d string) (string, []SpecSource, error) {
	out, err := capture(pi32d, "--sources")
	if err != nil {
		return "", nil, fmt.Errorf("asking pi32d for its sources: %w", err)
	}
	var commit string
	var srcs []SpecSource
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == "commit" {
			commit = f[1]
			continue
		}
		if len(f) != 3 {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		srcs = append(srcs, SpecSource{SHA256: f[0], Bytes: n, File: f[2]})
	}
	if len(srcs) == 0 {
		return "", nil, fmt.Errorf("pi32d --sources listed no files")
	}
	return commit, srcs, nil
}

// checkGhidraModule compares an installed module's specification sources
// against the hashes compiled into pi32d.
//
// Deliberately a content check, not a git check. An earlier version asked
// `git rev-parse HEAD` in the module directory; because the installed module
// is a plain directory of files and not a checkout, git walked up to the
// enclosing Homebrew repository and cheerfully reported its HEAD. The answer
// was a real commit hash from an unrelated project. Hashing the files answers
// the question that actually matters, and works however the module was
// installed.
//
// Only the sources are compared. `pi32v2.sla` is Ghidra's own compiled output
// and legitimately differs between Ghidra versions.
func checkGhidraModule(ghidra, pi32d string) (ModuleCheck, error) {
	commit, srcs, err := specSources(pi32d)
	if err != nil {
		return ModuleCheck{}, err
	}
	dir := filepath.Join(ghidra, "Ghidra", "Processors", "JieLi", "data", "languages")
	c := ModuleCheck{Dir: dir, Commit: commit}
	if _, err := os.Stat(dir); err != nil {
		return c, fmt.Errorf("no module at %s: %w", dir, err)
	}
	for _, s := range srcs {
		path := filepath.Join(dir, s.File)
		raw, err := os.ReadFile(path)
		if err != nil {
			c.Missing = append(c.Missing, s.File)
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) == s.SHA256 {
			c.Same = append(c.Same, s.File)
		} else {
			c.Differ = append(c.Differ, s.File)
		}
	}
	return c, nil
}

// reportModuleCheck prints a module check, indented for `doctor`.
func reportModuleCheck(c ModuleCheck, err error) {
	if err != nil {
		fmt.Printf("                  spec sources    NOT INSTALLED (%v)\n", err)
		fmt.Printf("                                  install with: " +
			"pi32v2ctl setup -ghidra-module\n")
		return
	}
	if c.OK() {
		fmt.Printf("                  spec sources    all %d match the commit\n", len(c.Same))
		fmt.Printf("                                  pi32d was generated from, so a\n")
		fmt.Printf("                                  three-way check compares one spec\n")
		return
	}
	fmt.Printf("                  spec sources    MISMATCH: %d match, %d differ, %d missing\n",
		len(c.Same), len(c.Differ), len(c.Missing))
	for _, f := range c.Differ {
		fmt.Printf("                                  differs: %s\n", f)
	}
	for _, f := range c.Missing {
		fmt.Printf("                                  missing: %s\n", f)
	}
	fmt.Printf("                                  Ghidra would be reading a different\n")
	fmt.Printf("                                  specification, so -with-ghidra proves\n")
	fmt.Printf("                                  nothing. Fix with:\n")
	fmt.Printf("                                  pi32v2ctl setup -ghidra-module -force\n")
}

// installGhidraModule installs the ghidra-jieli SLEIGH module, pinned, into a
// Ghidra installation, then verifies it by content.
func installGhidraModule(force bool) error {
	ghidra := findGhidra()
	if ghidra == "" {
		return fmt.Errorf("no Ghidra installation found; set GHIDRA_PREFIX " +
			"to one containing support/analyzeHeadless")
	}
	pi32d, err := findPi32d()
	if err != nil {
		return err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git is needed to fetch the specification: %w", err)
	}

	dest := filepath.Join(ghidra, "Ghidra", "Processors", "JieLi")
	fmt.Printf("==> Ghidra at %s\n", ghidra)
	fmt.Printf("    module dir %s\n", dest)

	// Nothing to do if what is already there is the right specification.
	if c, err := checkGhidraModule(ghidra, pi32d); err == nil && c.OK() && !force {
		fmt.Printf("    already installed, and all %d specification sources match\n",
			len(c.Same))
		fmt.Printf("    the commit pi32d was generated from. Nothing to do.\n")
		return nil
	}
	if _, err := os.Stat(dest); err == nil && !force {
		return fmt.Errorf("%s exists but is not the pinned specification; "+
			"pass -force to replace it", dest)
	}

	// Clone into a temporary directory and copy the parts Ghidra needs. A
	// clone straight into the Processors directory would leave a .git there,
	// which is what made the old git-based check read the wrong repository.
	tmp, err := os.MkdirTemp("", "pi32v2-spec-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	src := filepath.Join(tmp, "gj")
	fmt.Printf("    cloning %s\n", toolchain.SpecRepo)
	if err := run("git", "clone", "--quiet", toolchain.SpecRepo, src); err != nil {
		return fmt.Errorf("cloning the specification: %w", err)
	}
	// Pin it. An unpinned module would drift against the tables pi32d was
	// generated from, and then the comparison would prove nothing.
	if err := run("git", "-C", src, "checkout", "--quiet", toolchain.SpecCommit); err != nil {
		return fmt.Errorf("checking out the pinned commit %s: %w",
			toolchain.SpecCommit, err)
	}

	if force {
		if err := os.RemoveAll(dest); err != nil {
			return fmt.Errorf("removing the old module: %w", err)
		}
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("creating %s (may need sudo): %w", dest, err)
	}
	if err := copyTree(filepath.Join(src, "data"), filepath.Join(dest, "data")); err != nil {
		return fmt.Errorf("installing the specification: %w", err)
	}
	// Ghidra will not load a processor directory without this.
	manifest := filepath.Join(src, "Module.manifest")
	if _, err := os.Stat(manifest); err == nil {
		if err := copyFile(manifest, filepath.Join(dest, "Module.manifest")); err != nil {
			return err
		}
	} else if err := os.WriteFile(filepath.Join(dest, "Module.manifest"), nil, 0o644); err != nil {
		return err
	}

	c, err := checkGhidraModule(ghidra, pi32d)
	if err != nil {
		return fmt.Errorf("verifying the installed module: %w", err)
	}
	if !c.OK() {
		return fmt.Errorf("installed module does not match pi32d's sources: "+
			"%d match, %d differ, %d missing", len(c.Same), len(c.Differ), len(c.Missing))
	}

	fmt.Printf("\n==> installed and verified\n")
	fmt.Printf("    All %d specification sources hash-match the commit pi32d's\n", len(c.Same))
	fmt.Printf("    tables were generated from (%s), so the two really are\n", shortSHA(c.Commit))
	fmt.Printf("    reading one specification.\n\n")
	fmt.Printf("    Ghidra compiles its own pi32v2.sla from these on first use,\n")
	fmt.Printf("    so the first run is slow.\n\n")
	fmt.Printf("    Try it:  pi32v2ctl verify -with-ghidra\n\n")
	return nil
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil // no symlinks or devices into a tool directory
		}
		return copyFile(path, target)
	})
}

func copyFile(src, dst string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, raw, 0o644)
}
