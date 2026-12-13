// SPDX-License-Identifier: BlueOak-1.0.0

// Package toolchain locates and installs the upstream pi32v2 compiler.
//
// This is a *compiler*: it will run with your privileges over every source
// file you build. So the release is pinned, its SHA-256 is verified against
// upstream's SHA256SUMS before anything is extracted, and a missing
// SHA256SUMS aborts rather than proceeding unverified. That discipline is
// inherited verbatim from the shell script this replaces.
//
// What changed is the dependency list. The old script needed bash, the GitHub
// `gh` CLI and `python3`; this needs nothing outside the Go standard library.
package toolchain

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultRelease is the pinned upstream release.
	DefaultRelease = "pi32v2-23.1.7-3"
	// DefaultVersion is the version embedded in asset names.
	DefaultVersion = "23.1.7-3"
	// Repo is the upstream compiler project.
	Repo = "jvitkauskas/pi32v2-llvm"
	// SpecRepo is the upstream SLEIGH specification the decoder is
	// generated from.
	SpecRepo = "https://github.com/quarkslab/ghidra-jieli"
	// SpecCommit is the pinned spec commit. Must match pi32d --spec.
	SpecCommit = "e1bd0707874b77b759401555d24839ad43af1267"
)

// Config says where things live.
type Config struct {
	Prefix  string // where the compiler is installed, default ~/.pi32v2
	Release string
	Version string
}

// DefaultConfig honours the same environment variables the shell script did.
func DefaultConfig() Config {
	home, _ := os.UserHomeDir()
	c := Config{
		Prefix:  filepath.Join(home, ".pi32v2"),
		Release: DefaultRelease,
		Version: DefaultVersion,
	}
	if v := os.Getenv("PREFIX"); v != "" {
		c.Prefix = v
	}
	if v := os.Getenv("LLVM_REL"); v != "" {
		c.Release = v
	}
	if v := os.Getenv("LLVM_VER"); v != "" {
		c.Version = v
	}
	return c
}

// Platform returns the upstream asset platform for this host.
func Platform() (string, error) {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64":
		return "macos-arm64", nil
	case "darwin/amd64":
		return "macos-x64", nil
	case "linux/amd64":
		return "linux-x64", nil
	case "linux/arm64":
		return "linux-arm64", nil
	default:
		return "", fmt.Errorf("unsupported host: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

// Dir is where a given platform's toolchain is unpacked.
func (c Config) Dir(platform string) string {
	return filepath.Join(c.Prefix, fmt.Sprintf("pi32v2-llvm-%s-%s", c.Version, platform))
}

// Asset is the upstream archive name. Note that it carries the version and
// not the release, which is why [Config.CacheDir] exists.
func (c Config) Asset(platform string) string {
	return fmt.Sprintf("pi32v2-llvm-%s-%s.tar.xz", c.Version, platform)
}

// CacheDir is where a given release's downloads are kept. Keyed by release so
// that two releases sharing a version string cannot be confused for each
// other, nor one release's SHA256SUMS used to verify another's archive.
func (c Config) CacheDir() string {
	return filepath.Join(c.Prefix, "downloads", c.Release)
}

// BinDir finds an installed toolchain's bin directory, preferring the
// pinned version but accepting any that is already present — the same
// tolerance the shell script had, so an existing install keeps working.
func (c Config) BinDir() (string, error) {
	platform, err := Platform()
	if err == nil {
		if d := filepath.Join(c.Dir(platform), "bin"); isExec(filepath.Join(d, "clang")) {
			return d, nil
		}
	}
	entries, err := os.ReadDir(c.Prefix)
	if err != nil {
		return "", fmt.Errorf("no toolchain under %s: %w", c.Prefix, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		d := filepath.Join(c.Prefix, e.Name(), "bin")
		if isExec(filepath.Join(d, "clang")) {
			return d, nil
		}
	}
	return "", fmt.Errorf("no pi32v2 clang under %s — run `pi32v2ctl setup`", c.Prefix)
}

func isExec(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

// Status describes what is installed.
type Status struct {
	Platform     string
	ToolchainDir string
	BinDir       string
	ClangVersion string
	HasPi32v2    bool
	Installed    bool
}

// Check reports what is present without changing anything.
func (c Config) Check() Status {
	st := Status{}
	st.Platform, _ = Platform()
	if st.Platform != "" {
		st.ToolchainDir = c.Dir(st.Platform)
	}
	bin, err := c.BinDir()
	if err != nil {
		return st
	}
	st.BinDir = bin
	st.Installed = true
	if out, err := exec.Command(filepath.Join(bin, "clang"), "--version").Output(); err == nil {
		st.ClangVersion = strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	}
	if out, err := exec.Command(filepath.Join(bin, "clang"), "--print-targets").Output(); err == nil {
		st.HasPi32v2 = strings.Contains(string(out), "pi32v2")
	}
	return st
}

// Setup downloads, verifies and extracts the pinned toolchain.
//
// The order matters and is not negotiable: the checksum is verified before
// extraction, never after.
func (c Config) Setup(w io.Writer, force bool) error {
	platform, err := Platform()
	if err != nil {
		return err
	}
	dir := c.Dir(platform)
	if !force && isExec(filepath.Join(dir, "bin", "clang")) {
		fmt.Fprintf(w, "==> compiler already at %s\n", dir)
		return nil
	}

	if err := os.MkdirAll(c.Prefix, 0o755); err != nil {
		return err
	}
	// The download cache is keyed by release. Asset names carry the *version*
	// and not the release, so a flat cache made `LLVM_REL=<other>` a silent
	// no-op: the previously downloaded archive matched the expected name, and
	// the previous release's SHA256SUMS was then used to verify it. Both would
	// agree with each other and neither would be what was asked for.
	cache := c.CacheDir()
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	asset := c.Asset(platform)
	archive := filepath.Join(cache, asset)

	if _, err := os.Stat(archive); err != nil {
		fmt.Fprintf(w, "==> downloading %s\n", asset)
		url := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", Repo, c.Release, asset)
		if err := download(url, archive); err != nil {
			return fmt.Errorf("downloading %s: %w", asset, err)
		}
	}

	// Verify BEFORE extracting.
	sumsPath := filepath.Join(cache, "SHA256SUMS")
	if _, err := os.Stat(sumsPath); err != nil {
		fmt.Fprintf(w, "==> fetching SHA256SUMS\n")
		url := fmt.Sprintf("https://github.com/%s/releases/download/%s/SHA256SUMS", Repo, c.Release)
		if err := download(url, sumsPath); err != nil {
			return fmt.Errorf("no SHA256SUMS alongside %s; refusing to extract unverified: %w", asset, err)
		}
	}

	fmt.Fprintf(w, "==> verifying checksum\n")
	want, err := expectedSum(sumsPath, asset)
	if err != nil {
		return err
	}
	got, err := fileSum(archive)
	if err != nil {
		return err
	}
	if got != want {
		// Leave the bad archive in place for inspection but make very sure
		// it is not used.
		return fmt.Errorf("checksum mismatch on %s — do not use it\n  want %s\n  got  %s", asset, want, got)
	}
	fmt.Fprintf(w, "    sha256 %s ok\n", got)

	fmt.Fprintf(w, "==> extracting\n")
	if err := extractTarXz(archive, c.Prefix); err != nil {
		return fmt.Errorf("extracting %s: %w", asset, err)
	}

	if !isExec(filepath.Join(dir, "bin", "clang")) {
		return fmt.Errorf("extracted, but no clang at %s/bin", dir)
	}
	st := c.Check()
	fmt.Fprintf(w, "==> compiler: %s\n", st.ClangVersion)
	if !st.HasPi32v2 {
		return errors.New("this build has no pi32v2 target")
	}
	fmt.Fprintf(w, "==> pi32v2 target: present\n")
	return nil
}

// MaxDownload caps what a single asset may be. The pinned compiler is around
// 100 MB; a gigabyte means something is wrong, and without a cap a server
// that keeps sending bytes fills the disk.
const MaxDownload = 1 << 30

// redirectPolicy follows redirects to HTTPS only.
//
// GitHub redirects release downloads to its CDN, so redirects have to be
// followed. Go's default policy would follow one down to plain HTTP, handing
// the bytes of a compiler to anyone on the path. The checksum check would
// still catch a substitution afterwards; this refuses one step earlier, where
// the archive has not been written to disk yet.
func redirectPolicy() func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing to follow a redirect to %s://%s",
				req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
}

func download(url, dest string) error {
	client := &http.Client{
		Timeout:       10 * time.Minute,
		CheckRedirect: redirectPolicy(),
	}
	// Identify as this tool, with no user or project details in the header.
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "pi32v2ctl")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, MaxDownload+1))
	if err == nil && n > MaxDownload {
		err = fmt.Errorf("asset exceeds the %d-byte limit", int64(MaxDownload))
	}
	if err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

// expectedSum finds an asset's line in a SHA256SUMS file.
func expectedSum(sumsPath, asset string) (string, error) {
	data, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if filepath.Base(name) == asset {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("%s is not listed in SHA256SUMS; refusing to extract unverified", asset)
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// extractTarXz unpacks a .tar.xz, after checking that nothing in it writes
// outside the destination.
//
// Go has no xz decoder in its standard library and `xz` is not present on a
// stock macOS — only bsdtar is, with libarchive's lzma support — so the
// decompression has to go through `tar`. That leaves the question of who
// enforces containment.
//
// It would be comfortable to let tar do it. bsdtar does refuse an entry whose
// path contains `..` and strips a leading `/`, and it exits non-zero when it
// does, so a hostile archive already aborts the install on macOS. But that is
// a property of one implementation of tar, GNU tar's handling differs in its
// details, and "the tool we shell out to probably rejects this" is a thin
// thing to rest on for a path that unpacks a compiler.
//
// So the entry list is read first, with `tar -tf`, and every name is put
// through [SafeJoin] before anything is written. Extraction only begins if
// every entry is contained. This costs one extra decompression pass — a
// second or two for a compiler-sized archive — and in exchange the check that
// matters is in this file, where it can be read and tested, rather than
// inherited from whichever tar the host happens to ship.
func extractTarXz(archive, dest string) error {
	names, err := tarEntries(archive)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("%s lists no entries", filepath.Base(archive))
	}
	for _, name := range names {
		if _, err := SafeJoin(dest, name); err != nil {
			return fmt.Errorf("refusing to extract %s: %w", filepath.Base(archive), err)
		}
	}

	cmd := exec.Command("tar", "-xf", archive, "-C", dest)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	// Symlinks are the other way out: an entry can be contained itself and
	// still point somewhere it should not, and `tar -tf` does not report link
	// targets. Auditing the result costs a tree walk and closes that door.
	return auditSymlinks(dest)
}

// tarEntries lists an archive's member names, letting tar handle the
// decompression.
func tarEntries(archive string) ([]string, error) {
	cmd := exec.Command("tar", "-tf", archive)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w: %s",
			filepath.Base(archive), err, strings.TrimSpace(stderr.String()))
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// auditSymlinks reports any symlink under dest whose target resolves outside
// it. A symlink pointing out of the tree is how a second archive entry, or a
// later write, reaches a path the containment check already approved.
func auditSymlinks(dest string) error {
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		resolved := target
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(filepath.Dir(path), target)
		}
		if !contains(root, filepath.Clean(resolved)) {
			return fmt.Errorf("extracted symlink %q points outside the install directory, at %q",
				path, target)
		}
		return nil
	})
}

// contains reports whether p is root itself or lies under it. Both must
// already be cleaned absolute paths.
func contains(root, p string) bool {
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+string(os.PathSeparator))
}

// SafeJoin rejects an archive entry name that would write outside dest, and
// returns the path it should be written to otherwise.
//
// Rejects absolute paths, `..` traversal, and — because this runs before
// extraction rather than during it — anything that cleans to dest itself.
func SafeJoin(dest, name string) (string, error) {
	if name == "" {
		return "", errors.New("archive entry has an empty name")
	}
	// A Windows-style volume or backslash separator has no business in an
	// archive this unpacks, and filepath.Join would not normalise it here.
	if strings.ContainsAny(name, `\:`) {
		return "", fmt.Errorf("archive entry has a suspicious name: %q", name)
	}
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("archive entry is an absolute path: %q", name)
	}
	cleanDest, err := filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	p := filepath.Clean(filepath.Join(cleanDest, name))
	if p == cleanDest {
		return "", fmt.Errorf("archive entry resolves to the destination itself: %q", name)
	}
	if !contains(cleanDest, p) {
		return "", fmt.Errorf("archive entry escapes destination: %q", name)
	}
	return p, nil
}

// ReadTar walks an uncompressed tar, used by tests.
func ReadTar(r io.Reader, fn func(*tar.Header) error) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(h); err != nil {
			return err
		}
	}
}
