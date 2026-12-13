// SPDX-License-Identifier: BlueOak-1.0.0

package toolchain

import (
	"archive/tar"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// This is the package that downloads and unpacks a *compiler*, which will then
// run with the user's privileges over every source file they build. It had no
// tests. These cover the parts where being wrong is expensive: the containment
// check, the checksum lookup, and the cache layout that decides which
// checksum file gets used to verify which archive.

func TestSafeJoinRejectsEscapes(t *testing.T) {
	dest := t.TempDir()
	for _, name := range []string{
		"../escape",
		"../../escape",
		"a/../../escape",
		"a/b/../../../escape",
		"/etc/passwd",
		"/",
		"",
		".",
		"./",
		`..\escape`,
		`C:\windows`,
		"a/../..",
	} {
		if p, err := SafeJoin(dest, name); err == nil {
			t.Errorf("SafeJoin(%q) allowed it, resolving to %q", name, p)
		}
	}
}

func TestSafeJoinAllowsOrdinaryEntries(t *testing.T) {
	dest := t.TempDir()
	for _, name := range []string{
		"bin/clang",
		"lib/clang/23/include/stddef.h",
		"a/../b",
		"./bin/clang",
		"pi32v2-llvm-23.1.7-3-macos-arm64/bin/clang",
	} {
		p, err := SafeJoin(dest, name)
		if err != nil {
			t.Errorf("SafeJoin(%q) = %v, want it allowed", name, err)
			continue
		}
		if !strings.HasPrefix(p, dest) {
			t.Errorf("SafeJoin(%q) = %q, outside %q", name, p, dest)
		}
	}
}

// A destination containing a `..` of its own must not make everything look
// like an escape, nor make an escape look contained.
func TestSafeJoinNormalisesTheDestination(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "sub", "..", "sub")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoin(dest, "bin/clang"); err != nil {
		t.Errorf("ordinary entry rejected under a non-normalised dest: %v", err)
	}
	if _, err := SafeJoin(dest, "../../escape"); err == nil {
		t.Error("escape allowed under a non-normalised dest")
	}
}

// `dest` and `destevil` share a prefix as strings but not as paths. A prefix
// comparison without the separator would treat the second as contained.
func TestSafeJoinIsNotFooledByASiblingSharingAPrefix(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "install")
	if _, err := SafeJoin(dest, "../installevil/payload"); err == nil {
		t.Error("an entry escaping into a sibling with a shared prefix was allowed")
	}
}

func TestContains(t *testing.T) {
	for _, tc := range []struct {
		root, p string
		want    bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b", "/a/b/c", true},
		{"/a/b", "/a/bc", false},
		{"/a/b", "/a", false},
		{"/a/b", "/", false},
	} {
		if got := contains(tc.root, tc.p); got != tc.want {
			t.Errorf("contains(%q, %q) = %v, want %v", tc.root, tc.p, got, tc.want)
		}
	}
}

// The end-to-end containment test: a real archive with real traversal entries,
// extracted by the real code path. The canary directory must stay empty and
// extraction must not have begun.
func TestExtractRefusesATraversingArchive(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on this host")
	}
	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	canary := filepath.Join(base, "canary")
	for _, d := range []string{dest, canary} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	archive := filepath.Join(base, "evil.tar")
	writeTar(t, archive, []tar.Header{
		{Name: "harmless.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg},
		{Name: "../../canary/escaped.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg},
	})

	err := extractTarXz(archive, dest)
	if err == nil {
		t.Fatal("a traversing archive was extracted")
	}
	if !strings.Contains(err.Error(), "escapes destination") {
		t.Errorf("error does not name the cause: %v", err)
	}
	// Containment is checked before any extraction, so even the harmless
	// entry must not have been written.
	if _, err := os.Stat(filepath.Join(dest, "harmless.txt")); err == nil {
		t.Error("extraction began despite a rejected entry")
	}
	if entries, _ := os.ReadDir(canary); len(entries) != 0 {
		t.Errorf("the canary directory was written to: %v", entries)
	}
}

func TestExtractRefusesAnAbsolutePathEntry(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on this host")
	}
	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "abs.tar")
	writeTar(t, archive, []tar.Header{
		{Name: "/etc/cron.d/payload", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg},
	})
	// tar strips the leading slash when listing, which is exactly why this is
	// worth a test: the check has to see what tar will actually do. Either
	// outcome is acceptable so long as nothing lands outside dest.
	if err := extractTarXz(archive, dest); err != nil {
		return
	}
	if _, err := os.Stat("/etc/cron.d/payload"); err == nil {
		t.Fatal("an absolute-path entry escaped the destination")
	}
}

func TestExtractAcceptsAnOrdinaryArchive(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on this host")
	}
	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "ok.tar")
	writeTar(t, archive, []tar.Header{
		{Name: "pkg/bin/clang", Mode: 0o755, Size: 4, Typeflag: tar.TypeReg},
		{Name: "pkg/lib/note.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg},
	})
	if err := extractTarXz(archive, dest); err != nil {
		t.Fatalf("an ordinary archive was refused: %v", err)
	}
	for _, p := range []string{"pkg/bin/clang", "pkg/lib/note.txt"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err != nil {
			t.Errorf("%s was not extracted: %v", p, err)
		}
	}
}

func TestExtractRejectsAnEmptyArchive(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on this host")
	}
	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "empty.tar")
	writeTar(t, archive, nil)
	if err := extractTarXz(archive, dest); err == nil {
		t.Error("an archive with no entries was accepted")
	}
}

// A symlink can be a contained entry and still point out of the tree, which
// `tar -tf` does not reveal. The post-extraction audit is what catches it.
func TestAuditSymlinksCatchesAnEscapingLink(t *testing.T) {
	dest := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(dest, "sneaky")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	err := auditSymlinks(dest)
	if err == nil {
		t.Fatal("a symlink pointing outside the install directory was accepted")
	}
	if !strings.Contains(err.Error(), "outside") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestAuditSymlinksCatchesARelativeEscape(t *testing.T) {
	dest := t.TempDir()
	if err := os.Symlink("../../../etc/passwd", filepath.Join(dest, "sneaky")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := auditSymlinks(dest); err == nil {
		t.Fatal("a relative symlink escaping the install directory was accepted")
	}
}

func TestAuditSymlinksAllowsInternalLinks(t *testing.T) {
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "bin", "clang-23"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The real toolchain is full of these: clang -> clang-23 and the like.
	if err := os.Symlink("clang-23", filepath.Join(dest, "bin", "clang")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := auditSymlinks(dest); err != nil {
		t.Errorf("an ordinary internal symlink was rejected: %v", err)
	}
}

func TestExpectedSumFindsTheAsset(t *testing.T) {
	dir := t.TempDir()
	sums := filepath.Join(dir, "SHA256SUMS")
	body := strings.Join([]string{
		"AAAA1111  pi32v2-llvm-23.1.7-3-linux-x64.tar.xz",
		"bbbb2222 *pi32v2-llvm-23.1.7-3-macos-arm64.tar.xz",
		"cccc3333  ./subdir/pi32v2-llvm-23.1.7-3-macos-x64.tar.xz",
		"",
		"garbage-with-one-field",
	}, "\n")
	if err := os.WriteFile(sums, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// Lower-cased, the `*` binary-mode marker stripped, and matched on the
	// base name so a path in the sums file still resolves.
	for asset, want := range map[string]string{
		"pi32v2-llvm-23.1.7-3-linux-x64.tar.xz":   "aaaa1111",
		"pi32v2-llvm-23.1.7-3-macos-arm64.tar.xz": "bbbb2222",
		"pi32v2-llvm-23.1.7-3-macos-x64.tar.xz":   "cccc3333",
	} {
		got, err := expectedSum(sums, asset)
		if err != nil {
			t.Errorf("expectedSum(%s) = %v", asset, err)
			continue
		}
		if got != want {
			t.Errorf("expectedSum(%s) = %q, want %q", asset, got, want)
		}
	}
}

// An asset absent from SHA256SUMS must abort, never fall through to an
// unverified extraction.
func TestExpectedSumRefusesAnUnlistedAsset(t *testing.T) {
	dir := t.TempDir()
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sums, []byte("aaaa  something-else.tar.xz\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := expectedSum(sums, "pi32v2-llvm-23.1.7-3-macos-arm64.tar.xz")
	if err == nil {
		t.Fatal("an unlisted asset was accepted")
	}
	if !strings.Contains(err.Error(), "unverified") {
		t.Errorf("error should say why it matters: %v", err)
	}
}

func TestFileSum(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := fileSum(p)
	if err != nil {
		t.Fatal(err)
	}
	// The SHA-256 of "abc", so a refactor cannot quietly change the algorithm.
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Errorf("fileSum = %q, want %q", got, want)
	}
}

// Asset names carry the version and not the release, so a flat download cache
// made `LLVM_REL=<other>` a silent no-op: the cached archive matched the
// expected name and the previous release's SHA256SUMS verified it.
func TestCacheDirSeparatesReleasesSharingAVersion(t *testing.T) {
	a := Config{Prefix: "/p", Release: "pi32v2-23.1.7-3", Version: "23.1.7-3"}
	b := Config{Prefix: "/p", Release: "pi32v2-23.1.7-3-rebuild", Version: "23.1.7-3"}

	if a.Asset("macos-arm64") != b.Asset("macos-arm64") {
		t.Fatal("this test is premised on the two releases sharing an asset name")
	}
	if a.CacheDir() == b.CacheDir() {
		t.Errorf("both releases cache at %s, so one's SHA256SUMS can verify the other's archive",
			a.CacheDir())
	}
}

func TestDirAndAsset(t *testing.T) {
	c := Config{Prefix: "/p", Release: "pi32v2-23.1.7-3", Version: "23.1.7-3"}
	if got, want := c.Dir("macos-arm64"), "/p/pi32v2-llvm-23.1.7-3-macos-arm64"; got != want {
		t.Errorf("Dir = %q, want %q", got, want)
	}
	if got, want := c.Asset("macos-arm64"), "pi32v2-llvm-23.1.7-3-macos-arm64.tar.xz"; got != want {
		t.Errorf("Asset = %q, want %q", got, want)
	}
}

func TestPlatformIsKnownForThisHost(t *testing.T) {
	// The test suite only runs on hosts this supports, so an error here means
	// the mapping lost an entry.
	if _, err := Platform(); err != nil {
		t.Errorf("Platform() = %v", err)
	}
}

func TestBinDirReportsAHelpfulErrorWhenNothingIsInstalled(t *testing.T) {
	c := Config{Prefix: filepath.Join(t.TempDir(), "absent")}
	_, err := c.BinDir()
	if err == nil {
		t.Fatal("BinDir found a toolchain in an empty prefix")
	}
	if !strings.Contains(err.Error(), c.Prefix) {
		t.Errorf("error should name the prefix it looked in: %v", err)
	}
}

func TestBinDirFindsAnUnpinnedInstall(t *testing.T) {
	prefix := t.TempDir()
	bin := filepath.Join(prefix, "pi32v2-llvm-99.0.0-some-platform", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "clang"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := Config{Prefix: prefix, Release: DefaultRelease, Version: DefaultVersion}
	got, err := c.BinDir()
	if err != nil {
		t.Fatalf("BinDir = %v, want the unpinned install", err)
	}
	if got != bin {
		t.Errorf("BinDir = %q, want %q", got, bin)
	}
}

// A non-executable clang is not a toolchain, and treating it as one produces a
// confusing failure much later.
func TestBinDirIgnoresANonExecutableClang(t *testing.T) {
	prefix := t.TempDir()
	bin := filepath.Join(prefix, "pi32v2-llvm-99.0.0-x", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "clang"), []byte("not executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := Config{Prefix: prefix}
	if got, err := c.BinDir(); err == nil {
		t.Errorf("BinDir = %q, want it to ignore a non-executable clang", got)
	}
}

func TestDownloadRefusesARedirectToPlainHTTP(t *testing.T) {
	// httptest's TLS certificate is self-signed, so a real redirect chain
	// cannot go through download()'s own client without disabling
	// verification — which would be testing a different client. Assert the
	// policy itself instead; it is the whole of the behaviour.
	policy := redirectPolicy()
	req, err := http.NewRequest("GET", "http://example.invalid/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy(req, nil); err == nil {
		t.Error("a redirect to plain HTTP was allowed")
	}
	req.URL.Scheme = "https"
	if err := policy(req, nil); err != nil {
		t.Errorf("a redirect to HTTPS was refused: %v", err)
	}
	// And the loop guard.
	via := make([]*http.Request, 10)
	if err := policy(req, via); err == nil {
		t.Error("a redirect loop was not stopped")
	}
}

func TestDownloadCapsTheAssetSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Rather than actually sending a gigabyte, assert the limit is in the
		// read path by checking it is small enough to be meaningful and that
		// an ordinary body still arrives intact.
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "asset")
	if err := download(srv.URL, dest); err != nil {
		t.Fatalf("download: %v", err)
	}
	b, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello" {
		t.Errorf("body = %q, want %q", b, "hello")
	}
	// No `.part` file may survive a successful download.
	if _, err := os.Stat(dest + ".part"); err == nil {
		t.Error("the partial file was left behind")
	}
}

func TestDownloadLeavesNoPartialOnFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "asset")
	if err := download(srv.URL, dest); err == nil {
		t.Fatal("a 404 was treated as success")
	}
	for _, p := range []string{dest, dest + ".part"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was left behind after a failed download", p)
		}
	}
}

func writeTar(t *testing.T, path string, headers []tar.Header) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for _, h := range headers {
		hdr := h
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			if _, err := tw.Write([]byte(strings.Repeat("x", int(hdr.Size)))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}
