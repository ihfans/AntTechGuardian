// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/scannertest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

func now() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }

const secret = "TOP-SECRET-OUTSIDE-THE-ROOT"

// outside creates a directory next to the scan root holding a secret file
// and a manifest, and returns its path.
func outside(t *testing.T) string {
	t.Helper()
	return temprepo.New(t, map[string]string{
		"secret.txt":     secret,
		"fake.lock":      "leaked@1.0.0\n",
		"sub/fake.lock":  "leaked@2.0.0\n",
		"package.json":   "{}",
		"deep/go.mod":    "module leaked\n",
		"deep/fake.lock": "leaked@3.0.0\n",
	}, temprepo.Options{})
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links not available: %v", err)
	}
}

func openRoot(t *testing.T, dir string) *safeFS {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return &safeFS{root: r, maxSize: DefaultMaxFileSize}
}

// spy is an adapter that records what it managed to read.
type spy struct {
	scannertest.Adapter
	read chan string
}

func newSpy(try func(fsys fs.FS, p string) ([]byte, error)) *spy {
	s := &spy{read: make(chan string, 100)}
	s.AdapterName = "spy"
	s.Base = "fake.lock"
	s.ParseFunc = func(_ context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
		data, err := try(fsys, p)
		if err != nil {
			return nil, err
		}
		s.read <- string(data)
		return &domain.ParseResult{}, nil
	}
	return s
}

func runScan(t *testing.T, dir string, a domain.EcosystemAdapter, opts Options) *Result {
	t.Helper()
	reg, err := NewRegistry(a)
	if err != nil {
		t.Fatal(err)
	}
	opts.Registry = reg
	res, err := Scan(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

func skips(res *Result) map[string]SkipReason {
	out := map[string]SkipReason{}
	for _, s := range res.Skipped {
		out[s.Path] = s.Reason
	}
	return out
}

func TestSafeFSRejectsTraversal(t *testing.T) {
	out := outside(t)
	dir := temprepo.New(t, map[string]string{"in.txt": "inside"}, temprepo.Options{})
	fsys := openRoot(t, dir)
	rel, err := filepath.Rel(dir, filepath.Join(out, "secret.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"../secret.txt",
		"in.txt/../../secret.txt",
		"./in.txt",
		filepath.ToSlash(rel),
		filepath.ToSlash(filepath.Join(out, "secret.txt")),
		"/etc/passwd",
		"",
	} {
		if _, err := fsys.Open(name); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Open(%q) err = %v, want ErrInvalid", name, err)
		}
		if _, err := fs.ReadFile(fsys, name); err == nil {
			t.Errorf("ReadFile(%q) succeeded", name)
		}
	}
	if data, err := fs.ReadFile(fsys, "in.txt"); err != nil || string(data) != "inside" {
		t.Errorf("ReadFile(in.txt) = %q, %v", data, err)
	}
}

// TestAdapterCannotEscapeRoot runs a malicious adapter that tries to read
// outside the scan root: every attempt fails and is reported as a parse
// error.
func TestAdapterCannotEscapeRoot(t *testing.T) {
	out := outside(t)
	dir := temprepo.New(t, map[string]string{"fake.lock": ""}, temprepo.Options{})
	symlink(t, filepath.Join(out, "secret.txt"), filepath.Join(dir, "abs-link"))
	symlink(t, "../"+filepath.Base(out)+"/secret.txt", filepath.Join(dir, "rel-link"))
	symlink(t, out, filepath.Join(dir, "dir-link"))
	symlink(t, ".", filepath.Join(dir, "self"))

	for _, name := range []string{"../" + filepath.Base(out) + "/secret.txt", "abs-link", "rel-link", "dir-link/secret.txt", "self/fake.lock"} {
		t.Run(name, func(t *testing.T) {
			s := newSpy(func(fsys fs.FS, _ string) ([]byte, error) { return fs.ReadFile(fsys, name) })
			res := runScan(t, dir, s, Options{})
			f := res.Coverage.Files[0]
			if f.Status != domain.FileParseError {
				t.Errorf("status = %s, want parse_error", f.Status)
			}
			if strings.Contains(f.Detail, secret) || len(s.read) != 0 {
				t.Error("the adapter read the secret")
			}
		})
	}
}

// TestSymlinksAreNotFollowed checks the walk: links to files and
// directories outside the root, links inside the root and link loops are
// all listed as skipped and never parsed.
func TestSymlinksAreNotFollowed(t *testing.T) {
	out := outside(t)
	dir := temprepo.New(t, map[string]string{"real/fake.lock": "ok@1.0.0\n"}, temprepo.Options{})
	symlink(t, filepath.Join(out, "fake.lock"), filepath.Join(dir, "fake.lock"))
	symlink(t, filepath.Join(out, "package.json"), filepath.Join(dir, "web", "package.json"))
	symlink(t, out, filepath.Join(dir, "escape"))
	symlink(t, "real", filepath.Join(dir, "inside"))
	symlink(t, "real/fake.lock", filepath.Join(dir, "lib", "fake.lock"))
	symlink(t, ".", filepath.Join(dir, "loop"))
	symlink(t, "b", filepath.Join(dir, "a"))
	symlink(t, "a", filepath.Join(dir, "b"))

	s := newSpy(fs.ReadFile)
	res := runScan(t, dir, s, Options{})

	// Links named like a manifest or lockfile are coverage gaps; the only
	// file parsed is the real one.
	got := map[string]domain.FileStatus{}
	for _, f := range res.Coverage.Files {
		got[f.Path] = f.Status
	}
	want := map[string]domain.FileStatus{
		"fake.lock":        domain.FileUnsupported,
		"lib/fake.lock":    domain.FileUnsupported,
		"real/fake.lock":   domain.FileScanned,
		"web/package.json": domain.FileUnsupported,
	}
	if len(got) != len(want) {
		t.Errorf("coverage = %v, want %v", got, want)
	}
	for p, st := range want {
		if got[p] != st {
			t.Errorf("%s: %s, want %s", p, got[p], st)
		}
	}
	if got := <-s.read; got != "ok@1.0.0\n" {
		t.Errorf("read %q", got)
	}
	if len(s.read) != 0 {
		t.Error("the adapter read a file through a link")
	}
	for _, p := range []string{"fake.lock", "web/package.json", "escape", "inside", "lib/fake.lock", "loop", "a", "b"} {
		if skips(res)[p] != SkipSymlink {
			t.Errorf("%s: skip reason %q, want symlink", p, skips(res)[p])
		}
	}
	// Links to directories are informational; links named like lockfiles
	// make the scan incomplete.
	var reasons []string
	for _, r := range res.ExitReasons(now()) {
		reasons = append(reasons, string(r.Code)+" "+r.Subject)
	}
	wantReasons := "COVERAGE_UNSUPPORTED fake.lock,COVERAGE_UNSUPPORTED lib/fake.lock,COVERAGE_UNSUPPORTED web/package.json"
	if strings.Join(reasons, ",") != wantReasons {
		t.Errorf("exit reasons = %v, want %s", reasons, wantReasons)
	}
}

func TestOversizedFile(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"big/fake.lock":      strings.Repeat("a@1.0.0\n", 200),
		"big/package.json":   strings.Repeat(" ", 4096),
		"small/fake.lock":    "a@1.0.0\n",
		"unrelated-big.data": strings.Repeat("x", 8192),
	}, temprepo.Options{})
	var called []string
	s := newSpy(func(fsys fs.FS, p string) ([]byte, error) {
		called = append(called, p)
		return fs.ReadFile(fsys, p)
	})
	res := runScan(t, dir, s, Options{MaxFileSize: 1024, Concurrency: 1})
	got := map[string]domain.FileStatus{}
	for _, f := range res.Coverage.Files {
		got[f.Path] = f.Status
		if f.Path == "big/fake.lock" && !strings.Contains(f.Detail, "limit") {
			t.Errorf("detail %q does not mention the limit", f.Detail)
		}
	}
	want := map[string]domain.FileStatus{
		"big/fake.lock":    domain.FileParseError,
		"big/package.json": domain.FileUnsupported,
		"small/fake.lock":  domain.FileScanned,
	}
	if len(got) != len(want) {
		t.Errorf("coverage = %v, want %v", got, want)
	}
	for p, st := range want {
		if got[p] != st {
			t.Errorf("%s: %s, want %s", p, got[p], st)
		}
	}
	if len(called) != 1 || called[0] != "small/fake.lock" {
		t.Errorf("adapter called for %v, want only small/fake.lock", called)
	}
}

// TestSafeFSLimitsReads covers files that are opened directly by an
// adapter (for example a sibling manifest) and files that grow after the
// size check.
func TestSafeFSLimitsReads(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"big": strings.Repeat("x", 100), "ok": strings.Repeat("y", 10)}, temprepo.Options{})
	fsys := openRoot(t, dir)
	fsys.maxSize = 50
	if _, err := fs.ReadFile(fsys, "big"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("ReadFile(big) err = %v, want ErrTooLarge", err)
	}
	f, err := fsys.Open("ok")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Grow the file after it was opened.
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte(strings.Repeat("z", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	if !errors.Is(err, ErrTooLarge) || len(data) > 50 {
		t.Errorf("read %d bytes, err %v; want at most 50 bytes and ErrTooLarge", len(data), err)
	}
}

func TestDepthLimit(t *testing.T) {
	deep := strings.Repeat("d/", 10)
	dir := temprepo.New(t, map[string]string{
		"fake.lock":                "a@1.0.0\n",
		deep + "fake.lock":         "b@1.0.0\n",
		"d/d/d/fake.lock":          "c@1.0.0\n",
		"x/y/z/w/v/package.json":   "{}",
		"shallow/fake.lock":        "e@1.0.0\n",
		"shallow/x/x/x/x/x/x.txt":  "",
		"shallow/x/x/x/x/x/x2.txt": "",
	}, temprepo.Options{})
	res := runScan(t, dir, newSpy(fs.ReadFile), Options{MaxDepth: 3})
	var paths []string
	for _, f := range res.Coverage.Files {
		paths = append(paths, f.Path)
	}
	if strings.Join(paths, " ") != "d/d/d/fake.lock fake.lock shallow/fake.lock" {
		t.Errorf("files = %v", paths)
	}
	reasons := res.ExitReasons(now())
	if len(reasons) == 0 {
		t.Fatal("depth limit did not make the scan incomplete")
	}
	for _, r := range reasons {
		if r.Code != domain.ReasonScanError {
			t.Errorf("reason %v, want SCAN_ERROR", r)
		}
	}
	if skips(res)["d/d/d/d"] != SkipDepthLimit {
		t.Errorf("skipped = %v, want d/d/d/d at the depth limit", res.Skipped)
	}

	// A pathologically deep tree finishes without stack or time problems.
	long := temprepo.New(t, map[string]string{strings.Repeat("n/", 200) + "fake.lock": "z@1.0.0\n"}, temprepo.Options{})
	res = runScan(t, long, newSpy(fs.ReadFile), Options{})
	if len(res.Coverage.Files) != 0 || len(res.ExitReasons(now())) != 1 {
		t.Errorf("deep tree: files %v, reasons %v", res.Coverage.Files, res.ExitReasons(now()))
	}
}

func TestEntryLimit(t *testing.T) {
	files := map[string]string{}
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		files[n+"/fake.lock"] = "a@1.0.0\n"
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	res := runScan(t, dir, newSpy(fs.ReadFile), Options{MaxEntries: 5})
	if len(res.Coverage.Files) >= 6 {
		t.Errorf("entry limit ignored: %d files", len(res.Coverage.Files))
	}
	var hit bool
	for _, s := range res.Skipped {
		hit = hit || s.Reason == SkipEntryLimit
	}
	if !hit || len(res.ExitReasons(now())) != 1 {
		t.Errorf("skipped %v, reasons %v; want an entry_limit gap", res.Skipped, res.ExitReasons(now()))
	}
	res.Coverage.AllowPartial = true
	if len(res.ExitReasons(now())) != 0 {
		t.Error("allow partial did not accept the entry limit gap")
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize("a\x1b[2Jb\nc\x00\xffd"); got != "a?[2Jb?c??d" {
		t.Errorf("sanitize = %q", got)
	}
	if got := sanitize(`line 3: source "https://u:s3cret@h.example/a" is not valid`); got != `line 3: source "https://...@h.example/a" is not valid` {
		t.Errorf("credentials: %q", got)
	}
	if got := sanitize(strings.Repeat("é", 1000)); len(got) > maxDetail+3 {
		t.Errorf("sanitize did not truncate: %d bytes", len(got))
	}
}
