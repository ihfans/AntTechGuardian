// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// exclude returns exclusions that expire a month after now. A path that
// ends with a slash is a directory.
func exclude(paths ...string) []scanner.Exclusion {
	var out []scanner.Exclusion
	for _, p := range paths {
		name, dir := strings.CutSuffix(p, "/")
		out = append(out, scanner.Exclusion{Path: name, Dir: dir, Reason: "test", Expires: now.AddDate(0, 1, 0)})
	}
	return out
}

func outcome(t *testing.T, dir string, opts scanner.Options, paths ...string) (*scanner.Result, []string) {
	t.Helper()
	opts.Now = now
	opts.Exclusions = exclude(paths...)
	res := scan(t, dir, opts)
	var got []string
	for i, e := range res.Exclusions {
		if e.Exclusion != opts.Exclusions[i] {
			t.Errorf("outcome %d is of %+v", i, e.Exclusion)
		}
		s := paths[i] + " " + string(e.Status)
		for _, f := range e.Files {
			s += " " + f.Path
		}
		got = append(got, s)
	}
	return res, got
}

func TestScanExclusions(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"fake.lock":                                   "a@1.0.0\n",
		"testdata/broken/fake.lock":                   "error\n",
		"testdata/broken/deep/Gemfile.lock":           "GEM\n",
		"testdata/broken/README.md":                   "x",
		"testdata/broken/node_modules/x/package.json": "{}",
		"testdata/broken-too/fake.lock":               "b@1.0.0\n",
		"one/fake.lock":                               "panic\n",
		"docs/index.md":                               "x",
		"node_modules/y/package.json":                 "{}",
		"file":                                        "x",
	}, temprepo.Options{})
	paths := []string{"testdata/broken/", "one/fake.lock", "docs/", "missing/", "node_modules/y/", "testdata/broken-too", "file/"}
	res, got := outcome(t, dir, scanner.Options{}, paths...)
	want := []string{
		"testdata/broken/ applied testdata/broken/deep/Gemfile.lock testdata/broken/fake.lock",
		"one/fake.lock applied one/fake.lock",
		"docs/ no_effect",
		"missing/ not_found",
		"node_modules/y/ not_found",
		"testdata/broken-too wrong_type",
		"file/ wrong_type",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("outcomes (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]domain.FileStatus{
		"fake.lock": domain.FileScanned, "testdata/broken-too/fake.lock": domain.FileScanned,
	}, statuses(res)); diff != "" {
		t.Errorf("coverage (-want +got):\n%s", diff)
	}
	if r := res.ExitReasons(now); len(r) != 0 || !res.ExclusionsApplied() || res.Graph.Len() != 2 {
		t.Errorf("exit reasons %v, applied %t, packages %d", r, res.ExclusionsApplied(), res.Graph.Len())
	}
	for p, want := range map[string]bool{
		"testdata/broken": true, "testdata/broken/x": true, "one/fake.lock": true, "docs/index.md": true,
		"testdata/broken-too/fake.lock": false, "one": false, "fake.lock": false, "file": false, ".": false,
	} {
		if res.Excluded(p) != want {
			t.Errorf("Excluded(%q) = %t", p, !want)
		}
	}
}

// TestScanExclusionExpiry: at the time of expiry the path is scanned again.
func TestScanExclusionExpiry(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"fake.lock": "a@1.0.0\n", "bad/fake.lock": "error\n"}, temprepo.Options{})
	x := exclude("bad/")
	for at, want := range map[time.Time]string{
		x[0].Expires.Add(-time.Nanosecond): "[]",
		x[0].Expires:                       "[PARSE_ERROR bad/fake.lock]",
	} {
		res := scan(t, dir, scanner.Options{Exclusions: x, Now: at})
		if got := fmt.Sprint(codes(res.ExitReasons(at))); got != want {
			t.Errorf("at %s: %s, want %s", at, got, want)
		}
		if expired := res.Exclusions[0].Status == scanner.ExclusionExpired; expired == res.ExclusionsApplied() || expired == (want == "[]") {
			t.Errorf("at %s: %+v", at, res.Exclusions[0])
		}
	}
}

// TestScanExclusionsCannotEmptyTheScan: excluding everything is not a way
// to pass, whatever else is accepted.
func TestScanExclusionsCannotEmptyTheScan(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"a/fake.lock": "a@1.0.0\n", "b/fake.lock": "b@1.0.0\n", "c/Gemfile.lock": ""}, temprepo.Options{})
	for _, partial := range []bool{false, true} {
		res, _ := outcome(t, dir, scanner.Options{AllowPartial: partial}, "a/", "b/fake.lock")
		if got := codes(res.ExitReasons(now)); !slices.Contains(got, "SCOPE_EMPTY scope.exclude") {
			t.Errorf("allow partial %t: exit reasons %v", partial, got)
		}
	}
	if res, _ := outcome(t, dir, scanner.Options{AllowPartial: true}, "a/"); len(res.ExitReasons(now)) != 0 {
		t.Errorf("one file is left, but %v", res.ExitReasons(now))
	}
}

// TestScanExclusionLimits: what cannot be listed below an excluded
// directory is said, and does not stop the walk of the rest.
func TestScanExclusionLimits(t *testing.T) {
	files := map[string]string{"z/fake.lock": "a@1.0.0\n", "big/x/y/z/fake.lock": "error\n"}
	for i := range 20 {
		files[fmt.Sprintf("big/%02d.txt", i)] = ""
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	for name, opts := range map[string]scanner.Options{"entries": {MaxEntries: 10}, "depth": {MaxDepth: 2}} {
		res, got := outcome(t, dir, opts, "big/")
		if !res.Exclusions[0].Incomplete || got[0] != "big/ applied" || len(res.ExitReasons(now)) != 0 || res.Coverage.Count(domain.FileScanned) != 1 {
			t.Errorf("%s: %+v, exit reasons %v", name, res.Exclusions[0], res.ExitReasons(now))
		}
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	locked := filepath.Join(dir, "big", "x")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o700) //nolint:errcheck,gosec // restores a temporary directory
	if res, _ := outcome(t, dir, scanner.Options{}, "big/"); !res.Exclusions[0].Incomplete {
		t.Errorf("unreadable directory: %+v", res.Exclusions[0])
	}
}

// TestScanExclusionSimilarNames: a path is compared exactly, and a name
// that only looks the same is pointed out.
func TestScanExclusionSimilarNames(t *testing.T) {
	const nfc, nfd = "caf\u00e9", "cafe\u0301"
	dir := temprepo.New(t, map[string]string{"TestData/fake.lock": "a@1.0.0\n", nfd + "/fake.lock": "b@1.0.0\n"}, temprepo.Options{})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == nfd }) {
		t.Skip("the file system normalizes names")
	}
	res, got := outcome(t, dir, scanner.Options{}, "testdata/", nfc+"/")
	if diff := cmp.Diff([]string{"testdata/ not_found", nfc + "/ not_found"}, got); diff != "" {
		t.Error(diff)
	}
	if res.Exclusions[0].Similar != "TestData" || res.Exclusions[1].Similar != nfd || res.Graph.Len() != 2 {
		t.Errorf("outcomes %+v, packages %d", res.Exclusions, res.Graph.Len())
	}
}

// reader parses "read <path>", "stat <path>" and "list <path>" lines, like
// the adapters that look at other files.
func reader(t *testing.T, seen *[]string) scanner.Options {
	t.Helper()
	a := fakeLock()
	a.AdapterName, a.Base = "reader", "main.lock"
	a.ParseFunc = func(_ context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(data)) {
			op, name, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch op {
			case "read":
				var content []byte
				content, err = fs.ReadFile(fsys, name)
				*seen = append(*seen, string(content))
			case "stat":
				_, err = fs.Stat(fsys, name)
			case "list":
				err = fs.WalkDir(fsys, name, func(p string, _ fs.DirEntry, err error) error {
					*seen = append(*seen, p)
					return err
				})
				if f, oerr := fsys.Open(name); oerr != nil {
					return nil, oerr
				} else if _, ok := f.(fs.ReadDirFile); ok {
					return nil, errors.New("an open directory can be listed")
				}
			}
			if err != nil {
				return nil, err
			}
		}
		return &domain.ParseResult{}, nil
	}
	return scanner.Options{Registry: registry(t, fakeLock(), a), Concurrency: 1}
}

// TestScanExclusionsHiddenFromParsers: the parser of another file cannot
// read what is excluded, and the report names the file that tried.
func TestScanExclusionsHiddenFromParsers(t *testing.T) {
	for _, tt := range []struct {
		name, content string
		used, fails   bool
		seen          []string
	}{
		{"read", "read bad/fake.lock\n", true, true, []string{""}},
		{"stat the directory", "stat bad\n", true, true, nil},
		{"missing anyway", "stat bad/none.txt\n", false, true, nil},
		{"a single file", "read one.txt\n", true, true, []string{""}},
		{"list", "list .\n", true, false, []string{".", "main.lock", "ok", "ok/x.txt"}},
		{"unrelated", "read ok/x.txt\n", false, false, []string{"hello"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, map[string]string{
				"main.lock": tt.content, "bad/fake.lock": "SECRET", "one.txt": "SECRET", "ok/x.txt": "hello",
			}, temprepo.Options{})
			var seen []string
			res, _ := outcome(t, dir, reader(t, &seen), "bad/", "one.txt")
			if diff := cmp.Diff(tt.seen, seen); diff != "" {
				t.Errorf("seen (-want +got):\n%s", diff)
			}
			used := len(res.Exclusions[0].UsedBy)+len(res.Exclusions[1].UsedBy) > 0
			f := res.Coverage.Files[0]
			if used != tt.used || (f.Status == domain.FileParseError) != tt.fails {
				t.Errorf("used %t, file %+v", used, f)
			}
			if tt.fails && strings.Contains(f.Detail, "scope.exclude hides") != tt.used {
				t.Errorf("detail %q", f.Detail)
			}
		})
	}
}

// TestScanExclusionOtherSpelling: on a file system that ignores letter
// case, another spelling does not reach an excluded file; on others it is
// another file.
func TestScanExclusionOtherSpelling(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"main.lock": "read BAD/Fake.lock\n", "bad/fake.lock": "SECRET"}, temprepo.Options{})
	_, err := os.Stat(filepath.Join(dir, "BAD", "Fake.lock"))
	ignoresCase := err == nil
	var seen []string
	res, _ := outcome(t, dir, reader(t, &seen), "bad/")
	if strings.Contains(strings.Join(seen, ""), "SECRET") || (len(res.Exclusions[0].UsedBy) == 1) != ignoresCase {
		t.Errorf("ignores case %t: seen %q, outcome %+v", ignoresCase, seen, res.Exclusions[0])
	}
}

// TestScanExclusionSymlinks: an entry covers a link, not its target, and a
// link is not a directory.
func TestScanExclusionSymlinks(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"real/fake.lock": "a@1.0.0\n"}, temprepo.Options{})
	for link, target := range map[string]string{"fake.lock": filepath.Join("real", "fake.lock"), "alias": "real"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skipf("symbolic links not available: %v", err)
		}
	}
	res, got := outcome(t, dir, scanner.Options{}, "fake.lock", "alias/")
	if diff := cmp.Diff([]string{"fake.lock applied fake.lock", "alias/ wrong_type"}, got); diff != "" {
		t.Error(diff)
	}
	if res.Graph.Len() != 1 || len(res.ExitReasons(now)) != 0 {
		t.Errorf("packages %d, exit reasons %v", res.Graph.Len(), res.ExitReasons(now))
	}
	if _, got = outcome(t, dir, scanner.Options{}, "alias/fake.lock"); got[0] != "alias/fake.lock not_found" {
		t.Errorf("a path through a link: %v", got)
	}
}
