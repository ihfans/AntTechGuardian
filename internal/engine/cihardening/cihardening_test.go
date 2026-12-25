// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

var testNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

const testSHA = "0123456789abcdef0123456789abcdef01234567"

// check scans the files of a project the way "antguard scan" does.
func check(tb testing.TB, files map[string]string) *Result {
	tb.Helper()
	res, err := Check(input(tb, files), testNow)
	if err != nil {
		tb.Fatal(err)
	}
	return res
}

func input(tb testing.TB, files map[string]string) Input {
	tb.Helper()
	fsys := fstest.MapFS{}
	var names []string
	for name, data := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(data)}
		names = append(names, name)
	}
	slices.Sort(names)
	var in Input
	for _, name := range names {
		if path.Base(name) == githubactions.LockName {
			if in.Locks == nil {
				in.Locks = map[string]*githubactions.Lock{}
			}
			in.Locks[path.Dir(name)], _ = githubactions.ReadLock(tb.Context(), fsys, name)
			continue
		}
		res, err := githubactions.Adapter{}.Parse(tb.Context(), fsys, name)
		if err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		for _, k := range res.Graph.Keys() {
			p, _ := res.Graph.Package(k)
			in.Packages = append(in.Packages, *p)
		}
		f, err := githubactions.Read(tb.Context(), fsys, name)
		if err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		in.Files = append(in.Files, f)
	}
	return in
}

const testFile = ".github/workflows/x.yml"

func checkOne(tb testing.TB, data string) *Result {
	tb.Helper()
	return check(tb, map[string]string{testFile: data})
}

// summary lists every evidence item and every gap as
// "path:line want rule level reason" and "path:line gap rule reason".
func summary(res *Result, all bool) []string {
	var out []string
	for _, f := range res.Findings {
		for _, e := range f.Evidence {
			s := fmt.Sprintf("%s:%d want %s %s %s", e.Location.Path, e.Location.Line, strings.TrimPrefix(f.RuleID, "AG-CI-"), f.Risk.Level, e.Facts["reason"])
			out = append(out, strings.TrimSpace(s))
		}
	}
	for _, g := range res.Gaps {
		if !all && (g.Reason == GapImpostor || g.Reason == GapAdvisory) {
			continue
		}
		for _, l := range g.Locations {
			out = append(out, fmt.Sprintf("%s:%d gap %s %s", l.Path, l.Line, strings.TrimPrefix(g.Rule, "AG-CI-"), g.Reason))
		}
	}
	slices.Sort(out)
	return out
}

// readProject returns the files of a directory below testdata and the
// results written in their comments. See testdata/README.md.
func readProject(tb testing.TB, dir string) (files map[string]string, want []string) {
	tb.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatal(err)
	}
	files = map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			tb.Fatal(err)
		}
		name := e.Name()
		if name != "action.yml" {
			name = path.Join(".github/workflows", name)
		}
		files[name] = string(data)
		for i, line := range strings.Split(string(data), "\n") {
			// Git may check the files out with CRLF line endings on Windows.
			_, comment, ok := strings.Cut(strings.TrimSuffix(line, "\r"), " # ")
			if !ok || !strings.HasPrefix(comment, "want ") && !strings.HasPrefix(comment, "gap ") {
				continue
			}
			for _, s := range strings.Split(comment, ", ") {
				want = append(want, fmt.Sprintf("%s:%d %s", name, i+1, s))
			}
		}
	}
	slices.Sort(want)
	return files, want
}

// TestFixtures compares every rule with the comments of the fixtures.
func TestFixtures(t *testing.T) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	reported := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "fuzz" {
			continue
		}
		t.Run(e.Name(), func(t *testing.T) {
			files, want := readProject(t, filepath.Join("testdata", e.Name()))
			res := check(t, files)
			got := summary(res, e.Name() == "pinning" || strings.HasPrefix(e.Name(), "lockfile"))
			for _, s := range got {
				if !slices.Contains(want, s) {
					t.Errorf("not expected: %s", s)
				}
			}
			for _, s := range want {
				if !slices.Contains(got, s) {
					t.Errorf("missing: %s", s)
				}
			}
			if len(got) != len(want) {
				t.Errorf("%d results, want %d", len(got), len(want))
			}
			for _, f := range res.Findings {
				reported[f.RuleID] = true
			}
			if safe := strings.HasSuffix(e.Name(), "-safe") || strings.HasSuffix(e.Name(), "-limited"); safe != (len(res.Findings) == 0) {
				t.Errorf("%d findings", len(res.Findings))
			}
		})
	}
	for _, rule := range Rules {
		if reported[rule] != (rule != RuleAdvisory) {
			t.Errorf("%s: reported by a fixture: %v", rule, reported[rule])
		}
	}
}
