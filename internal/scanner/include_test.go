// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/scannertest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// namedAdapter reads "names" files, which list other files, and any file that
// is named there.
type namedAdapter struct{ *scannertest.Adapter }

func (a namedAdapter) ParseNamed(ctx context.Context, fsys fs.FS, p string, _ scanner.NamedUse) (*domain.ParseResult, error) {
	return a.Parse(ctx, fsys, p)
}

func named(t *testing.T) *scanner.Registry {
	lock := namedAdapter{fakeLock()}
	list := &scannertest.Adapter{AdapterName: "names", Base: "names", ParseFunc: func(_ context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
		data, err := fs.ReadFile(fsys, p)
		res := &domain.ParseResult{Graph: domain.NewDependencyGraph()}
		for i, l := range strings.Fields(string(data)) {
			res.Includes = append(res.Includes, domain.FileReference{
				Ecosystem: lock.Ecosystem(), Path: l, Name: "-r " + l, Location: domain.Location{Path: p, Line: i + 1},
			})
		}
		return res, err
	}}
	return registry(t, lock, list)
}

func TestScanIncludes(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"a/names":             "deps/odd.lst fake.lock bad.lst link deps/ODD.lst out/x.lst",
		"b/names":             "deps/odd.lst node_modules/x.lst gone.lst link/odd.lst",
		"deps/odd.lst":        "odd@1.0.0\n",
		"unnamed.lst":         "unnamed@1.0.0\n",
		"fake.lock":           "a@1.0.0\n",
		"bad.lst":             "error\n",
		"node_modules/x.lst":  "x@1.0.0\n",
		"out/x.lst":           "hidden@1.0.0\n",
		"zz/unrelated/README": "x",
	}, temprepo.Options{})
	if err := os.Symlink("deps", filepath.Join(dir, "link")); err != nil {
		t.Skipf("symbolic links not available: %v", err)
	}
	opts := scanner.Options{Registry: named(t), Now: now, Exclusions: exclude("out/")}
	res := scan(t, dir, opts)
	want := map[string]domain.FileStatus{
		"a/names": domain.FileScanned, "b/names": domain.FileScanned, "fake.lock": domain.FileScanned,
		"deps/odd.lst": domain.FileScanned, "bad.lst": domain.FileParseError,
		"link": domain.FileUnsupported, "link/odd.lst": domain.FileUnsupported,
		"out/x.lst": domain.FileParseError,
	}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Error(diff)
	}
	var entries []string
	for _, r := range res.Requirements {
		entries = append(entries, r.Location.Path+" "+r.Source)
	}
	wantEntries := []string{ // the same on a system that ignores letter case
		"a/names -r deps/ODD.lst (not among the scanned files)",
		"b/names -r node_modules/x.lst (in a directory that is not scanned)",
		"b/names -r gone.lst (not among the scanned files)",
	}
	if diff := cmp.Diff(wantEntries, entries); diff != "" {
		t.Error(diff)
	}
	for _, n := range res.Graph.Nodes() {
		if p := n.Package; p.Name == "hidden" || p.Name == "unnamed" || p.Name == "x" {
			t.Errorf("%s must not be read", p.Name)
		}
	}
	if got := res.Coverage.Files; !strings.HasPrefix(got[len(got)-1].Path, "out/") {
		t.Errorf("the coverage is not ordered: %v", got)
	}
}

func TestScanIncludesBounded(t *testing.T) {
	files := map[string]string{}
	var names strings.Builder
	for i := range 1010 {
		p := fmt.Sprintf("d/%04d", i)
		files[p] = "a@1.0.0\n"
		names.WriteString(p + "\n")
	}
	files["names"] = names.String()
	res := scan(t, temprepo.New(t, files, temprepo.Options{}), scanner.Options{Registry: named(t)})
	if n, u := len(res.Coverage.Files), len(res.Unresolved()); n != 1001 || u != 10 {
		t.Errorf("%d files and %d entries", n, u)
	}
}

// usesAdapter records how its files are used.
type usesAdapter struct {
	*scannertest.Adapter
	mu   *sync.Mutex
	uses map[string]scanner.NamedUse
}

func (a usesAdapter) ParseNamed(ctx context.Context, fsys fs.FS, p string, use scanner.NamedUse) (*domain.ParseResult, error) {
	a.mu.Lock()
	a.uses[p] = use
	a.mu.Unlock()
	return a.Parse(ctx, fsys, p)
}

func TestScanIncludesConstraints(t *testing.T) {
	lock := usesAdapter{fakeLock(), &sync.Mutex{}, map[string]scanner.NamedUse{}}
	list := &scannertest.Adapter{AdapterName: "names", Base: "names", ParseFunc: func(_ context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
		data, err := fs.ReadFile(fsys, p)
		res := &domain.ParseResult{Graph: domain.NewDependencyGraph()}
		for i, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			f := strings.Fields(l)
			r := domain.FileReference{Ecosystem: lock.Ecosystem(), Path: f[1], Name: f[0] + " " + f[1], Location: domain.Location{Path: p, Line: i + 1}}
			r.Constraint, r.Constraints = f[0] == "-c", f[2:]
			res.Includes = append(res.Includes, r)
		}
		return res, err
	}}
	dir := temprepo.New(t, map[string]string{
		"a/names": "-c c1\n-c both\n-c node_modules/c\n-c gone\n" +
			"-r x c1 node_modules/c gone\n-r y gone\n-r both\n-r fake.lock c1\n-r d/fake.lock gone\n",
		"b/names": "-c c1\n-c bad\n-r x c1\n-r y\n-r z bad c1\n-r z\n",
		"c1":      "", "x": "x@1.0.0\n", "y": "y@1.0.0\n", "z": "z@1.0.0\n", "both": "both@1.0.0\n", "bad": "error\n",
		"fake.lock": "a@1.0.0\n", "d/fake.lock": "b@1.0.0\n", "node_modules/c": "",
	}, temprepo.Options{})
	res := scan(t, dir, scanner.Options{Registry: registry(t, lock, list), Now: now})
	want := map[string]scanner.NamedUse{
		"c1": {Constraint: true}, "bad": {Constraint: true}, "both": {}, "y": {},
		"x":         {Constraints: [][]string{{"c1"}}},
		"z":         {Constraints: [][]string{nil, {"bad", "c1"}}},
		"fake.lock": {Constraints: [][]string{{"c1"}}},
	}
	if diff := cmp.Diff(want, lock.uses, cmpopts.EquateEmpty()); diff != "" {
		t.Error(diff)
	}
	if s := res.Unresolved(); len(s) != 0 {
		t.Errorf("constraints install nothing, but there are entries: %v", s)
	}
	seen := map[string]bool{}
	for _, f := range res.Coverage.Files {
		if seen[f.Path] {
			t.Errorf("%s is reported twice", f.Path)
		}
		if seen[f.Path] = true; f.Status != domain.FileScanned && f.Path != "bad" {
			t.Errorf("%s: %s %s", f.Path, f.Status, f.Detail)
		}
	}
	if len(seen) != 10 {
		t.Errorf("%d files: %v", len(seen), seen)
	}
}
