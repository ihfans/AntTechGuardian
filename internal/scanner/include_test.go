// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/scannertest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// namedAdapter reads "names" files, which list other files, and any file that
// is named there.
type namedAdapter struct{ *scannertest.Adapter }

func (a namedAdapter) ParseNamed(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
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
