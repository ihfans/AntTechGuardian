// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"os"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// checkResult fails when a successful parse returns an inconsistent
// result.
func checkResult(t *testing.T, res *domain.ParseResult, err error) {
	t.Helper()
	if err != nil {
		return
	}
	if res == nil || res.Graph == nil {
		t.Fatal("nil result without error")
	}
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if err := p.Validate(); err != nil {
			t.Fatalf("invalid package %s: %v", k, err)
		}
	}
	for i := range res.Requirements {
		r := res.Requirements[i]
		if err := r.Validate(); err != nil {
			t.Fatalf("invalid requirement %+v: %v", r, err)
		}
		if r.Package != "" {
			if _, ok := res.Graph.Package(r.Package); !ok {
				t.Fatalf("requirement refers to unknown package %s", r.Package)
			}
		}
	}
}

// maxSeed is the largest fixture used as a seed. Larger lockfiles make
// the fuzzing engine spend its time minimizing instead of exploring.
const maxSeed = 6 << 10

// addSeeds adds the fixture files matching patterns that are at most
// maxSeed bytes.
func addSeeds(f *testing.F, patterns ...string) {
	f.Helper()
	paths, err := fuzzseed.Match(testutil.FixturesDir(f), patterns...)
	if err != nil {
		f.Fatal(err)
	}
	var small []string
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.Size() <= maxSeed {
			small = append(small, p)
		}
	}
	if fuzzseed.AddFiles(f, small) == 0 {
		f.Fatalf("no seeds for %v", patterns)
	}
}

// fuzzFile parses name, with an optional sibling file, from memory.
func fuzzFile(t *testing.T, name string, data []byte, sib string, sibData []byte) {
	fsys := fstest.MapFS{"p/" + name: {Data: data}}
	if sib != "" {
		fsys["p/"+sib] = &fstest.MapFile{Data: sibData}
	}
	res, err := Adapter{}.Parse(context.Background(), fsys, "p/"+name)
	checkResult(t, res, err)
}

func FuzzRequirements(f *testing.F) {
	addSeeds(f, "requirements*.txt", "constraints.txt", "docs.txt", "tests.txt")
	fuzzseed.AddBytes(f, "-r requirements-b.txt\na==1\n", "a==1 \\\n  --hash=sha256:00\n# via b\n", "-e .\n", "x @ https://u:p@h/x.zip ; os_name=='nt'\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		// The included file is the input itself, which also exercises the
		// cycle protection.
		fuzzFile(t, "requirements.txt", data, "requirements-b.txt", data)
	})
}

func FuzzPoetryLock(f *testing.F) {
	addSeeds(f, "poetry.lock")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, poetryLock, data, pyproject, []byte("[tool.poetry.dependencies]\nflask = \"*\"\npytest = \"*\"\n"))
	})
}

func FuzzUVLock(f *testing.F) {
	addSeeds(f, "uv.lock")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, uvLock, data, "", nil)
	})
}

func FuzzPipfileLock(f *testing.F) {
	addSeeds(f, "Pipfile.lock")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pipfileLock, data, pipfile, []byte("[packages]\nrequests = \"*\"\n"))
	})
}

func FuzzPipfile(f *testing.F) {
	addSeeds(f, "Pipfile")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pipfile, data, "", nil)
	})
}

func FuzzPDMLock(f *testing.F) {
	addSeeds(f, "pdm.lock")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pdmLock, data, pyproject, []byte("[project]\ndependencies = [\"six\"]\n"))
	})
}

func FuzzPyproject(f *testing.F) {
	addSeeds(f, "pyproject.toml")
	lock := []byte("[metadata]\nlock-version = \"2.1\"\n[[package]]\nname = \"six\"\nversion = \"1.0\"\ngroups = [\"main\"]\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, poetryLock, lock, pyproject, data)
	})
}

func FuzzPEP508(f *testing.F) {
	for _, s := range []string{"requests[socks]>=2.8.1,==2.8.*; python_version < '2.7'", "pip @ https://x/y.zip ; os_name=='a'", "a (>=1)", "a===x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parsePEP508(s)
		if err != nil {
			return
		}
		if !validName(r.Name) {
			t.Fatalf("accepted invalid name %q", r.Name)
		}
		if v, err := pinnedVersion(r.Set); err == nil && v == "" {
			t.Fatal("empty pinned version")
		}
	})
}
