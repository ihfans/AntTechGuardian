// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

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
		if p.Ecosystem != domain.EcosystemCratesIO {
			t.Fatalf("package %s has ecosystem %q", k, p.Ecosystem)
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

// fuzzFile parses name with an optional sibling file, from memory.
func fuzzFile(t *testing.T, name string, data []byte, sib string, sibData []byte) {
	fsys := fstest.MapFS{"p/" + name: {Data: data}}
	if sib != "" {
		fsys["p/"+sib] = &fstest.MapFile{Data: sibData}
	}
	res, err := Adapter{}.Parse(context.Background(), fsys, "p/"+name)
	checkResult(t, res, err)
}

func FuzzLockfile(f *testing.F) {
	addSeeds(f, "Cargo.lock")
	manifest := []byte("[package]\nname = \"antguard-fixture-app\"\nversion = \"0.1.0\"\n[dependencies]\nantguard-fixture-a = \"1\"\n[dev-dependencies]\nantguard-fixture-b = \"2\"\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, lockName, data, manifestName, manifest)
	})
}

func FuzzManifest(f *testing.F) {
	addSeeds(f, "Cargo.toml")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, manifestName, data, "", nil)
	})
}

// FuzzManifestWithLockfile fuzzes the Cargo.toml that gives a lockfile
// its scopes.
func FuzzManifestWithLockfile(f *testing.F) {
	addSeeds(f, "Cargo.toml")
	lock := []byte("version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, lockName, lock, manifestName, data)
	})
}

// FuzzForeignWorkspace fuzzes the manifest of a path dependency and the one
// of the workspace above it.
func FuzzForeignWorkspace(f *testing.F) {
	files := foreignWorkspace(nil)
	f.Add([]byte(files["crates/lib/Cargo.toml"]), []byte("[workspace]\n"+rootDeps))
	f.Add([]byte("[package]\nname = \"lib\"\nworkspace = \"../..\"\n"+libDecls), []byte("[workspace]\nexclude = [\"crates\"]\n"))
	f.Fuzz(func(t *testing.T, lib, root []byte) {
		fsys := fstest.MapFS{"Cargo.toml": {Data: root}, "crates/lib/Cargo.toml": {Data: lib}}
		for _, name := range []string{"fuzz/Cargo.toml", "fuzz/Cargo.lock"} {
			fsys[name] = &fstest.MapFile{Data: []byte(files[name])}
		}
		res, err := Adapter{}.Parse(context.Background(), fsys, "fuzz/Cargo.lock")
		checkResult(t, res, err)
	})
}

func FuzzParseRef(f *testing.F) {
	for _, s := range []string{"a", "a 1.0.0", "a 1.0.0 (registry+https://x/)", "a 1.0.0 ()", "a  b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		name, version, src, err := parseRef(s)
		if err != nil {
			return
		}
		if !validName(name) {
			t.Fatalf("accepted invalid name %q", name)
		}
		want := name
		if version != "" {
			want += " " + version
		}
		if src != "" {
			want += " (" + src + ")"
		}
		if want != s {
			t.Fatalf("parseRef(%q) does not round-trip: %q", s, want)
		}
	})
}
