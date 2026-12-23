// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	crates = "registry+https://github.com/rust-lang/crates.io-index"
	sumA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sumB   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func parse(t *testing.T, files map[string]string, p string) (*domain.ParseResult, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, data := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(data)}
	}
	res, err := Adapter{}.Parse(context.Background(), fsys, p)
	checkResult(t, res, err)
	return res, err
}

func mustParse(t *testing.T, files map[string]string, p string) *domain.ParseResult {
	t.Helper()
	res, err := parse(t, files, p)
	if err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	return res
}

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		"Cargo.lock":        true,
		"a/b/Cargo.toml":    true,
		"cargo.lock":        false,
		"Cargo.toml.orig":   false,
		"x/Cargo.lock.bak":  false,
		"package-lock.json": false,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestMultiVersionEdges(t *testing.T) {
	lock := `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["x", "y"]

[[package]]
name = "x"
version = "1.0.0"
source = "` + crates + `"
checksum = "` + sumA + `"
dependencies = ["z 1.0.0"]

[[package]]
name = "y"
version = "1.0.0"
source = "` + crates + `"
dependencies = ["z 2.0.0 (` + crates + `)"]

[[package]]
name = "z"
version = "1.0.0"
source = "` + crates + `"

[[package]]
name = "z"
version = "2.0.0"
source = "` + crates + `"
checksum = "` + sumB + `"
`
	res := mustParse(t, map[string]string{"Cargo.lock": lock}, "Cargo.lock")
	g := res.Graph
	if got := g.Roots(); !slices.Equal(got, []string{"pkg:cargo/x@1.0.0", "pkg:cargo/y@1.0.0"}) {
		t.Errorf("roots %v", got)
	}
	if got := g.Dependencies("pkg:cargo/x@1.0.0"); !slices.Equal(got, []string{"pkg:cargo/z@1.0.0"}) {
		t.Errorf("x deps %v", got)
	}
	if got := g.Dependencies("pkg:cargo/y@1.0.0"); !slices.Equal(got, []string{"pkg:cargo/z@2.0.0"}) {
		t.Errorf("y deps %v", got)
	}
	z2, _ := g.Package("pkg:cargo/z@2.0.0")
	if z2.Integrity != "sha256:"+sumB || z2.Resolved != crates || z2.Relationship != domain.RelationshipTransitive {
		t.Errorf("z 2.0.0 = %+v", z2)
	}
	if len(res.Requirements) != 0 {
		t.Errorf("requirements %v", res.Requirements)
	}
}

func TestSourcesAndCredentials(t *testing.T) {
	lock := `version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["g", "r"]

[[package]]
name = "g"
version = "0.2.0"
source = "git+https://user:pass@example.com/g.git?branch=main#0123456789abcdef"

[[package]]
name = "r"
version = "1.0.0"
source = "sparse+https://token@registry.example.com/index/"
checksum = "` + sumA + `"
`
	g := mustParse(t, map[string]string{"Cargo.lock": lock}, "Cargo.lock").Graph
	want := map[string]string{
		"pkg:cargo/g@0.2.0?vcs_url=git%2Bhttps:%2F%2Fexample.com%2Fg.git%400123456789abcdef": "git+https://example.com/g.git?branch=main#0123456789abcdef",
		"pkg:cargo/r@1.0.0?repository_url=https:%2F%2Fregistry.example.com%2Findex%2F":       "sparse+https://registry.example.com/index/",
	}
	for key, resolved := range want {
		p, ok := g.Package(key)
		if !ok {
			t.Fatalf("missing %s; have %v", key, g.Keys())
		}
		if p.Resolved != resolved || p.Unresolved {
			t.Errorf("%s: resolved %q unresolved %v, want %q", key, p.Resolved, p.Unresolved, resolved)
		}
		for _, s := range []string{p.Resolved, key} {
			if strings.Contains(s, "pass") || strings.Contains(s, "token") {
				t.Errorf("credentials kept in %q", s)
			}
		}
	}
}

func TestLockfileWithoutLocalCrates(t *testing.T) {
	lock := `version = 3

[[package]]
name = "x"
version = "1.0.0"
source = "` + crates + `"
`
	p, _ := mustParse(t, map[string]string{"Cargo.lock": lock}, "Cargo.lock").Graph.Package("pkg:cargo/x@1.0.0")
	if p.Relationship != domain.RelationshipUnknown {
		t.Errorf("relationship %q, want unknown", p.Relationship)
	}
}

func TestManifestCoveredByLockfile(t *testing.T) {
	ws := `[workspace]
members = ["crates/*"]
exclude = ["crates/old"]
`
	member := func(name string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\n\n[dependencies]\nx = \"1\"\n"
	}
	lock := "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pathdep\"\nversion = \"0.1.0\"\n"
	files := map[string]string{
		"Cargo.toml":              ws,
		"Cargo.lock":              lock,
		"crates/a/Cargo.toml":     member("a"),
		"crates/old/Cargo.toml":   member("old"),
		"libs/pathdep/Cargo.toml": member("pathdep"),
		"single/Cargo.toml":       member("single"),
		"single/Cargo.lock":       "version = 4\n",
		"elsewhere/z/Cargo.toml":  member("z"),
		"crates/old/b/Cargo.toml": member("b"),
	}
	for p, wantReqs := range map[string]int{
		"Cargo.toml":              0, // virtual manifest
		"crates/a/Cargo.toml":     0, // workspace member
		"libs/pathdep/Cargo.toml": 0, // listed by the lockfile
		"single/Cargo.toml":       0, // lockfile next to it
		"crates/old/Cargo.toml":   1, // excluded
		"crates/old/b/Cargo.toml": 1, // below an excluded directory
		"elsewhere/z/Cargo.toml":  1,
	} {
		res := mustParse(t, files, p)
		if len(res.Requirements) != wantReqs || res.Graph.Len() != 0 {
			t.Errorf("%s: %d requirements, %d packages; want %d requirements", p, len(res.Requirements), res.Graph.Len(), wantReqs)
		}
	}
}

func TestManifestScopesAndKinds(t *testing.T) {
	m := `[package]
name = "app"
version = "0.1.0"

[dependencies]
a = "=1.2.3"
b = { version = "^2", optional = true }
c = { git = "ssh://git@example.com/c.git", tag = "v1" }
d = { path = "../d" }
renamed = { package = "e", version = "=0.1.0" }

[dev-dependencies]
f = "~3"

[build-dependencies]
g = "1"

[target.'cfg(unix)'.dev-dependencies]
h = "=4.0.0"
`
	res := mustParse(t, map[string]string{"app/Cargo.toml": m}, "app/Cargo.toml")
	type want struct {
		kind  domain.RequirementKind
		scope domain.Scope
		pkg   string
	}
	exp := map[string]want{
		"a": {domain.RequirementRegistry, domain.ScopeProd, "pkg:cargo/a@1.2.3"},
		"b": {domain.RequirementRegistry, domain.ScopeOptional, ""},
		"c": {domain.RequirementVCS, domain.ScopeProd, ""},
		"d": {domain.RequirementPath, domain.ScopeProd, ""},
		"e": {domain.RequirementRegistry, domain.ScopeProd, "pkg:cargo/e@0.1.0"},
		"f": {domain.RequirementRegistry, domain.ScopeDev, ""},
		"g": {domain.RequirementRegistry, domain.ScopeProd, ""},
		"h": {domain.RequirementRegistry, domain.ScopeDev, "pkg:cargo/h@4.0.0"},
	}
	if len(res.Requirements) != len(exp) {
		t.Fatalf("got %d requirements: %+v", len(res.Requirements), res.Requirements)
	}
	for _, r := range res.Requirements {
		w, ok := exp[r.Name]
		if !ok || r.Kind != w.kind || r.Scope != w.scope || r.Package != w.pkg {
			t.Errorf("requirement %+v, want %+v", r, w)
		}
	}
	if c := res.Requirements[slices.IndexFunc(res.Requirements, func(r domain.Requirement) bool { return r.Name == "c" })]; c.Source != "git+ssh://example.com/c.git#tag=v1" {
		t.Errorf("git source %q", c.Source)
	}
	h, _ := res.Graph.Package("pkg:cargo/h@4.0.0")
	if h.Scope != domain.ScopeDev || h.Relationship != domain.RelationshipDirect {
		t.Errorf("h = %+v", h)
	}
}

func TestParseErrors(t *testing.T) {
	pkg := func(extra string) string {
		return "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"" + crates + "\"\n" + extra + "\n"
	}
	locks := map[string]string{
		"version 2 written explicitly": "version = 2\n" + pkg(""),
		"version 5":                    "version = 5\n" + pkg(""),
		"unknown top-level key":        "version = 3\nfoo = 1\n" + pkg(""),
		"unknown package key":          "version = 3\n" + pkg("license = \"MIT\""),
		"invalid version":              "version = 3\n[[package]]\nname = \"x\"\nversion = \"1.0\"\n",
		"invalid name":                 "version = 3\n[[package]]\nname = \"x y\"\nversion = \"1.0.0\"\n",
		"invalid checksum":             "version = 3\n" + pkg("checksum = \"abc\""),
		"metadata in version 3":        "version = 3\n" + pkg("") + "[metadata]\n\"checksum x 1.0.0 (" + crates + ")\" = \"" + sumA + "\"\n",
		"mixed version 1 and 2":        pkg("checksum = \""+sumA+"\"") + "[metadata]\n\"checksum x 1.0.0 (" + crates + ")\" = \"" + sumA + "\"\n",
		"unknown metadata key":         pkg("") + "[metadata]\nfoo = \"bar\"\n",
		"checksum for missing package": pkg("") + "[metadata]\n\"checksum y 1.0.0 (" + crates + ")\" = \"" + sumA + "\"\n",
		"git without commit":           "version = 3\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/x\"\n",
		"checksum on git package":      "version = 3\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/x#abc\"\nchecksum = \"" + sumA + "\"\n",
		"unknown source kind":          "version = 3\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"directory+/vendor\"\n",
		"dangling dependency":          "version = 3\n" + pkg("dependencies = [\"y\"]"),
		"bad reference":                "version = 3\n" + pkg("dependencies = [\"x 1.0.0 registry\"]"),
		"duplicate package":            "version = 3\n" + pkg("") + pkg(""),
		"duplicate TOML key":           "version = 3\nversion = 4\n",
		"replace of a replace":         pkg("replace = \"y 1.0.0 ("+crates+")\"") + "[[package]]\nname = \"y\"\nversion = \"1.0.0\"\nsource = \"" + crates + "\"\nreplace = \"x 1.0.0 (" + crates + ")\"\n",
		"not TOML":                     "{\"lockfileVersion\": 3}",
	}
	for name, data := range locks {
		t.Run("lock/"+name, func(t *testing.T) {
			if _, err := parse(t, map[string]string{"Cargo.lock": data}, "Cargo.lock"); err == nil {
				t.Error("expected an error")
			}
		})
	}
	manifests := map[string]string{
		"dependency not a string or table":  "[package]\nname = \"a\"\n[dependencies]\nx = 1\n",
		"invalid requirement":               "[package]\nname = \"a\"\n[dependencies]\nx = \"not a version\"\n",
		"missing workspace root":            "[package]\nname = \"a\"\n[dependencies]\nx = { workspace = true }\n",
		"workspace false":                   "[package]\nname = \"a\"\n[dependencies]\nx = { workspace = false, version = \"1\" }\n",
		"package without name":              "[package]\nversion = \"1.0.0\"\n",
		"two git refs":                      "[package]\nname = \"a\"\n[dependencies]\nx = { git = \"https://e.com/x\", tag = \"a\", rev = \"b\" }\n",
		"inherited dependency not declared": "[package]\nname = \"a\"\n[dependencies]\nx = { workspace = true }\n[workspace]\n",
		"target not a table":                "target = 1\n[package]\nname = \"a\"\n",
	}
	for name, data := range manifests {
		t.Run("manifest/"+name, func(t *testing.T) {
			if _, err := parse(t, map[string]string{"Cargo.toml": data}, "Cargo.toml"); err == nil {
				t.Error("expected an error")
			}
		})
	}
	// A lockfile whose Cargo.toml is broken fails too: its scopes
	// cannot be trusted.
	if _, err := parse(t, map[string]string{"Cargo.lock": "version = 3\n" + pkg(""), "Cargo.toml": "[package"}, "Cargo.lock"); err == nil {
		t.Error("lockfile with a broken Cargo.toml: expected an error")
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fsys := fstest.MapFS{"Cargo.lock": &fstest.MapFile{Data: []byte("version = 3\n")}}
	if _, err := (Adapter{}).Parse(ctx, fsys, "Cargo.lock"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}
