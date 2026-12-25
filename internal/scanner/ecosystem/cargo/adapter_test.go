// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"context"
	"errors"
	"maps"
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

// TestManifestCoveredByPointer checks members that name a workspace elsewhere
// with package.workspace: its lockfile describes them, and only then.
func TestManifestCoveredByPointer(t *testing.T) {
	crate := func(name, root string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\n" + root + "[dependencies]\nx = \"=1.0.0\"\n"
	}
	files := map[string]string{
		"app/Cargo.toml":      "[workspace]\nmembers = [\"../lib\", \"../group\"]\n",
		"app/Cargo.lock":      "version = 4\n\n[[package]]\nname = \"used\"\nversion = \"0.1.0\"\n",
		"open/Cargo.toml":     "[workspace]\nmembers = [\"../loose\"]\n",
		"lib/Cargo.toml":      crate("lib", "workspace = \"../app\"\n"),
		"used/Cargo.toml":     crate("used", "workspace = \"../app\"\n"),
		"other/Cargo.toml":    crate("other", "workspace = \"../app\"\n"),
		"loose/Cargo.toml":    crate("loose", "workspace = \"../open\"\n"),
		"gone/Cargo.toml":     crate("gone", "workspace = \"../missing\"\n"),
		"outside/Cargo.toml":  crate("outside", "workspace = \"../../app\"\n"),
		"plain/Cargo.toml":    crate("plain", ""),
		"group/Cargo.toml":    crate("group", "workspace = \"../app\"\n"),
		"group/in/Cargo.toml": crate("used", ""),
	}
	for p, covered := range map[string]bool{
		"lib/Cargo.toml":      true,  // a member
		"used/Cargo.toml":     true,  // a path dependency that the lockfile lists
		"group/in/Cargo.toml": true,  // led there by the manifest above it
		"other/Cargo.toml":    false, // neither: Cargo refuses it
		"loose/Cargo.toml":    false, // no lockfile
		"gone/Cargo.toml":     false,
		"outside/Cargo.toml":  false,
		"plain/Cargo.toml":    false,
	} {
		res := mustParse(t, files, p)
		if got := len(res.Requirements) == 0 && res.Graph.Len() == 0; got != covered {
			t.Errorf("%s: covered = %t, want %t", p, got, covered)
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

// foreignWorkspace is a lockfile in fuzz whose project uses the crate lib of
// another workspace. lib declares base64 and tool as inherited.
func foreignWorkspace(files map[string]string) map[string]string {
	pkg := func(name, deps string) string {
		return "\n[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = \"" + crates + "\"\ndependencies = [" + deps + "]\n"
	}
	out := map[string]string{
		"fuzz/Cargo.toml": "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\n[workspace]\n[dependencies]\nlib = { path = \"../crates/lib\" }\n",
		"fuzz/Cargo.lock": "version = 4\n\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\ndependencies = [\"lib\"]\n" +
			"\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"base64\", \"plain\", \"real-tool\"]\n" +
			pkg("base64", "") + pkg("plain", "") + pkg("real-tool", ""),
		"crates/lib/Cargo.toml": "[package]\nname = \"lib\"\nversion = \"0.1.0\"\n[dependencies]\nbase64.workspace = true\n" +
			"[dev-dependencies]\ntool.workspace = true\nplain = \"1\"\n",
	}
	for name, data := range files {
		out[name] = data
	}
	return out
}

const (
	rootDeps = "[workspace.dependencies]\nbase64 = \"1\"\ntool = { package = \"real-tool\", version = \"1\" }\n"
	libDecls = "[dependencies]\nbase64.workspace = true\n[dev-dependencies]\ntool.workspace = true\nplain = \"1\"\n"
)

// TestForeignWorkspace checks which workspace root a path dependency
// inherits from, by the rules of Cargo, and what is lost without it.
func TestForeignWorkspace(t *testing.T) {
	lib := func(root string) string {
		return "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nworkspace = \"" + root + "\"\n" + libDecls
	}
	wrong := "[workspace.dependencies]\nother = \"1\"\n"
	for name, tc := range map[string]struct {
		files map[string]string
		found bool
	}{
		"ancestor":             {map[string]string{"Cargo.toml": "[workspace]\nmembers = [\"crates/*\"]\n" + rootDeps}, true},
		"ancestor, not listed": {map[string]string{"Cargo.toml": "[workspace]\n" + rootDeps}, true},
		"own workspace":        {map[string]string{"Cargo.toml": "[workspace]\n" + wrong, "crates/lib/Cargo.toml": "[package]\nname = \"lib\"\nversion = \"0.1.0\"\n[workspace]\n" + rootDeps + libDecls}, true},
		"nearest is a package": {map[string]string{"crates/Cargo.toml": "[package]\nname = \"c\"\n", "Cargo.toml": "[workspace]\n" + rootDeps}, true},
		"nearest excludes":     {map[string]string{"crates/Cargo.toml": "[workspace]\nexclude = [\"lib\"]\n" + wrong, "Cargo.toml": "[workspace]\n" + rootDeps}, true},
		"member beats exclude": {map[string]string{"Cargo.toml": "[workspace]\nmembers = [\"crates/lib\"]\nexclude = [\"crates\"]\n" + rootDeps}, true},
		"pointer":              {map[string]string{"crates/lib/Cargo.toml": lib("../../ws"), "Cargo.toml": "[workspace]\n" + wrong, "ws/Cargo.toml": "[workspace]\n" + rootDeps}, true},
		"pointer of ancestor":  {map[string]string{"crates/Cargo.toml": "[package]\nname = \"c\"\nworkspace = \"../ws\"\n", "ws/Cargo.toml": "[workspace]\n" + rootDeps}, true},
		"no root":              {nil, false},
		"excluded":             {map[string]string{"Cargo.toml": "[workspace]\nexclude = [\"crates\"]\n" + rootDeps}, false},
		"exclude beats glob":   {map[string]string{"Cargo.toml": "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/lib\"]\n" + rootDeps}, false},
		"broken root":          {map[string]string{"Cargo.toml": "[workspace"}, false},
		"broken before root":   {map[string]string{"crates/Cargo.toml": "[package", "Cargo.toml": "[workspace]\n" + rootDeps}, false},
		"pointer outside":      {map[string]string{"crates/lib/Cargo.toml": lib("../../../ws"), "Cargo.toml": "[workspace]\n" + rootDeps}, false},
		"pointer absolute":     {map[string]string{"crates/lib/Cargo.toml": lib("/ws"), "crates/lib/ws/Cargo.toml": "[workspace]\n" + rootDeps}, false},
		"pointer missing":      {map[string]string{"crates/lib/Cargo.toml": lib("../../ws"), "Cargo.toml": "[workspace]\n" + rootDeps}, false},
		"pointer to no root":   {map[string]string{"crates/lib/Cargo.toml": lib("../../ws"), "ws/Cargo.toml": "[package]\nname = \"ws\"\n"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			res := mustParse(t, foreignWorkspace(tc.files), "fuzz/Cargo.lock")
			got := map[string]domain.Scope{}
			for _, k := range res.Graph.Roots() {
				p, _ := res.Graph.Package(k)
				got[p.Name] = p.Scope
			}
			want := map[string]domain.Scope{"base64": domain.ScopeProd, "plain": domain.ScopeDev, "real-tool": domain.ScopeDev}
			reqs := []string{"lib ../crates/lib fuzz/Cargo.lock"}
			if !tc.found {
				// Unknown counts as production, and plain may also be
				// what the inherited base64 stands for.
				want = map[string]domain.Scope{"base64": domain.ScopeProd, "plain": domain.ScopeProd, "real-tool": domain.ScopeProd}
				reqs = append(reqs, "base64 workspace = true crates/lib/Cargo.toml", "tool workspace = true crates/lib/Cargo.toml")
			}
			if !maps.Equal(got, want) {
				t.Errorf("scopes %v, want %v", got, want)
			}
			var gotReqs []string
			for _, r := range res.Requirements {
				if r.Resolved() || r.Kind != domain.RequirementPath {
					t.Errorf("requirement %+v", r)
				}
				gotReqs = append(gotReqs, r.Name+" "+r.Source+" "+r.Location.Path)
			}
			if !slices.Equal(gotReqs, reqs) {
				t.Errorf("requirements %q, want %q", gotReqs, reqs)
			}
		})
	}
	// Cargo rejects a dependency the workspace does not declare, and so
	// does the adapter: the root was read, so nothing is merely unknown.
	if _, err := parse(t, foreignWorkspace(map[string]string{"Cargo.toml": "[workspace]\n" + wrong}), "fuzz/Cargo.lock"); err == nil || !strings.Contains(err.Error(), "does not declare it") {
		t.Errorf("err = %v", err)
	}
}

// TestInheritedPath checks that an inherited path is relative to the
// workspace that declares it.
func TestInheritedPath(t *testing.T) {
	res := mustParse(t, map[string]string{
		"Cargo.toml":             "[workspace]\n[workspace.dependencies]\nutil = { path = \"crates/util\" }\n",
		"crates/lib/Cargo.toml":  "[package]\nname = \"lib\"\nversion = \"0.1.0\"\n[dependencies]\nutil.workspace = true\n",
		"crates/util/Cargo.toml": "[package]\nname = \"util\"\nversion = \"0.1.0\"\n[build-dependencies]\nx = \"1\"\n",
		"fuzz/Cargo.toml":        "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\n[workspace]\n[dev-dependencies]\nlib = { path = \"../crates/lib\" }\n",
		"fuzz/Cargo.lock": "version = 4\n\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\ndependencies = [\"lib\"]\n" +
			"\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"util\"]\n" +
			"\n[[package]]\nname = \"util\"\nversion = \"0.1.0\"\ndependencies = [\"x\"]\n" +
			"\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"" + crates + "\"\n",
	}, "fuzz/Cargo.lock")
	if p, ok := res.Graph.Package("pkg:cargo/x@1.0.0"); !ok || p.Scope != domain.ScopeDev {
		t.Errorf("x = %+v", p)
	}
	var paths []string
	for _, r := range res.Requirements {
		paths = append(paths, r.Name+" "+r.Source)
	}
	if want := []string{"lib ../crates/lib", "util crates/util"}; !slices.Equal(paths, want) {
		t.Errorf("requirements %q, want %q", paths, want)
	}
}

// TestManifestWorkspaceRoot checks that a manifest without a lockfile
// inherits from the workspace Cargo would use.
func TestManifestWorkspaceRoot(t *testing.T) {
	app := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n%s[dependencies]\nx.workspace = true\n"
	files := map[string]string{
		"Cargo.toml":       "[workspace]\nexclude = [\"out\"]\n[workspace.dependencies]\nx = \"1\"\n",
		"ws/Cargo.toml":    "[workspace]\n[workspace.dependencies]\nx = \"2\"\n",
		"in/Cargo.toml":    strings.Replace(app, "%s", "", 1),
		"ptr/Cargo.toml":   strings.Replace(app, "%s", "workspace = \"../ws\"\n", 1),
		"out/a/Cargo.toml": strings.Replace(app, "%s", "", 1),
	}
	for file, want := range map[string]string{"in/Cargo.toml": "1", "ptr/Cargo.toml": "2"} {
		res := mustParse(t, files, file)
		if len(res.Requirements) != 1 || res.Requirements[0].Specifier != want {
			t.Errorf("%s: requirements %+v, want x %s", file, res.Requirements, want)
		}
	}
	if _, err := parse(t, files, "out/a/Cargo.toml"); err == nil || !strings.Contains(err.Error(), "no workspace root") {
		t.Errorf("excluded manifest: err = %v", err)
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
		"workspace and pointer":             "[package]\nname = \"a\"\nworkspace = \"..\"\n[workspace]\n",
		"pointer not a string":              "[package]\nname = \"a\"\nworkspace = true\n",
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

// TestManifestRegistries checks which registry a manifest without a lockfile
// says Cargo asks, by the rules of the Cargo book.
func TestManifestRegistries(t *testing.T) {
	const (
		cratesIO = "https://index.crates.io/"
		corp     = "[registries]\ncorp = { index = \"sparse+https://u:SECRET@corp.example.invalid/index/\" }\n"
		corpURL  = "https://corp.example.invalid/index/"
		named    = "x = { version = \"1\", registry = \"corp\" }"
	)
	app := func(dep, rest string) string {
		return "[package]\nname = \"app\"\n[dependencies]\n" + dep + "\n" + rest
	}
	for name, tt := range map[string]struct {
		dep, rest string
		files     map[string]string
		want      string // "-" for not known
	}{
		"default":               {"x = \"1\"", "", nil, cratesIO},
		"pinned":                {"x = \"=1.0.0\"", "", nil, cratesIO},
		"crates-io by name":     {"x = { version = \"1\", registry = \"crates-io\" }", "", nil, cratesIO},
		"renamed":               {"y = { version = \"1\", package = \"x\" }", "", nil, cratesIO},
		"registry not defined":  {named, "", nil, "-"},
		"config.toml":           {named, "", map[string]string{"a/.cargo/config.toml": corp}, corpURL},
		"config":                {named, "", map[string]string{"a/.cargo/config": corp}, corpURL},
		"config of the parent":  {named, "", map[string]string{".cargo/config.toml": corp}, corpURL},
		"both names":            {named, "", map[string]string{"a/.cargo/config": corp, "a/.cargo/config.toml": "x"}, corpURL},
		"configs agree":         {named, "", map[string]string{"a/.cargo/config.toml": corp, ".cargo/config.toml": corp}, corpURL},
		"configs differ":        {named, "", map[string]string{"a/.cargo/config.toml": corp, ".cargo/config.toml": strings.Replace(corp, "/index", "/other", 1)}, "-"},
		"config elsewhere":      {named, "", map[string]string{"b/.cargo/config.toml": corp}, "-"},
		"config broken":         {named, "", map[string]string{"a/.cargo/config.toml": corp, ".cargo/config.toml": "["}, "-"},
		"config includes":       {named, "", map[string]string{"a/.cargo/config.toml": "include = \"x.toml\"\n" + corp}, "-"},
		"index not a text":      {named, "", map[string]string{"a/.cargo/config.toml": "registries.corp.index = 1"}, "-"},
		"index with a variable": {named, "", map[string]string{"a/.cargo/config.toml": "registries.corp.index = \"https://${SECRET}.example.invalid/\""}, "$"},
		"source replaced":       {named, "", map[string]string{"a/.cargo/config.toml": corp + "[source.corp]\nreplace-with = \"z\"\n"}, "-"},
		"crates-io replaced":    {"x = \"1\"", "", map[string]string{"a/.cargo/config.toml": corp + "[source.crates-io]\nreplace-with = \"corp\"\n"}, cratesIO},
		"default for commands":  {"x = \"1\"", "", map[string]string{"a/.cargo/config.toml": corp + "[registry]\ndefault = \"corp\"\n"}, cratesIO},
		"index in the manifest": {"x = { version = \"1\", registry-index = \"https://corp.example.invalid/index/\" }", "", nil, corpURL},
		"index of crates.io":    {"x = { version = \"1\", registry-index = \"https://github.com/rust-lang/crates.io-index\" }", "", nil, cratesIO},
		"index and registry":    {"x = { version = \"1\", registry = \"corp\", registry-index = \"https://corp.example.invalid/\" }", "", map[string]string{".cargo/config.toml": corp}, "-"},
		"patched":               {"x = \"1\"", "[patch.crates-io]\nx = { path = \"../x\" }\n", nil, "-"},
		"patched by package":    {"x = \"1\"", "[patch.crates-io]\ny = { path = \"../x\", package = \"x\" }\n", nil, "-"},
		"another one patched":   {"x = \"1\"", "[patch.crates-io]\ny = { path = \"../y\" }\n", nil, cratesIO},
		"replaced":              {"x = \"1\"", "[replace]\n\"x:1.0.0\" = { path = \"../x\" }\n", nil, "-"},
		"patched in the config": {"x = \"1\"", "", map[string]string{".cargo/config.toml": "[patch.crates-io]\nx = { path = \"x\" }\n"}, "-"},
		"patched in the root":   {"x = \"1\"", "", map[string]string{"Cargo.toml": "[workspace]\n[patch.crates-io]\nx = { path = \"x\" }\n"}, "-"},
		"inherited":             {"x = { workspace = true }", "", map[string]string{"Cargo.toml": "[workspace.dependencies]\n" + named + "\n", ".cargo/config.toml": corp}, corpURL},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"a/Cargo.toml": app(tt.dep, tt.rest)}
			maps.Copy(files, tt.files)
			res := mustParse(t, files, "a/Cargo.toml")
			if len(res.Requirements) != 1 || res.Requirements[0].Name != "x" {
				t.Fatalf("requirements %+v", res.Requirements)
			}
			got := strings.Join(res.Requirements[0].Registries, " ")
			if got == "" {
				got = "-"
			}
			if got != tt.want {
				t.Errorf("registry %q, want %q", got, tt.want)
			}
		})
	}
	// A crate of another registry is not the one on crates.io.
	res := mustParse(t, map[string]string{"Cargo.toml": app("x = { version = \"=1.0.0\", registry-index = \"https://corp.example.invalid/\" }", "")}, "Cargo.toml")
	if res.Graph.Len() != 0 {
		t.Error("reported as a crate of crates.io")
	}
	for _, dep := range []string{"x = { path = \"../x\", version = \"1\" }", "x = { git = \"https://example.invalid/x\", version = \"1\" }"} {
		if res := mustParse(t, map[string]string{"Cargo.toml": app(dep, "")}, "Cargo.toml"); res.Requirements[0].Registries != nil {
			t.Errorf("%s: %+v", dep, res.Requirements)
		}
	}
}
