// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

func files(kv ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return m
}

func parse(t *testing.T, lock string) (*domain.DependencyGraph, error) {
	t.Helper()
	res, err := Adapter{}.Parse(context.Background(), files(lockfileName, lock), lockfileName)
	if err != nil {
		return nil, err
	}
	return res.Graph, nil
}

func mustParse(t *testing.T, lock string) *domain.DependencyGraph {
	t.Helper()
	g, err := parse(t, lock)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return g
}

// Integrity values of the unit tests: valid hashes of the right size.
const (
	sriA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	sriB = "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=="
)

// lock builds a lockfile from the "workspaces" and "packages" bodies.
func lock(version int, workspaces, packages string) string {
	return fmt.Sprintf("{\n  \"lockfileVersion\": %d,\n  \"workspaces\": {%s},\n  \"packages\": {%s},\n}\n", version, workspaces, packages)
}

// npmEntry is a registry entry.
func npmEntry(key, ident, info string) string {
	return fmt.Sprintf("%q: [%q, \"\", %s, %q],\n", key, ident, info, sriA)
}

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		"bun.lock":       true,
		"web/bun.lock":   true,
		"bun.lockb":      false,
		"bun.lock.bak":   false,
		"package.json":   false,
		"bun.lock/x.txt": false,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
	if (Adapter{}).Ecosystem() != domain.EcosystemNPM || (Adapter{}).Name() != "bun" {
		t.Error("wrong ecosystem or name")
	}
}

func TestRegisteredInDefaultRegistry(t *testing.T) {
	a, err := scanner.DefaultRegistry().Match("web/bun.lock")
	if err != nil || a == nil || a.Ecosystem() != domain.EcosystemNPM {
		t.Fatalf("default registry match = %v, %v", a, err)
	}
	if n, ok := a.(interface{ Name() string }); !ok || n.Name() != "bun" {
		t.Fatalf("matched adapter %T", a)
	}
	// The binary lockfile stays unsupported.
	if a, err := scanner.DefaultRegistry().Match("bun.lockb"); err != nil || a != nil {
		t.Fatalf("bun.lockb matched %v, %v", a, err)
	}
}

// TestCorpus scans every Bun case of the regression corpus with the Bun
// and npm adapters (a Bun project has package.json files too) and checks
// it against expected.json. It also locks the parse result of every
// lockfile and the classified graph in golden files.
func TestCorpus(t *testing.T) {
	cases, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := scanner.NewRegistry(npm.Adapter{}, Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cases {
		if c.Ecosystem != "bun" {
			continue
		}
		n++
		t.Run(c.Name, func(t *testing.T) {
			res, err := scanner.Scan(context.Background(), c.Dir, scanner.Options{Registry: reg})
			if err != nil {
				t.Fatal(err)
			}
			checkCase(t, c, res)

			var dump strings.Builder
			for _, in := range c.Expected.Inputs {
				if !(Adapter{}).Handles(in) {
					continue
				}
				fmt.Fprintf(&dump, "== %s\n", in)
				r, err := Adapter{}.Parse(context.Background(), os.DirFS(c.Dir), in)
				if err != nil {
					fmt.Fprintf(&dump, "error: %v\n", err)
					continue
				}
				dump.WriteString(dumpParse(r.Graph))
			}
			dump.WriteString("== classified graph\n")
			dump.WriteString(dumpGraph(res))
			golden.AssertString(t, filepath.Join("corpus", c.Name+".golden"), dump.String())
		})
	}
	if n < 11 {
		t.Errorf("only %d bun cases found", n)
	}
}

func checkCase(t *testing.T, c *fixture.Case, res *scanner.Result) {
	t.Helper()
	e := c.Expected
	var parsed, failed, unsupported []string
	for _, f := range res.Coverage.Files {
		switch f.Status {
		case domain.FileScanned:
			parsed = append(parsed, f.Path)
		case domain.FileParseError:
			failed = append(failed, f.Path)
			t.Logf("%s: %s", f.Path, f.Detail)
		case domain.FileUnsupported:
			unsupported = append(unsupported, f.Path)
		}
	}
	sorted := func(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }
	if d := cmp.Diff(sorted(e.Coverage.Parsed), parsed, cmpNilEmpty); d != "" {
		t.Errorf("parsed files (-want +got):\n%s", d)
	}
	if d := cmp.Diff(sorted(e.Coverage.Failed), failed, cmpNilEmpty); d != "" {
		t.Errorf("failed files (-want +got):\n%s", d)
	}
	if d := cmp.Diff(sorted(e.Coverage.Unsupported), unsupported, cmpNilEmpty); d != "" {
		t.Errorf("unsupported files (-want +got):\n%s", d)
	}

	code := fixture.ExitOK
	var codes []string
	for _, r := range res.ExitReasons(time.Now()) {
		code = fixture.ExitIncomplete
		if !slices.Contains(codes, string(r.Code)) {
			codes = append(codes, string(r.Code))
		}
	}
	if code != e.ExitCode {
		t.Errorf("exit code %d, want %d (reasons %v)", code, e.ExitCode, codes)
	}
	if d := cmp.Diff(sorted(e.ExitReasons), sorted(codes), cmpNilEmpty); d != "" {
		t.Errorf("exit reasons (-want +got):\n%s", d)
	}

	type pkg struct {
		Name, Version, Source string
		Direct                bool
	}
	var want, got []pkg
	for _, p := range e.Packages {
		want = append(want, pkg{p.Name, p.Version, p.Source, p.Direct != nil && *p.Direct})
	}
	for _, n := range res.Graph.Nodes() {
		src := ""
		if len(n.Package.Locations) > 0 {
			src = n.Package.Locations[0].Path
		}
		got = append(got, pkg{n.Package.Name, n.Package.Version, src, n.Package.Relationship == domain.RelationshipDirect})
	}
	less := func(a, b pkg) int { return strings.Compare(a.Name+"@"+a.Version, b.Name+"@"+b.Version) }
	slices.SortFunc(want, less)
	slices.SortFunc(got, less)
	if d := cmp.Diff(want, got, cmpNilEmpty); d != "" {
		t.Errorf("packages (-want +got):\n%s", d)
	}
}

var cmpNilEmpty = cmp.Transformer("nilEmpty", func(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
})

func TestNestedResolution(t *testing.T) {
	// "a" uses its own copy of "@s/c"; "@s/b" uses the hoisted one, and
	// the copy of "d" nested under "a/@s/c" is found from there. The
	// member uses its own copy of "a".
	g := mustParse(t, lock(1, `
    "": {"dependencies": {"a": "^1", "@s/b": "^1"}},
    "packages/m": {"name": "m", "dependencies": {"a": "^2"}},`,
		npmEntry("a", "a@1.0.0", `{"dependencies": {"@s/c": "^2"}}`)+
			npmEntry("@s/b", "@s/b@1.0.0", `{"dependencies": {"@s/c": "^1"}}`)+
			npmEntry("@s/c", "@s/c@1.0.0", `{}`)+
			npmEntry("d", "d@1.0.0", `{}`)+
			npmEntry("a/@s/c", "@s/c@2.0.0", `{"dependencies": {"d": "^2"}}`)+
			npmEntry("a/@s/c/d", "d@2.0.0", `{}`)+
			npmEntry("m/a", "a@2.0.0", `{"dependencies": {"@s/c": "^1"}}`)))
	want := map[string][]string{
		"pkg:npm/a@1.0.0":      {"pkg:npm/%40s/c@2.0.0"},
		"pkg:npm/a@2.0.0":      {"pkg:npm/%40s/c@1.0.0"},
		"pkg:npm/%40s/b@1.0.0": {"pkg:npm/%40s/c@1.0.0"},
		"pkg:npm/%40s/c@1.0.0": nil,
		"pkg:npm/%40s/c@2.0.0": {"pkg:npm/d@2.0.0"},
		"pkg:npm/d@1.0.0":      nil,
		"pkg:npm/d@2.0.0":      nil,
	}
	got := map[string][]string{}
	for _, k := range g.Keys() {
		got[k] = g.Dependencies(k)
	}
	if d := cmp.Diff(want, got, cmpNilEmpty); d != "" {
		t.Errorf("edges (-want +got):\n%s", d)
	}
	if d := cmp.Diff([]string{"pkg:npm/%40s/b@1.0.0", "pkg:npm/a@1.0.0", "pkg:npm/a@2.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
}

func TestUnlinkedMember(t *testing.T) {
	// The root depends on a registry package named like the member, so
	// the member's own dependencies are keyed under "./m".
	g := mustParse(t, lock(1, `
    "": {"dependencies": {"m": "1.0.0"}},
    "packages/m": {"name": "m", "dependencies": {"x": "^2"}},`,
		npmEntry("m", "m@1.0.0", `{"dependencies": {"x": "^1"}}`)+
			npmEntry("x", "x@1.0.0", `{}`)+
			npmEntry("./m/x", "x@2.0.0", `{}`)))
	if d := cmp.Diff([]string{"pkg:npm/m@1.0.0", "pkg:npm/x@2.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	if d := cmp.Diff([]string{"pkg:npm/x@1.0.0"}, g.Dependencies("pkg:npm/m@1.0.0")); d != "" {
		t.Errorf("edges (-want +got):\n%s", d)
	}
	// A file: directory cannot take a member's name.
	_, err := parse(t, lock(1, `"": {}, "packages/m": {"name": "m"},`, `"m": ["m@file:vendor/m", {}],`))
	if err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("error = %v", err)
	}
}

func TestSources(t *testing.T) {
	g := mustParse(t, fmt.Sprintf(`{
  "lockfileVersion": 2,
  "workspaces": {"": {"dependencies": {"reg": "^1", "alias": "npm:real@2", "gh": "github:o/r", "gt": "git+https://h/r.git#main", "tb": "https://h/t.tgz", "lt": "./t.tgz"}}},
  "packages": {
    "reg": ["reg@1.0.0", "https://npm.example.com/reg/-/reg-1.0.0.tgz", {"dependencies": {"inner": "1.0.0"}}, %[1]q],
    "reg/inner": ["inner@1.0.0", "", {"bundled": true}, ""],
    "alias": ["real@2.0.0", "", {}, %[2]q],
    "gh": ["r@github:o/r#main", {}, "o-r-abc1234"],
    "gt": ["r2@git+https://h/r.git#main", {}, "0123456789abcdef0123456789abcdef01234567", %[1]q],
    "tb": ["t@https://h/t.tgz", {}, %[2]q],
    "lt": ["lt@./t.tgz", {}],
  },
}`, sriA, sriB))
	type origin struct {
		Resolved, Integrity string
		Bundled, Unresolved bool
	}
	want := map[string]origin{
		"pkg:npm/reg@1.0.0":                             {"https://npm.example.com/reg/-/reg-1.0.0.tgz", sriA, false, false},
		"pkg:npm/inner@1.0.0":                           {"", "", true, false},
		"pkg:npm/real@2.0.0":                            {"", sriB, false, false},
		"pkg:npm/r@github:o%2Fr%23main":                 {"github:o/r#abc1234", "", false, true},
		"pkg:npm/r2@git%2Bhttps:%2F%2Fh%2Fr.git%23main": {"git+https://h/r.git#0123456789abcdef0123456789abcdef01234567", sriA, false, true},
		"pkg:npm/t@https:%2F%2Fh%2Ft.tgz":               {"https://h/t.tgz", sriB, false, true},
		"pkg:npm/lt@.%2Ft.tgz":                          {"./t.tgz", "", false, true},
	}
	got := map[string]origin{}
	for _, k := range g.Keys() {
		p, _ := g.Package(k)
		got[k] = origin{p.Resolved, p.Integrity, p.Bundled, p.Unresolved}
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("origins (-want +got):\n%s", d)
	}
	if p, _ := g.Package("pkg:npm/real@2.0.0"); p.Name != "real" || !g.IsRoot("pkg:npm/real@2.0.0") {
		t.Errorf("alias = %+v", p)
	}
}

func TestScopes(t *testing.T) {
	g := mustParse(t, lock(1, `
    "": {"dependencies": {"p": "1"}, "devDependencies": {"d": "1", "dir": "file:./dir"}, "optionalDependencies": {"o": "1"}, "peerDependencies": {"q": "1"}},
    "packages/m": {"name": "m", "devDependencies": {"md": "1"}},`,
		npmEntry("p", "p@1.0.0", `{}`)+
			npmEntry("d", "d@1.0.0", `{"dependencies": {"t": "1"}}`)+
			npmEntry("t", "t@1.0.0", `{}`)+
			npmEntry("o", "o@1.0.0", `{}`)+
			npmEntry("q", "q@1.0.0", `{}`)+
			npmEntry("md", "md@1.0.0", `{}`)+
			npmEntry("dt", "dt@1.0.0", `{}`)+
			npmEntry("orphan", "orphan@1.0.0", `{}`)+
			`"dir": ["dir@file:dir", {"dependencies": {"dt": "1"}}],`))
	want := map[string]domain.Scope{
		"pkg:npm/p@1.0.0":      domain.ScopeProd,
		"pkg:npm/d@1.0.0":      domain.ScopeDev,
		"pkg:npm/t@1.0.0":      domain.ScopeDev,
		"pkg:npm/o@1.0.0":      domain.ScopeOptional,
		"pkg:npm/q@1.0.0":      domain.ScopePeer,
		"pkg:npm/md@1.0.0":     domain.ScopeDev,
		"pkg:npm/dt@1.0.0":     domain.ScopeDev, // prod dependency of a dev directory
		"pkg:npm/orphan@1.0.0": domain.ScopeUnknown,
	}
	got := map[string]domain.Scope{}
	for _, k := range g.Keys() {
		p, _ := g.Package(k)
		got[k] = p.Scope
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("scopes (-want +got):\n%s", d)
	}
	if d := cmp.Diff([]string{"pkg:npm/d@1.0.0", "pkg:npm/dt@1.0.0", "pkg:npm/md@1.0.0", "pkg:npm/o@1.0.0", "pkg:npm/p@1.0.0", "pkg:npm/q@1.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
}

func TestMayStayUnresolved(t *testing.T) {
	// Optional and peer dependencies may have no entry; an optional one
	// listed as unresolved is not bound even if a package has its name.
	g := mustParse(t, lock(1, `
    "": {"dependencies": {"a": "1"}, "optionalDependencies": {"gone": "1", "x": "2"}, "peerDependencies": {"peer": "1"}, "unresolved": ["x"]},`,
		npmEntry("a", "a@1.0.0", `{"optionalDependencies": {"native": "1"}, "peerDependencies": {"p2": "1"}, "optionalPeers": ["p2"]}`)+
			npmEntry("x", "x@1.0.0", `{}`)))
	if d := cmp.Diff([]string{"pkg:npm/a@1.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	if g.Len() != 2 || len(g.Dependencies("pkg:npm/a@1.0.0")) != 0 {
		t.Errorf("graph has %d packages, a depends on %v", g.Len(), g.Dependencies("pkg:npm/a@1.0.0"))
	}
}

func TestVersions(t *testing.T) {
	ws := `"": {"dependencies": {"a": "1"}},`
	for v := 0; v <= maxVersion; v++ {
		g := mustParse(t, lock(v, ws, npmEntry("a", "a@1.0.0", "{}")))
		if g.Len() != 1 {
			t.Errorf("version %d: %d packages", v, g.Len())
		}
	}
	// Bun ignores an integrity hash it cannot check before version 2 and
	// rejects it from version 2.
	bad := `"a": ["a@1.0.0", "", {}, "md5-x"],`
	g := mustParse(t, lock(1, ws, bad))
	if p, _ := g.Package("pkg:npm/a@1.0.0"); p.Integrity != "" {
		t.Errorf("integrity = %q", p.Integrity)
	}
	if _, err := parse(t, lock(2, ws, bad)); err == nil || !strings.Contains(err.Error(), "malformed integrity") {
		t.Errorf("error = %v", err)
	}
	// Version 0 workspace entries repeat the dependencies; from version
	// 1 they are a single item.
	v0 := lock(0, `"": {}, "p/m": {"name": "m", "dependencies": {"a": "1"}},`, `"m": ["m@workspace:p/m", {"dependencies": {"a": "1"}}],`+npmEntry("a", "a@1.0.0", "{}"))
	if g := mustParse(t, v0); !g.IsRoot("pkg:npm/a@1.0.0") {
		t.Errorf("v0 roots = %v", g.Roots())
	}
	if _, err := parse(t, strings.Replace(v0, `"lockfileVersion": 0`, `"lockfileVersion": 1`, 1)); err == nil || !strings.Contains(err.Error(), "want 1") {
		t.Errorf("error = %v", err)
	}
}

func TestEmptyLockfiles(t *testing.T) {
	for _, l := range []string{
		`{"lockfileVersion": 1, "workspaces": {"": {}}}`,
		`{"lockfileVersion": 1, "configVersion": 1, "workspaces": {"": {"name": "x"}}, "packages": {}}`,
		"\xEF\xBB\xBF{\"lockfileVersion\": 1, \"workspaces\": {\"\": {},},}",
		`{"lockfileVersion": 1, "workspaces": {"": {}, "a": {"name": "a"}}, "packages": {"a": ["a@workspace:a"], "r": ["r@root:", {}], "rootless": ["@root:", {"bin": "x"}]}}`,
	} {
		if g := mustParse(t, l); g.Len() != 0 {
			t.Errorf("%q: %d packages", l, g.Len())
		}
	}
}

func TestMalformed(t *testing.T) {
	ws := `"": {"dependencies": {"a": "1"}},`
	deep := strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2)
	top := func(rest string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {}}, ` + rest + `}`
	}
	entry := func(e string) string { return lock(1, ws, `"a": `+e+`,`) }
	for name, tc := range map[string]struct{ data, want string }{
		"empty":               {"", "unexpected EOF"},
		"not an object":       {"[]", "want an object"},
		"not json":            {"{a: 1}", "invalid character"},
		"trailing data":       {`{"lockfileVersion": 1, "workspaces": {"": {}}} {}`, "after the top-level"},
		"line comment":        {"{\n// x\n}", "line 2: comments"},
		"block comment":       {"{/* x */}", "comments"},
		"double comma":        {`{"lockfileVersion": 1,, "workspaces": {"": {}}}`, "invalid character"},
		"leading comma":       {`[,]`, "invalid character"},
		"no version":          {`{"workspaces": {"": {}}}`, "no lockfileVersion"},
		"version string":      {`{"lockfileVersion": "1", "workspaces": {"": {}}}`, "want a number"},
		"version fraction":    {`{"lockfileVersion": 1.5, "workspaces": {"": {}}}`, "non-negative integer"},
		"version negative":    {`{"lockfileVersion": -1, "workspaces": {"": {}}}`, "non-negative integer"},
		"version 4":           {`{"lockfileVersion": 4, "workspaces": {"": {}}}`, "unsupported lockfileVersion 4"},
		"duplicate top key":   {`{"lockfileVersion": 1, "lockfileVersion": 1}`, "duplicate key"},
		"unknown top key":     {top(`"registry": {}`), "unknown top-level field"},
		"no workspaces":       {`{"lockfileVersion": 1}`, "no workspaces"},
		"no root":             {`{"lockfileVersion": 1, "workspaces": {"a": {"name": "a"}}}`, "no root project"},
		"member without name": {`{"lockfileVersion": 1, "workspaces": {"": {}, "a": {}}}`, "has no name"},
		"member names clash":  {`{"lockfileVersion": 1, "workspaces": {"": {}, "a": {"name": "x"}, "b": {"name": "x"}}}`, "also used"},
		"bad member name":     {`{"lockfileVersion": 1, "workspaces": {"": {}, "a": {"name": "a b"}}}`, "invalid package name"},
		"unknown ws field":    {`{"lockfileVersion": 1, "workspaces": {"": {"scripts": {}}}}`, "unknown field"},
		"bad dep name":        {lock(1, `"": {"dependencies": {"../x": "1"}},`, ""), "invalid package name"},
		"dep not a string":    {lock(1, `"": {"dependencies": {"a": 1}},`, ""), "want a string"},
		"deps not an object":  {lock(1, `"": {"dependencies": []},`, ""), "want an object"},
		"bad trusted":         {top(`"trustedDependencies": [1]`), "want a string"},
		"bad overrides":       {top(`"overrides": {"a": 1}`), "want a string"},
		"bad catalogs":        {top(`"catalogs": {"x": {"a": 1}}`), "want a string"},
		"bad patched":         {top(`"patchedDependencies": []`), "want an object"},
		"bad config version":  {top(`"configVersion": "1"`), "want a number"},
		"too deep":            {top(`"packageExtensions": {"x": ` + deep + `}`), "deeper than"},
		"packages not object": {top(`"packages": []`), "want an object"},
		"entry not array":     {entry(`{}`), "non-empty array"},
		"entry empty":         {entry(`[]`), "non-empty array"},
		"ident not string":    {entry(`[1]`), "want a string"},
		"ident without at":    {entry(`["a"]`), "invalid resolution"},
		"ident bad name":      {entry(`["a b@1.0.0", "", {}, ""]`), "invalid package name"},
		"range resolution":    {entry(`["a@^1.0.0", "", {}, ""]`), "unexpected resolution"},
		"dist tag":            {entry(`["a@latest", "", {}, ""]`), "unexpected resolution"},
		"npm short":           {entry(`["a@1.0.0", "", {}]`), "want 4"},
		"npm long":            {entry(`["a@1.0.0", "", {}, "", ""]`), "want 4"},
		"registry not string": {entry(`["a@1.0.0", 1, {}, ""]`), "want a string"},
		"info not object":     {entry(`["a@1.0.0", "", [], ""]`), "want an object"},
		"integrity number":    {entry(`["a@1.0.0", "", {}, 1]`), "want a string"},
		"unknown info field":  {entry(`["a@1.0.0", "", {"scripts": {}}, ""]`), "unknown field"},
		"bundled not bool":    {entry(`["a@1.0.0", "", {"bundled": "yes"}, ""]`), "want a boolean"},
		"os number":           {entry(`["a@1.0.0", "", {"os": 1}, ""]`), "want an array"},
		"bin number":          {entry(`["a@1.0.0", "", {"bin": 1}, ""]`), "want an object"},
		"git without ref":     {entry(`["a@git+https://h/r.git", {}, "abc"]`), "has no reference"},
		"git without tag":     {entry(`["a@git+https://h/r.git#x", {}]`), "want 3 or 4"},
		"git unsafe tag":      {entry(`["a@github:o/r#x", {}, "../etc"]`), "invalid git tag"},
		"git option tag":      {entry(`["a@github:o/r#x", {}, "-x"]`), "invalid git tag"},
		"tarball long":        {entry(`["a@https://h/a.tgz", {}, "", ""]`), "want 2 or 3"},
		"folder long":         {entry(`["a@file:x", {}, ""]`), "want 2"},
		"unknown workspace":   {entry(`["a@workspace:nowhere"]`), "unknown workspace"},
		"bad key":             {lock(1, ws, `"a//b": ["a@1.0.0", "", {}, ""],`), "invalid package key"},
		"bad scoped key":      {lock(1, ws, `"@s": ["a@1.0.0", "", {}, ""],`), "invalid package key"},
		"missing dependency":  {lock(1, ws, ""), `prod dependency "a" of workspace "" is not described`},
		"missing dev dep":     {lock(1, `"": {"devDependencies": {"a": "1"}},`, ""), "dev dependency"},
		"missing package dep": {lock(1, ws, npmEntry("a", "a@1.0.0", `{"dependencies": {"b": "1"}}`)), `dependency "b" of package "a"`},
		"missing dir dep":     {lock(1, `"": {"dependencies": {"d": "file:d"}},`, `"d": ["d@file:d", {"dependencies": {"b": "1"}}],`), `dependency "b" of package "d"`},
		"control in string":   {lock(1, ws, `"a": ["a@1.0.0\u0001", "", {}, ""],`), "invalid resolution"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestStripJSONC(t *testing.T) {
	for in, want := range map[string]string{
		`{"a": [1, 2,], "b": {"c": 1,},}`: `{"a": [1, 2 ], "b": {"c": 1 } }`,
		"{\"a\": \"x,]//\",\n}":           "{\"a\": \"x,]//\" \n}",
		`{"a": "\"", "b": [",",],}`:       `{"a": "\"", "b": ["," ] }`,
		"\xEF\xBB\xBF{}":                  "   {}",
		`[1 , ]`:                          `[1   ]`,
	} {
		got, err := stripJSONC([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("stripJSONC(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packageExtensions": {"x": "` + strings.Repeat("x", maxLockfileSize) + `"}}`
	if _, err := parse(t, data); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("error = %v", err)
	}
	if workspaceMembers([]byte(data)) != nil {
		t.Error("oversized lockfile has members")
	}
}

func TestLines(t *testing.T) {
	g := mustParse(t, "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\"\": {\"dependencies\": {\"a\": \"1\", \"b\": \"1\"}}},\n  \"packages\": {\n"+
		npmEntry("a", "a@1.0.0", `{}`)+"\n"+npmEntry("b", "a@1.0.0", `{}`)+"  },\n}\n")
	p, _ := g.Package("pkg:npm/a@1.0.0")
	if d := cmp.Diff([]domain.Location{{Path: lockfileName, Line: 5}}, p.Locations); d != "" {
		t.Errorf("locations (-want +got):\n%s", d)
	}
	_, err := parse(t, "{\n\"lockfileVersion\": 1,\n\"workspaces\": {\"\": {}},\n\"packages\": {\n\"a\": [\"a@x\"]}}")
	if err == nil || !strings.HasPrefix(err.Error(), "line 5:") {
		t.Errorf("error = %v", err)
	}
}

func TestWorkspaceMembers(t *testing.T) {
	data := `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {},
    "packages/a": {"name": "a"},
    "./apps//b/": {"name": "b"},
  },
  "packages": {
    "d": ["d@file:vendor/d", {}],
    "e": ["e@file:./vendor/e", {}],
    "l": ["l@link:l", {}],
    "abs": ["abs@file:/abs", {}],
    "x": ["x@1.0.0", "", {}, ""],
    "bad": [],
  },
}`
	got := workspaceMembers([]byte(data))
	slices.Sort(got)
	if d := cmp.Diff([]string{".", "apps/b", "packages/a", "vendor/d", "vendor/e"}, got); d != "" {
		t.Errorf("members (-want +got):\n%s", d)
	}
	for _, bad := range []string{"", "{", "// x\n{}", "[]"} {
		if m := workspaceMembers([]byte(bad)); m != nil {
			t.Errorf("workspaceMembers(%q) = %v", bad, m)
		}
	}

	// End to end with the npm adapter: the member's package.json and the
	// one of the file: directory add nothing, another one does.
	reg, err := scanner.NewRegistry(npm.Adapter{}, Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := files(
		"bun.lock", lock(1, `"": {}, "packages/a": {"name": "a", "dependencies": {"x": "1"}},`, `"x": ["x@1.0.0", "", {}, ""], "d": ["d@file:vendor/d", {}],`),
		"package.json", `{"workspaces": ["packages/*"]}`,
		"packages/a/package.json", `{"name": "a", "dependencies": {"x": "^1"}}`,
		"vendor/d/package.json", `{"name": "d", "dependencies": {"y": "^1"}}`,
		"other/package.json", `{"name": "o", "dependencies": {"z": "^1"}}`,
	)
	dir := t.TempDir()
	for name, f := range fsys {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := scanner.Scan(context.Background(), dir, scanner.Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range res.Graph.Nodes() {
		names = append(names, n.Package.Name+"@"+n.Package.Version)
	}
	if d := cmp.Diff([]string{"x@1.0.0", "z@^1"}, names); d != "" {
		t.Errorf("packages (-want +got):\n%s", d)
	}
}

func TestParseHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Adapter{}).Parse(ctx, files(lockfileName, `{}`), lockfileName); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
	var b strings.Builder
	for i := range 3 * checkEvery {
		fmt.Fprintf(&b, "%q: [\"p%d@1.0.0\", \"\", {}, \"\"],\n", fmt.Sprintf("p%d", i), i)
	}
	data := lock(1, `"": {}`, b.String())
	root, err := decodeJSONC([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseDocument(ctx, root); !errors.Is(err, context.Canceled) {
		t.Errorf("parseDocument error = %v", err)
	}
	doc, err := parseDocument(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	b2 := &builder{file: lockfileName, fsys: files(), doc: doc, g: domain.NewDependencyGraph()}
	if err := b2.build(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("build error = %v", err)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := (Adapter{}).Parse(context.Background(), fstest.MapFS{}, lockfileName); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v", err)
	}
	if _, err := (Adapter{}).Parse(context.Background(), fstest.MapFS{}, "package.json"); err == nil {
		t.Error("parsed a file that is not a Bun lockfile")
	}
}
