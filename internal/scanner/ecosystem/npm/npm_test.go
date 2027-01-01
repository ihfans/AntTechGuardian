// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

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
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

// parse runs the adapter on one file of fsys.
func parse(t *testing.T, fsys fstest.MapFS, p string) (*domain.DependencyGraph, error) {
	t.Helper()
	res, err := Adapter{}.Parse(context.Background(), fsys, p)
	if err != nil {
		return nil, err
	}
	return res.Graph, nil
}

func mustParse(t *testing.T, fsys fstest.MapFS, p string) *domain.DependencyGraph {
	t.Helper()
	g, err := parse(t, fsys, p)
	if err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	return g
}

func files(kv ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return m
}

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		"package-lock.json":          true,
		"web/package-lock.json":      true,
		"npm-shrinkwrap.json":        true,
		"a/b/package.json":           true,
		"package-lock.json.bak":      false,
		"yarn.lock":                  false,
		"pnpm-lock.yaml":             false,
		"web/package-lock.json/x":    false,
		"my-package.json":            false,
		"node_modules/.package-lock": false,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
	if (Adapter{}).Ecosystem() != domain.EcosystemNPM || (Adapter{}).Name() != "npm" {
		t.Error("wrong ecosystem or name")
	}
}

func TestRegisteredInDefaultRegistry(t *testing.T) {
	a, err := scanner.DefaultRegistry().Match("web/package-lock.json")
	if err != nil || a == nil || a.Ecosystem() != domain.EcosystemNPM {
		t.Fatalf("default registry match = %v, %v", a, err)
	}
}

// TestCorpus scans every npm case of the regression corpus with the
// adapter and checks it against expected.json: coverage, exit reasons and
// the exact package list. It also locks the parse result of every input
// and the classified graph in golden files.
func TestCorpus(t *testing.T) {
	cases, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := scanner.NewRegistry(Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cases {
		if c.Ecosystem != "npm" {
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
			dump.WriteString(dumpGraph(res.Graph))
			golden.AssertString(t, filepath.Join("corpus", c.Name+".golden"), dump.String())
		})
	}
	if n < 10 {
		t.Errorf("only %d npm cases found", n)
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

	reasons := res.ExitReasons(time.Now())
	code := fixture.ExitOK
	var codes []string
	for _, r := range reasons {
		code = fixture.ExitIncomplete
		if !slices.Contains(codes, string(r.Code)) {
			codes = append(codes, string(r.Code))
		}
	}
	if code != e.ExitCode {
		t.Errorf("exit code %d, want %d (reasons %v)", code, e.ExitCode, reasons)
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

func TestScopedPURL(t *testing.T) {
	g := mustParse(t, files("package-lock.json", `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"@Scope/Name":"1.0.0","JSONStream":"1.3.5"}},
		"node_modules/@Scope/Name":{"version":"1.0.0"},
		"node_modules/JSONStream":{"version":"1.3.5"}}}`), "package-lock.json")
	want := []string{"pkg:npm/%40Scope/Name@1.0.0", "pkg:npm/JSONStream@1.3.5"}
	if d := cmp.Diff(want, g.Keys()); d != "" {
		t.Errorf("keys (-want +got):\n%s", d)
	}
	if d := cmp.Diff(want, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	p, _ := g.Package(want[0])
	if p.Name != "@Scope/Name" || p.Version != "1.0.0" || p.Locations[0] != (domain.Location{Path: "package-lock.json", Line: 3}) {
		t.Errorf("package = %+v", p)
	}
}

func TestNestedResolution(t *testing.T) {
	// c is found in the nearest node_modules walking up from the
	// requiring package; the workspace member resolves from its own
	// directory first.
	g := mustParse(t, files("package-lock.json", `{"lockfileVersion":2,"packages":{
		"":{"workspaces":["ws"],"dependencies":{"a":"1"}},
		"ws":{"name":"ws","dependencies":{"c":"3"}},
		"ws/node_modules/c":{"version":"3.0.0"},
		"node_modules/ws":{"resolved":"ws","link":true},
		"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1"}},
		"node_modules/a/node_modules/b":{"version":"1.0.0","dependencies":{"c":"2"}},
		"node_modules/a/node_modules/c":{"version":"2.0.0"},
		"node_modules/b":{"version":"9.0.0","dependencies":{"c":"1"}},
		"node_modules/c":{"version":"1.0.0"}}}`), "package-lock.json")
	edges := map[string][]string{
		"pkg:npm/a@1.0.0": {"pkg:npm/b@1.0.0"},
		"pkg:npm/b@1.0.0": {"pkg:npm/c@2.0.0"},
		"pkg:npm/b@9.0.0": {"pkg:npm/c@1.0.0"},
	}
	for from, want := range edges {
		if d := cmp.Diff(want, g.Dependencies(from)); d != "" {
			t.Errorf("deps of %s (-want +got):\n%s", from, d)
		}
	}
	if d := cmp.Diff([]string{"pkg:npm/a@1.0.0", "pkg:npm/c@3.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	if _, ok := g.Package("pkg:npm/ws@"); ok || g.Len() != 6 {
		t.Errorf("workspace member must not be a package; %d packages: %v", g.Len(), g.Keys())
	}
}

func TestAlias(t *testing.T) {
	g := mustParse(t, files("package-lock.json", `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"x":"npm:@s/real@^1"}},
		"node_modules/x":{"name":"@s/real","version":"1.2.0"}}}`), "package-lock.json")
	if d := cmp.Diff([]string{"pkg:npm/%40s/real@1.2.0"}, g.Roots()); d != "" {
		t.Error(d)
	}
	for in, want := range map[string][2]string{
		"npm:@s/real@^1": {"@s/real", "^1"},
		"npm:real@1.0.0": {"real", "1.0.0"},
		"npm:@s/real":    {"@s/real", ""},
	} {
		name, spec, ok, err := parseAlias(in)
		if err != nil || !ok || name != want[0] || spec != want[1] {
			t.Errorf("parseAlias(%q) = %q %q %v %v", in, name, spec, ok, err)
		}
	}
	if _, _, ok, _ := parseAlias("^1.0.0"); ok {
		t.Error("plain range read as alias")
	}
	if _, _, _, err := parseAlias("npm:@bad"); err == nil {
		t.Error("invalid alias accepted")
	}
}

func TestManifestWithoutLockfile(t *testing.T) {
	g := mustParse(t, files("app/package.json", `{
  "name": "app",
  "dependencies": {"a": "^1.2.0", "b": "", "c": "npm:@s/c@~2.0.0", "local": "file:../lib", "ws": "workspace:*"},
  "devDependencies": {"d": "latest"},
  "peerDependencies": {"p": ">=1"},
  "optionalDependencies": {"o": "1.0"}
}`), "app/package.json")
	got := map[string]string{}
	for _, k := range g.Roots() {
		p, _ := g.Package(k)
		if !p.Unresolved || p.Relationship != domain.RelationshipDirect || p.Locations[0].Path != "app/package.json" {
			t.Errorf("%s = %+v", k, p)
		}
		got[p.Name+"@"+p.Version] = string(p.Scope)
	}
	want := map[string]string{
		"a@^1.2.0": "prod", "b@*": "prod", "@s/c@~2.0.0": "prod",
		"d@latest": "dev", "p@>=1": "peer", "o@1.0": "optional",
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("manifest packages (-want +got):\n%s", d)
	}
	if g.Len() != len(want) {
		t.Errorf("%d packages, want %d", g.Len(), len(want))
	}
	p, _ := g.Package("pkg:npm/a@%5E1.2.0")
	if p == nil || p.Locations[0].Line != 3 {
		t.Errorf("line of a = %+v", p)
	}
}

func TestManifestDefersToLockfile(t *testing.T) {
	manifest := `{"dependencies":{"a":"^1"}}`
	for _, lock := range []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"} {
		g := mustParse(t, files("package.json", manifest, lock, "x"), "package.json")
		if g.Len() != 0 {
			t.Errorf("with %s: %d packages, want 0", lock, g.Len())
		}
	}
	// A workspace member is described by the lockfile at the root ...
	ws := files(
		"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"packages/a":{"name":"a"}}}`,
		"packages/a/package.json", manifest,
		"other/package.json", manifest,
	)
	if g := mustParse(t, ws, "packages/a/package.json"); g.Len() != 0 {
		t.Errorf("workspace member: %d packages, want 0", g.Len())
	}
	// ... but a directory the lockfile does not list is a separate project.
	if g := mustParse(t, ws, "other/package.json"); g.Len() != 1 {
		t.Errorf("unrelated project: %d packages, want 1", g.Len())
	}
	// An unreadable ancestor lockfile does not hide the manifest.
	bad := files("package-lock.json", `{`, "sub/package.json", manifest)
	if g := mustParse(t, bad, "sub/package.json"); g.Len() != 1 {
		t.Errorf("broken ancestor lockfile: %d packages, want 1", g.Len())
	}
}

func TestV1(t *testing.T) {
	lock := `{"lockfileVersion":1,"dependencies":{
		"a":{"version":"1.0.0","requires":{"b":"^1","o":"^1"}},
		"b":{"version":"1.0.0","requires":{"c":"^2"},"dependencies":{"c":{"version":"2.0.0"}}},
		"c":{"version":"1.0.0"},
		"o":{"version":"1.0.0","optional":true},
		"d":{"version":"1.0.0","dev":true},
		"g":{"version":"github:u/g#abc","from":"github:u/g"},
		"t":{"version":"file:vendor/t-1.0.0.tgz","integrity":"sha512-x"},
		"l":{"version":"file:lib","requires":{"c":"^1"}},
		"x":{"version":"npm:@s/real@3.0.0"}}}`
	// Without package.json, entries nobody requires are the roots.
	g := mustParse(t, files("package-lock.json", lock), "package-lock.json")
	wantRoots := []string{
		"pkg:npm/%40s/real@3.0.0", "pkg:npm/a@1.0.0", "pkg:npm/c@1.0.0", "pkg:npm/d@1.0.0",
		"pkg:npm/g@github:u%2Fg%23abc", "pkg:npm/t@file:vendor%2Ft-1.0.0.tgz",
	}
	if d := cmp.Diff(wantRoots, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	if got := g.EdgeScope("pkg:npm/a@1.0.0", "pkg:npm/o@1.0.0"); got != domain.ScopeOptional {
		t.Errorf("a -> o scope = %q, want optional", got)
	}
	if d := cmp.Diff([]string{"pkg:npm/c@2.0.0"}, g.Dependencies("pkg:npm/b@1.0.0")); d != "" {
		t.Errorf("nested resolution (-want +got):\n%s", d)
	}
	gp, _ := g.Package("pkg:npm/g@github:u%2Fg%23abc")
	tp, _ := g.Package("pkg:npm/t@file:vendor%2Ft-1.0.0.tgz")
	if gp == nil || !gp.Unresolved || gp.Resolved != "github:u/g#abc" || tp == nil || !tp.Unresolved || tp.Integrity != "sha512-x" {
		t.Errorf("git %+v, tarball %+v", gp, tp)
	}

	// With package.json, its declarations are the roots, with their
	// scopes; a local directory contributes its requirements.
	g = mustParse(t, files("package-lock.json", lock,
		"package.json", `{"dependencies":{"a":"^1","l":"file:lib"},"devDependencies":{"d":"^1"}}`), "package-lock.json")
	if d := cmp.Diff([]string{"pkg:npm/a@1.0.0", "pkg:npm/c@1.0.0", "pkg:npm/d@1.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots with manifest (-want +got):\n%s", d)
	}
	if p, _ := g.Package("pkg:npm/d@1.0.0"); p.Scope != domain.ScopeDev {
		t.Errorf("d scope = %q", p.Scope)
	}
}

func TestEmptyLockfiles(t *testing.T) {
	for _, lock := range []string{
		`{"lockfileVersion":1}`,
		`{"lockfileVersion":1,"dependencies":{}}`,
		`{"lockfileVersion":3,"packages":{"":{}}}`,
	} {
		if g := mustParse(t, files("package-lock.json", lock), "package-lock.json"); g.Len() != 0 {
			t.Errorf("%s: %d packages", lock, g.Len())
		}
	}
}

func TestMalformed(t *testing.T) {
	deep := strings.Repeat(`{"a":{"version":"1.0.0","dependencies":`, maxNesting+1) + "{}" + strings.Repeat("}}", maxNesting+1)
	for name, tc := range map[string]struct{ file, data, want string }{
		"not json":           {"package-lock.json", `lockfileVersion: 3`, "invalid character"},
		"truncated":          {"package-lock.json", `{"lockfileVersion":3,"packages":{`, "unexpected EOF"},
		"array":              {"package-lock.json", `[]`, "want a JSON object"},
		"trailing data":      {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{}}} {}`, "after the top-level"},
		"no version":         {"package-lock.json", `{"packages":{"":{}}}`, "no lockfileVersion"},
		"version string":     {"package-lock.json", `{"lockfileVersion":"3"}`, "lockfileVersion"},
		"version 4":          {"package-lock.json", `{"lockfileVersion":4}`, "not supported"},
		"no packages":        {"package-lock.json", `{"lockfileVersion":3}`, `no "packages"`},
		"no root":            {"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`, "project root"},
		"duplicate location": {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a":{"version":"2.0.0"}}}`, "duplicate key"},
		"duplicate top key":  {"package-lock.json", `{"lockfileVersion":3,"lockfileVersion":1}`, "duplicate key"},
		"missing version":    {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{}}}`, "no version"},
		"bad location":       {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/../a":{"version":"1.0.0"}}}`, "invalid package location"},
		"bad name":           {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a b":{"version":"1.0.0"}}}`, "invalid package name"},
		"bad scope":          {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/@a":{"version":"1.0.0"}}}`, "invalid scoped"},
		"wrong type":         {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":1}}}}`, "cannot unmarshal"},
		"link no target":     {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"link":true}}}`, "no target"},
		"link url target":    {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"link":true,"resolved":"https://x"}}}`, "invalid target"},
		"root link":          {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"lib":{"link":true,"resolved":"x"}}}`, "only node_modules"},
		"v1 missing version": {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{}}}`, "no version"},
		"v1 duplicate":       {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"},"a":{"version":"1.0.0"}}}`, "duplicate key"},
		"v1 bad requires":    {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","requires":["b"]}}}`, "cannot unmarshal"},
		"v1 bad alias":       {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"npm:@x"}}}`, "alias"},
		"v1 too deep":        {"package-lock.json", `{"lockfileVersion":1,"dependencies":` + deep + `}`, "nested deeper"},
		"v1 bad manifest":    {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"}}}`, "package.json"},
		"manifest not json":  {"package.json", `{"dependencies":}`, "dependencies: "},
		"manifest dup":       {"package.json", `{"dependencies":{"a":"1","a":"2"}}`, "duplicate key"},
		"manifest bad name":  {"package.json", `{"dependencies":{"../x":"1"}}`, "invalid package name"},
		"manifest bad spec":  {"package.json", `{"dependencies":{"a":{"version":"1"}}}`, "cannot unmarshal"},
		"manifest bad group": {"package.json", `{"devDependencies":["a"]}`, "want a JSON object"},
	} {
		t.Run(name, func(t *testing.T) {
			fsys := files(tc.file, tc.data)
			if name == "v1 bad manifest" {
				fsys["package.json"] = &fstest.MapFile{Data: []byte(`{"dependencies":[]}`)}
			}
			_, err := parse(t, fsys, tc.file)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Adapter{}.Parse(ctx, files("package-lock.json", `{"lockfileVersion":3,"packages":{"":{}}}`), "package-lock.json")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	// A large lockfile is interrupted while its entries are read.
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{}`)
	for i := range 3 * checkEvery {
		fmt.Fprintf(&b, `,"node_modules/p%d":{"version":"1.0.0"}`, i)
	}
	b.WriteString("}}")
	_, err = parseLockfile(ctx, nil, "package-lock.json", []byte(b.String()))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := parse(t, files(), "package-lock.json"); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := (Adapter{}).Parse(context.Background(), files("x.json", "{}"), "x.json"); err == nil {
		t.Error("unhandled file accepted")
	}
}

// fuzzFS seeds from every npm input of the fixture corpus.
func fuzzSeeds(f *testing.F) {
	fuzzseed.AddMatching(f, testutil.FixturesDir(f), lockfileName, shrinkwrapName, manifestName)
}

func FuzzParseLockfile(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{lockfileName: &fstest.MapFile{Data: data}}
		res, err := Adapter{}.Parse(context.Background(), fsys, lockfileName)
		if err != nil {
			return
		}
		checkGraph(t, res.Graph)
	})
}

func FuzzParseManifest(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{"app/" + manifestName: &fstest.MapFile{Data: data}}
		res, err := Adapter{}.Parse(context.Background(), fsys, "app/"+manifestName)
		if err != nil {
			return
		}
		checkGraph(t, res.Graph)
		for _, k := range res.Graph.Keys() {
			if p, _ := res.Graph.Package(k); !p.Unresolved && !exactVersion(p.Version) || !res.Graph.IsRoot(k) {
				t.Fatalf("manifest package %s is not a root, or has a version that is not exact", k)
			}
		}
	})
}

// checkGraph asserts invariants every successful parse must hold.
func checkGraph(t *testing.T, g *domain.DependencyGraph) {
	t.Helper()
	for _, k := range g.Keys() {
		p, _ := g.Package(k)
		if err := p.Validate(); err != nil {
			t.Fatalf("invalid package %s: %v", k, err)
		}
		if p.Ecosystem != domain.EcosystemNPM || len(p.Locations) == 0 {
			t.Fatalf("package %s = %+v", k, p)
		}
	}
}
