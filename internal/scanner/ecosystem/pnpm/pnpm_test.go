// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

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

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		"pnpm-lock.yaml":       true,
		"web/pnpm-lock.yaml":   true,
		"pnpm-lock.yml":        false,
		"pnpm-workspace.yaml":  false,
		"pnpm-lock.yaml.bak":   false,
		"package.json":         false,
		"pnpm-lock.yaml/x.txt": false,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
	if (Adapter{}).Ecosystem() != domain.EcosystemNPM || (Adapter{}).Name() != "pnpm" {
		t.Error("wrong ecosystem or name")
	}
}

func TestRegisteredInDefaultRegistry(t *testing.T) {
	a, err := scanner.DefaultRegistry().Match("web/pnpm-lock.yaml")
	if err != nil || a == nil || a.Ecosystem() != domain.EcosystemNPM {
		t.Fatalf("default registry match = %v, %v", a, err)
	}
	if n, ok := a.(interface{ Name() string }); !ok || n.Name() != "pnpm" {
		t.Fatalf("matched adapter %T", a)
	}
}

// TestCorpus scans every pnpm case of the regression corpus with the pnpm
// and npm adapters (a pnpm project has package.json files too) and checks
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
		if c.Ecosystem != "pnpm" {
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
				for _, q := range r.Requirements {
					fmt.Fprintf(&dump, "requirement %s %s at=%s:%d\n", q.Source, scopeName(q.Scope), q.Location.Path, q.Location.Line)
				}
			}
			dump.WriteString("== classified graph\n")
			dump.WriteString(dumpGraph(res))
			golden.AssertString(t, filepath.Join("corpus", c.Name+".golden"), dump.String())
		})
	}
	if n < 8 {
		t.Errorf("only %d pnpm cases found", n)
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

// The same project in the three formats: a depends on b with peer c, and
// is used with two versions of c, so it has two peer variants.
var sameProject = map[string]string{
	"5.4": `lockfileVersion: 5.4
importers:
  .:
    specifiers: {a: ^1, c: ^1, x: npm:b@1}
    dependencies:
      a: 1.0.0_c@1.0.0
      c: 1.0.0
      x: /b/2.0.0
    devDependencies:
      d: 1.0.0
  web:
    specifiers: {a: ^1, c: ^2}
    dependencies:
      a: 1.0.0_c@2.0.0
      c: 2.0.0
packages:
  /a/1.0.0_c@1.0.0:
    resolution: {integrity: sha512-a}
    peerDependencies: {c: '*'}
    dependencies: {b: 2.0.0, c: 1.0.0}
  /a/1.0.0_c@2.0.0:
    resolution: {integrity: sha512-a}
    peerDependencies: {c: '*'}
    dependencies: {b: 2.0.0, c: 2.0.0}
  /b/2.0.0:
    resolution: {integrity: sha512-b}
  /c/1.0.0:
    resolution: {integrity: sha512-c1}
  /c/2.0.0:
    resolution: {integrity: sha512-c2}
  /d/1.0.0:
    resolution: {integrity: sha512-d}
    optionalDependencies: {b: 2.0.0}
    dev: true
`,
	"6.0": `lockfileVersion: '6.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(c@1.0.0)}
      c: {specifier: ^1, version: 1.0.0}
      x: {specifier: npm:b@1, version: /b@2.0.0}
    devDependencies:
      d: {specifier: ^1, version: 1.0.0}
  web:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(c@2.0.0)}
      c: {specifier: ^2, version: 2.0.0}
packages:
  /a@1.0.0(c@1.0.0):
    resolution: {integrity: sha512-a}
    peerDependencies: {c: '*'}
    dependencies: {b: 2.0.0, c: 1.0.0}
  /a@1.0.0(c@2.0.0):
    resolution: {integrity: sha512-a}
    peerDependencies: {c: '*'}
    dependencies: {b: 2.0.0, c: 2.0.0}
  /b@2.0.0:
    resolution: {integrity: sha512-b}
  /c@1.0.0:
    resolution: {integrity: sha512-c1}
  /c@2.0.0:
    resolution: {integrity: sha512-c2}
  /d@1.0.0:
    resolution: {integrity: sha512-d}
    optionalDependencies: {b: 2.0.0}
    dev: true
`,
	"9.0": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(c@1.0.0)}
      c: {specifier: ^1, version: 1.0.0}
      x: {specifier: npm:b@1, version: b@2.0.0}
    devDependencies:
      d: {specifier: ^1, version: 1.0.0}
  web:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(c@2.0.0)}
      c: {specifier: ^2, version: 2.0.0}
packages:
  a@1.0.0:
    resolution: {integrity: sha512-a}
    peerDependencies: {c: '*'}
  b@2.0.0:
    resolution: {integrity: sha512-b}
  c@1.0.0:
    resolution: {integrity: sha512-c1}
  c@2.0.0:
    resolution: {integrity: sha512-c2}
  d@1.0.0:
    resolution: {integrity: sha512-d}
snapshots:
  a@1.0.0(c@1.0.0):
    dependencies: {b: 2.0.0, c: 1.0.0}
  a@1.0.0(c@2.0.0):
    dependencies: {b: 2.0.0, c: 2.0.0}
  b@2.0.0: {}
  c@1.0.0: {}
  c@2.0.0: {}
  d@1.0.0:
    optionalDependencies: {b: 2.0.0}
`,
}

func TestFormatsAgree(t *testing.T) {
	type edge struct{ From, To, Scope string }
	type result struct {
		Keys, Roots []string
		Edges       []edge
	}
	var first *result
	for _, v := range []string{"5.4", "6.0", "9.0"} {
		g := mustParse(t, sameProject[v])
		r := &result{Keys: g.Keys(), Roots: g.Roots()}
		for _, from := range g.Keys() {
			for _, to := range g.Dependencies(from) {
				r.Edges = append(r.Edges, edge{from, to, string(g.EdgeScope(from, to))})
			}
		}
		want := &result{
			Keys:  []string{"pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0", "pkg:npm/c@1.0.0", "pkg:npm/c@2.0.0", "pkg:npm/d@1.0.0"},
			Roots: []string{"pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0", "pkg:npm/c@1.0.0", "pkg:npm/c@2.0.0", "pkg:npm/d@1.0.0"},
			Edges: []edge{
				{"pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0", "prod"},
				{"pkg:npm/a@1.0.0", "pkg:npm/c@1.0.0", "peer"},
				{"pkg:npm/a@1.0.0", "pkg:npm/c@2.0.0", "peer"},
				{"pkg:npm/d@1.0.0", "pkg:npm/b@2.0.0", "optional"},
			},
		}
		if d := cmp.Diff(want, r); d != "" {
			t.Errorf("lockfile %s (-want +got):\n%s", v, d)
		}
		if first == nil {
			first = r
		}
		d, _ := g.Package("pkg:npm/d@1.0.0")
		if d.Scope != domain.ScopeDev {
			t.Errorf("lockfile %s: d has scope %q, want dev", v, d.Scope)
		}
		a, _ := g.Package("pkg:npm/a@1.0.0")
		if a.Integrity != "sha512-a" || a.Resolved != "" || a.Unresolved || len(a.Locations) != 1 {
			t.Errorf("lockfile %s: a = %+v", v, a)
		}
	}
}

func TestNonRegistrySources(t *testing.T) {
	g := mustParse(t, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      git: {specifier: github:o/git, version: 'git+https://github.com/o/git.git#abc'}
      tar: {specifier: 'https://h/t.tgz', version: 'https://h/t.tgz'}
      tarv: {specifier: 'https://h/v.tgz', version: 'https://h/v.tgz'}
      ftar: {specifier: 'file:t.tgz', version: 'file:t.tgz'}
      dir: {specifier: 'file:lib', version: 'file:lib'}
      ws: {specifier: 'workspace:*', version: 'link:packages/ws'}
packages:
  git@git+https://github.com/o/git.git#abc:
    resolution: {type: git, repo: 'https://github.com/o/git.git', commit: abc, path: /sub}
    version: 1.2.3
  tar@https://h/t.tgz:
    resolution: {tarball: 'https://h/t.tgz'}
  tarv@https://h/v.tgz:
    resolution: {tarball: 'https://h/v.tgz', integrity: sha512-v}
    version: 2.0.0
  ftar@file:t.tgz:
    resolution: {tarball: 'file:t.tgz', integrity: sha512-f}
    version: 3.0.0
  dir@file:lib:
    resolution: {type: directory, directory: lib}
    version: 0.0.0
  e@1.0.0:
    resolution: {integrity: sha512-e}
snapshots:
  git@git+https://github.com/o/git.git#abc: {}
  tar@https://h/t.tgz: {}
  tarv@https://h/v.tgz: {}
  ftar@file:t.tgz: {}
  dir@file:lib:
    devDependencies: {}
    dependencies: {e: 1.0.0}
  e@1.0.0: {}
`)
	type pkg struct {
		Name, Version, Resolved, Integrity string
		Unresolved                         bool
	}
	var got []pkg
	for _, k := range g.Roots() {
		p, _ := g.Package(k)
		got = append(got, pkg{p.Name, p.Version, p.Resolved, p.Integrity, p.Unresolved})
	}
	want := []pkg{
		{"e", "1.0.0", "", "sha512-e", false},
		{"ftar", "3.0.0", "file:t.tgz", "sha512-f", false},
		{"git", "1.2.3", "https://github.com/o/git.git#abc&path:/sub", "", false},
		{"tar", "https://h/t.tgz", "https://h/t.tgz", "", true},
		{"tarv", "2.0.0", "https://h/v.tgz", "sha512-v", false},
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	if g.Len() != len(want) {
		t.Errorf("%d packages, want %d (the directory is first-party): %v", g.Len(), len(want), g.Keys())
	}
}

func TestScopes(t *testing.T) {
	// A dev-only first-party directory makes its dependencies dev roots;
	// a package flagged optional keeps that scope.
	g := mustParse(t, `lockfileVersion: '6.0'
dependencies:
  p: {specifier: ^1, version: 1.0.0}
optionalDependencies:
  o: {specifier: ^1, version: 1.0.0}
devDependencies:
  lib: {specifier: 'file:lib', version: 'file:lib'}
packages:
  /p@1.0.0:
    resolution: {integrity: sha512-p}
    dev: false
  /o@1.0.0:
    resolution: {integrity: sha512-o}
    optional: true
    dev: false
  /q@1.0.0:
    resolution: {integrity: sha512-q}
    dev: true
  file:lib:
    resolution: {type: directory, directory: lib}
    name: lib
    version: 1.0.0
    dependencies: {q: 1.0.0}
    optionalDependencies: {p: 1.0.0}
    dev: true
`)
	want := map[string]domain.Scope{
		"pkg:npm/p@1.0.0": domain.ScopeProd,
		"pkg:npm/o@1.0.0": domain.ScopeOptional,
		"pkg:npm/q@1.0.0": domain.ScopeDev,
	}
	got := map[string]domain.Scope{}
	for _, k := range g.Roots() {
		p, _ := g.Package(k)
		got[k] = p.Scope
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("root scopes (-want +got):\n%s", d)
	}
}

func TestMultipleDocuments(t *testing.T) {
	g := mustParse(t, `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      cfg: {specifier: 1.0.0, version: 1.0.0}
packages:
  cfg@1.0.0:
    resolution: {integrity: sha512-c}
snapshots:
  cfg@1.0.0: {}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app: {specifier: ^1, version: 1.0.0}
packages:
  app@1.0.0:
    resolution: {integrity: sha512-a}
snapshots:
  app@1.0.0: {}
`)
	if d := cmp.Diff([]string{"pkg:npm/app@1.0.0", "pkg:npm/cfg@1.0.0"}, g.Roots()); d != "" {
		t.Errorf("roots (-want +got):\n%s", d)
	}
	cfg, _ := g.Package("pkg:npm/cfg@1.0.0")
	if cfg.Scope != domain.ScopeDev || cfg.Locations[0].Line != 8 {
		t.Errorf("cfg = %+v", cfg)
	}
	// The second document of the newest pnpm versions uses a format this
	// adapter does not know: the whole file fails.
	_, err := parse(t, "lockfileVersion: '9.0'\n---\n{\"lockfileVersion\": \"13.0\"}\n")
	if err == nil || !strings.Contains(err.Error(), `"13.0" is not supported`) {
		t.Errorf("error = %v", err)
	}
}

func TestEmptyLockfiles(t *testing.T) {
	for _, lock := range []string{
		"lockfileVersion: 5.4\n",
		"lockfileVersion: '6.0'\n",
		"lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
		"lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .: {}\n\n  packages/a: {}\n",
	} {
		if g := mustParse(t, lock); g.Len() != 0 {
			t.Errorf("%q: %d packages", lock, g.Len())
		}
	}
}

func TestMalformed(t *testing.T) {
	const v9 = "lockfileVersion: '9.0'\n"
	deep := strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2)
	for name, tc := range map[string]struct{ data, want string }{
		"empty":               {"", "empty"},
		"not a mapping":       {"- a\n", "must be a mapping"},
		"not yaml":            {"a: [\n", "invalid YAML"},
		"no version":          {"importers: {}\n", "no lockfileVersion"},
		"version 5.3":         {"lockfileVersion: 5.3\n", `"5.3" is not supported`},
		"version 7":           {"lockfileVersion: '7.0'\n", "not supported"},
		"version 6":           {"lockfileVersion: 6\n", "not supported"},
		"version map":         {"lockfileVersion: {a: 1}\n", "must be a string"},
		"duplicate top key":   {v9 + "lockfileVersion: '6.0'\n", "duplicate key"},
		"duplicate package":   {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\n  a@1.0.0: {resolution: {integrity: y}}\n", "duplicate key"},
		"duplicate in flow":   {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x, integrity: y}}\n", "duplicate key"},
		"anchor":              {v9 + "packages:\n  a@1.0.0: &x {resolution: {integrity: x}}\n", "anchors"},
		"alias":               {v9 + "settings: &s {}\nother: *s\n", "anchors"},
		"merge key":           {v9 + "packages:\n  a@1.0.0:\n    <<: {resolution: {integrity: x}}\n", "merge keys"},
		"tag":                 {v9 + "packages:\n  a@1.0.0: !!map {resolution: {integrity: x}}\n", "tags"},
		"complex key":         {v9 + "? [a]\n: b\n", "plain values"},
		"too deep":            {v9 + "settings: " + deep + "\n", "nested deeper"},
		"importers and top":   {"lockfileVersion: '6.0'\nimporters: {}\ndependencies: {}\n", "both importers"},
		"v9 top deps":         {v9 + "dependencies: {}\n", "instead of importers"},
		"v6 snapshots":        {"lockfileVersion: '6.0'\nsnapshots: {}\n", "unexpected"},
		"bad importer path":   {v9 + "importers:\n  ../x/../y: {}\n", "invalid importer path"},
		"absolute importer":   {v9 + "importers:\n  /abs: {}\n", "invalid importer path"},
		"unknown importer":    {v9 + "importers:\n  .:\n    peerDependencies: {}\n", "unknown field"},
		"importer no version": {v9 + "importers:\n  .:\n    dependencies:\n      a: {specifier: ^1}\n", "no version"},
		"importer bad name":   {v9 + "importers:\n  .:\n    dependencies:\n      'a b': {specifier: ^1, version: 1.0.0}\n", "invalid package name"},
		"importer list":       {v9 + "importers:\n  .:\n    dependencies: [a]\n", "must be a mapping"},
		"v5 importer map":     {"lockfileVersion: 5.4\nimporters:\n  .:\n    dependencies:\n      a: {version: 1.0.0}\n", "must be a string"},
		"missing target":      {v9 + "importers:\n  .:\n    dependencies:\n      a: {specifier: ^1, version: 1.0.0}\n", "not described"},
		"missing dep target":  {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0:\n    dependencies: {b: 1.0.0}\n", "not described"},
		"snapshot no package": {v9 + "snapshots:\n  a@1.0.0: {}\n", "no entry in packages"},
		"peer key in pkgs":    {v9 + "packages:\n  a@1.0.0(b@1.0.0): {resolution: {integrity: x}}\n", "peer dependency suffix"},
		"deps in v9 packages": {v9 + "packages:\n  a@1.0.0:\n    resolution: {integrity: x}\n    dependencies: {}\n", "belongs in snapshots"},
		"no resolution":       {v9 + "packages:\n  a@1.0.0: {}\n", "no resolution"},
		"empty resolution":    {v9 + "packages:\n  a@1.0.0: {resolution: {}}\n", "neither an integrity"},
		"unknown resolution":  {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x, mirror: y}}\n", "unknown field"},
		"git without commit":  {v9 + "packages:\n  a@git+x: {resolution: {type: git, repo: x}}\n", "repo and a commit"},
		"dir without path":    {v9 + "packages:\n  a@file:x: {resolution: {type: directory}}\n", "needs a directory"},
		"registry range":      {v9 + "packages:\n  a@^1.0.0: {resolution: {integrity: x}}\n", "no exact version"},
		"key without version": {v9 + "packages:\n  a: {resolution: {integrity: x}}\n", "invalid package key"},
		"bad key name":        {v9 + "packages:\n  '@x@1.0.0': {resolution: {integrity: x}}\n", "invalid scoped package name"},
		"key with space":      {v9 + "packages:\n  'a b@1.0.0': {resolution: {integrity: x}}\n", "invalid dependency path"},
		"bad peer suffix":     {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0(b@1:\n    {}\n", "peer dependency suffix"},
		"conflicting name":    {"lockfileVersion: '6.0'\npackages:\n  /a@1.0.0: {resolution: {integrity: x}, name: b}\n", "conflicting name"},
		"conflicting version": {"lockfileVersion: '6.0'\npackages:\n  /a@1.0.0: {resolution: {integrity: x}, version: 2.0.0}\n", "conflicting version"},
		"no name":             {"lockfileVersion: '6.0'\npackages:\n  github.com/o/r/abc: {resolution: {tarball: x}}\n", "has no name"},
		"bad v5 path":         {"lockfileVersion: 5.4\npackages:\n  /a/b/1.0.0: {resolution: {integrity: x}}\n", "invalid dependency path"},
		"bad v6 path":         {"lockfileVersion: '6.0'\npackages:\n  /a: {resolution: {integrity: x}}\n", "invalid dependency path"},
		"dev not bool":        {"lockfileVersion: '6.0'\npackages:\n  /a@1.0.0: {resolution: {integrity: x}, dev: 'yes'}\n", "true or false"},
		"optional not bool":   {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0: {optional: 1}\n", "true or false"},
		"dep not string":      {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0: {dependencies: {b: [1]}}\n", "must be a string"},
		"dep null":            {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0: {dependencies: {b: ~}}\n", "must be a string"},
		"peers not map":       {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}, peerDependencies: [b]}\n", "must be a mapping"},
		"transitive peers":    {v9 + "packages:\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  a@1.0.0: {transitivePeerDependencies: b}\n", "must be a list"},
		"too many documents":  {strings.Repeat("---\n"+v9, maxDocuments+1), "YAML documents"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestAliasBomb checks that a "billion laughs" document is rejected
// without expanding it.
func TestAliasBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString("lockfileVersion: '9.0'\na0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 12; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [", i, i)
		for j := range 10 {
			if j > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "*a%d", i-1)
		}
		b.WriteString("]\n")
	}
	start := time.Now()
	_, err := parse(t, b.String())
	if err == nil || !strings.Contains(err.Error(), "anchors") {
		t.Errorf("error = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestSizeLimit(t *testing.T) {
	data := "lockfileVersion: '9.0'\n#" + strings.Repeat("x", maxLockfileSize)
	if _, err := parse(t, data); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("error = %v", err)
	}
	if workspaceMembers([]byte(data)) != nil {
		t.Error("oversized lockfile read for workspace members")
	}
}

func TestLines(t *testing.T) {
	g := mustParse(t, `lockfileVersion: '6.0'

dependencies:
  a:
    specifier: ^1
    version: 1.0.0(c@1.0.0)
  b:
    specifier: ^1
    version: 1.0.0(c@2.0.0)

packages:

  /a@1.0.0(c@1.0.0):
    resolution: {integrity: sha512-a}

  /a@1.0.0(c@2.0.0):
    resolution: {integrity: sha512-a}

  /b@1.0.0(c@2.0.0):
    resolution: {integrity: sha512-b}
`)
	for key, want := range map[string]int{"pkg:npm/a@1.0.0": 13, "pkg:npm/b@1.0.0": 19} {
		p, _ := g.Package(key)
		if d := cmp.Diff([]domain.Location{{Path: lockfileName, Line: want}}, p.Locations); d != "" {
			t.Errorf("%s locations (-want +got):\n%s", key, d)
		}
	}
}

func TestWorkspaceMembers(t *testing.T) {
	lock := `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
---
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .: {}

  packages/a:
    dependencies:
      x: {specifier: ^1, version: 1.0.0}

  ../outside: {}

packages:

  x@1.0.0:
    resolution: {integrity: sha512-x}

  lib@file:vendor/lib:
    resolution: {directory: vendor/lib, type: directory}
`
	want := []string{".", ".", "packages/a", "../outside", "vendor/lib"}
	if d := cmp.Diff(want, workspaceMembers([]byte(lock))); d != "" {
		t.Errorf("members (-want +got):\n%s", d)
	}
	for _, bad := range []string{"importers: [\n", "importers:\n  a: &x {}\n"} {
		if got := workspaceMembers([]byte(bad)); got != nil {
			t.Errorf("%q: members %v", bad, got)
		}
	}

	// The npm adapter consults the registered lockfile: a member's
	// package.json adds nothing, another package.json is reported.
	manifest := `{"dependencies":{"y":"^2"}}`
	fsys := files(lockfileName, lock,
		"packages/a/package.json", manifest,
		"packages/b/package.json", manifest)
	for p, want := range map[string]int{"packages/a/package.json": 0, "packages/b/package.json": 1} {
		res, err := npm.Adapter{}.Parse(context.Background(), fsys, p)
		if err != nil {
			t.Fatal(err)
		}
		if res.Graph.Len() != want {
			t.Errorf("%s: %d packages, want %d", p, res.Graph.Len(), want)
		}
	}
}

func TestParseHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Adapter{}.Parse(ctx, files(lockfileName, "lockfileVersion: '9.0'\n"), lockfileName)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	var b strings.Builder
	b.WriteString("lockfileVersion: '9.0'\npackages:\n")
	for i := range 3 * checkEvery {
		fmt.Fprintf(&b, "  p%d@1.0.0: {resolution: {integrity: x}}\n", i)
	}
	b.WriteString("snapshots:\n")
	for i := range 3 * checkEvery {
		fmt.Fprintf(&b, "  p%d@1.0.0: {}\n", i)
	}
	_, _, err = parseLockfile(ctx, files(), lockfileName, []byte(b.String()))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := (Adapter{}).Parse(context.Background(), files(), lockfileName); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := (Adapter{}).Parse(context.Background(), files("x.yaml", "a: 1"), "x.yaml"); err == nil {
		t.Error("unhandled file accepted")
	}
}
