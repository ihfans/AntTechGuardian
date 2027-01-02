// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

func mapFS(m map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, content := range m {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return fsys
}

func TestIncludedRules(t *testing.T) {
	const evil = "overrides: {foo: 'npm:evil@1.0.0'}\n"
	// What the rules say about the package evil, installed as foo.
	const (
		confirmed = npm.BackingConfirmed
		refuted   = npm.BackingRefuted
		unknown   = npm.BackingUnknown
	)
	big := strings.Repeat("#", maxWorkspaceSize+1)
	for name, tt := range map[string]struct {
		spec  string // in package.json
		root  string
		files map[string]string
		want  npm.Backing
		known bool
	}{
		"overrides":                {"^1.0.0", "include: {./c/a.yaml: [overrides]}", map[string]string{"w/c/a.yaml": evil}, confirmed, true},
		"everything":               {"^1.0.0", "include: {./c/a.yml: '*'}", map[string]string{"w/c/a.yml": evil}, confirmed, true},
		"parent directory":         {"^1.0.0", "include: {../a.yaml: '*'}", map[string]string{"a.yaml": evil}, confirmed, true},
		"catalog":                  {"catalog:", "include: {./a.yaml: [catalog]}", map[string]string{"w/a.yaml": "catalog: {foo: 'npm:evil@1.0.0'}"}, confirmed, true},
		"catalog, other package":   {"catalog:", "include: {./a.yaml: [catalog]}", map[string]string{"w/a.yaml": "catalog: {foo: 1.0.0}"}, refuted, true},
		"default catalog":          {"catalog:", "include: {./a.yaml: [catalog]}", map[string]string{"w/a.yaml": "catalogs: {default: {foo: 'npm:evil@1.0.0'}}"}, confirmed, true},
		"named catalog":            {"catalog:x", "include: {./a.yaml: [catalogs.x]}", map[string]string{"w/a.yaml": "catalogs: {x: {foo: 'npm:evil@1.0.0'}}"}, confirmed, true},
		"all catalogs":             {"catalog:x", "include: {./a.yaml: [catalogs]}", map[string]string{"w/a.yaml": "catalog: {bar: 1.0.0}\ncatalogs: {x: {foo: 'npm:evil@1.0.0'}}"}, confirmed, true},
		"catalogs of two files":    {"catalog:x", "catalog: {a: 1.0.0}\ninclude: {./a.yaml: [catalogs.x]}", map[string]string{"w/a.yaml": "catalogs: {x: {foo: 1.0.0}}"}, refuted, true},
		"empty file":               {"^1.0.0", "include: {./a.yaml: [overrides]}", map[string]string{"w/a.yaml": "# none\n"}, refuted, true},
		"no include":               {"^1.0.0", "include:\n", map[string]string{"w/a.yaml": evil}, refuted, true},
		"file that is not named":   {"^1.0.0", "include: {./b.yaml: '*'}", map[string]string{"w/a.yaml": evil, "w/b.yaml": ""}, refuted, true},
		"not delegated":            {"^1.0.0", "include: {./a.yaml: [catalog]}", map[string]string{"w/a.yaml": evil}, refuted, false},
		"other catalog":            {"catalog:", "include: {./a.yaml: [catalogs.x]}", map[string]string{"w/a.yaml": "catalog: {foo: 1.0.0}"}, unknown, false},
		"two owners":               {"^1.0.0", "overrides: {bar: 1.0.0}\ninclude: {./a.yaml: '*'}", map[string]string{"w/a.yaml": evil}, refuted, false},
		"two owners of a catalog":  {"catalog:", "catalog: {foo: 'npm:evil@1.0.0'}\ninclude: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "catalogs: {default: {foo: 1.0.0}}"}, confirmed, false},
		"nested include":           {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "include: {./b.yaml: '*'}", "w/b.yaml": evil}, refuted, false},
		"itself":                   {"^1.0.0", "include: {./pnpm-workspace.yaml: '*'}", nil, refuted, false},
		"missing":                  {"^1.0.0", "include: {./a.yaml: '*'}", nil, refuted, false},
		"directory":                {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml/b": ""}, refuted, false},
		"outside":                  {"^1.0.0", "include: {../../a.yaml: '*'}", map[string]string{"a.yaml": evil}, refuted, false},
		"absolute":                 {"^1.0.0", "include: {/a.yaml: '*'}", map[string]string{"a.yaml": evil}, refuted, false},
		"not YAML":                 {"^1.0.0", "include: {./.env: '*'}", map[string]string{"w/.env": evil}, refuted, false},
		"syntax":                   {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "overrides: ["}, refuted, false},
		"list":                     {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "- a"}, refuted, false},
		"too large":                {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": evil + big}, refuted, false},
		"package":                  {"^1.0.0", "include: {'@b/policy': [overrides]}", nil, refuted, false},
		"text":                     {"^1.0.0", "include: ./a.yaml", map[string]string{"w/a.yaml": evil}, refuted, false},
		"hooks":                    {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "pnpmfile: a.cjs"}, refuted, false},
		"configuration dependency": {"^1.0.0", "include: {./a.yaml: '*'}", map[string]string{"w/a.yaml": "configDependencies: {a: 1.0.0}"}, refuted, false},
	} {
		fsys := mapFS(tt.files)
		fsys["w/"+workspaceName] = &fstest.MapFile{Data: []byte(tt.root)}
		rules := &npm.Replacements{}
		known := addWorkspaceRules(fsys, "w/"+workspaceName, rules)
		if got := rules.Backing("foo", []string{tt.spec}, "evil"); got != tt.want || known != tt.known {
			t.Errorf("%s: backing %v, known %v, want %v, %v", name, got, known, tt.want, tt.known)
		}
	}
}

// countingFS counts the files that are opened.
type countingFS struct {
	fs.FS
	opened int
}

func (c *countingFS) Open(name string) (fs.File, error) {
	c.opened++
	return c.FS.Open(name)
}

// TestIncludeLimits: a file cannot make antguard read without end, and what is
// left out is not taken for known.
func TestIncludeLimits(t *testing.T) {
	for name, tt := range map[string]struct {
		files, size, maxOpened int
	}{
		"number": {maxIncludes + 50, 1, maxIncludes + 1},
		"size":   {20, maxWorkspaceSize, maxIncludedSize/maxWorkspaceSize + 2},
	} {
		content := map[string]string{}
		root := "include:\n"
		for i := range tt.files {
			content[fmt.Sprintf("i%d.yaml", i)] = strings.Repeat("#", tt.size)
			root += fmt.Sprintf("  ./i%d.yaml: '*'\n", i)
		}
		content[workspaceName] = root
		c := &countingFS{FS: mapFS(content)}
		if addWorkspaceRules(c, workspaceName, &npm.Replacements{}) {
			t.Errorf("%s: the rules pass for known", name)
		}
		if c.opened > tt.maxOpened {
			t.Errorf("%s: %d files opened, want at most %d", name, c.opened, tt.maxOpened)
		}
		if got := shownRefs(workspaceRegistries(c.FS, workspaceName)); !slices.Equal(got, []string{workspaceName + ":0"}) {
			t.Errorf("%s: registries %q", name, got)
		}
	}
}

func TestWorkspaceRootNpmrc(t *testing.T) {
	for name, tt := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"member":             {map[string]string{".npmrc": "@b:registry=b", workspaceName: "", "apps/web/.npmrc": "registry=a"}, []string{"apps/web/.npmrc:1 a", ".npmrc:1 @b b"}},
		"with both files":    {map[string]string{".npmrc": "@b:registry=b", workspaceName: "registry: a"}, []string{".npmrc:1 @b b", workspaceName + ":1 a"}},
		"no workspace":       {map[string]string{".npmrc": "registry=b"}, nil},
		"directory between":  {map[string]string{"apps/.npmrc": "registry=b", workspaceName: ""}, nil},
		"nearest workspace":  {map[string]string{".npmrc": "registry=a", workspaceName: "", "apps/.npmrc": "registry=b", "apps/" + workspaceName: ""}, []string{"apps/.npmrc:1 b"}},
		"the root itself":    {map[string]string{"apps/web/.npmrc": "registry=b", "apps/web/" + workspaceName: ""}, []string{"apps/web/.npmrc:1 b"}},
		"cannot be read":     {map[string]string{".npmrc/x": "", workspaceName: ""}, []string{".npmrc:0"}},
		"registry in a file": {map[string]string{workspaceName: "include: {./r.txt: '*'}", "r.txt": "registry: a"}, []string{workspaceName + ":0"}},
	} {
		if got := shownRefs(configRegistries(mapFS(tt.files), "apps/web")); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func FuzzIncludedRules(f *testing.F) {
	for _, s := range [][2]string{
		{"include: {./x.yaml: [overrides]}", "overrides: {a: 'npm:b@1'}"},
		{"catalog: {a: 1}\ninclude: {./x.yaml: '*'}", "catalogs: {default: {a: 1}, c: {}}"},
		{"include: &a {./x.yaml: *a}", "include: {./x.yaml: '*'}"},
		{"include: {<<: {./x.yaml: '*'}, ../y.yaml: [], z: [overrides]}", "- a"},
	} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, root, x []byte) {
		fsys := &countingFS{FS: fstest.MapFS{workspaceName: {Data: root}, "x.yaml": {Data: x}}}
		rules := &npm.Replacements{}
		known := addWorkspaceRules(fsys, workspaceName, rules)
		if again := addWorkspaceRules(fsys, workspaceName, &npm.Replacements{}); again != known {
			t.Fatalf("known %v, then %v", known, again)
		}
		if fsys.opened > 2*(maxIncludes+1) {
			t.Fatalf("%d files opened", fsys.opened)
		}
	})
}
