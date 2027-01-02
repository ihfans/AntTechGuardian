// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpmworkspace

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
)

func mapFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return fsys
}

type (
	specs    = map[string]string
	catalogs = map[string]map[string]string
)

// The cases that pnpm refuses were checked with pnpm 12.25.1.
func TestRead(t *testing.T) {
	refused := Settings{Unknown: true, PackagesUnknown: true}
	for name, tt := range map[string]struct {
		root, a, b string // the file and w/c/a.yaml, w/c/b.yaml
		want       Settings
	}{
		"empty":                  {"", "", "", Settings{}},
		"flat":                   {"packages: [a]\noverrides: {x: 1.0.0}\ncatalog: {y: 2}\ncatalogs: {z: {y: 1.0}}", "", "", Settings{Packages: []string{"a"}, Overrides: specs{"x": "1.0.0"}, Catalogs: catalogs{"default": {"y": "2"}, "z": {"y": "1.0"}}}},
		"rules":                  {"overrides: {rules: {x: 1.0.0}}", "", "", Settings{Overrides: specs{"x": "1.0.0"}}},
		"rules and option":       {"overrides: {unused: ignore, rules: {x: 1.0.0}}", "", "", Settings{Overrides: specs{"x": "1.0.0"}}},
		"no rules":               {"overrides: {rules: {}}", "", "", Settings{Overrides: specs{}}},
		"rules next to others":   {"overrides: {x: 1.0.0, rules: {y: 1.0.0}}", "", "", refused},
		"packages rules, unused": {"overrides: {rules: 1.0.0, unused: 2.0.0}", "", "", Settings{Overrides: specs{"rules": "1.0.0", "unused": "2.0.0"}}},
		"rules of an anchor":     {"x: &x {y: 1.0.0}\noverrides: {rules: *x}", "", "", Settings{Overrides: specs{"y": "1.0.0"}}},
		"merged rules":           {"x: &x {rules: {y: 1.0.0}}\noverrides: {<<: *x}", "", "", Settings{Overrides: specs{"y": "1.0.0"}}},
		"entries":                {"catalog: {mode: strict, defaultSaveTarget: x, unused: prune, entries: {y: 1.0.0}}", "", "", Settings{Catalogs: catalogs{"default": {"y": "1.0.0"}}}},
		"entries next to others": {"catalog: {x: 1.0.0, entries: {y: 1.0.0}}", "", "", refused},
		"entries below catalogs": {"catalogs: {x: {entries: {y: 1.0.0}}}", "", "", refused},
		"default catalog twice":  {"catalog: {x: 1.0.0}\ncatalogs: {default: {y: 1.0.0}}", "", "", Settings{Catalogs: catalogs{"default": {"x": "1.0.0"}}, Unknown: true}},
		"packages text":          {"packages: a\noverrides: {x: 1.0.0}", "", "", Settings{Overrides: specs{"x": "1.0.0"}, PackagesUnknown: true}},
		"hooks":                  {"pnpmfile: a.cjs", "", "", Settings{Hooks: true}},

		"included rules":      {"include: {./c/a.yaml: [overrides]}", "overrides: {rules: {x: 1.0.0}}", "", Settings{Overrides: specs{"x": "1.0.0"}}},
		"included entries":    {"include: {./c/a.yaml: [catalog]}", "catalog: {entries: {x: 1.0.0}}", "", Settings{Catalogs: catalogs{"default": {"x": "1.0.0"}}}},
		"included packages":   {"include: {./c/a.yaml: [packages]}", "packages: [../apps/*, lib, './x/', '!../apps/no', '!y', ../../w/z, ../../v]", "", Settings{Packages: []string{"apps/*", "c/lib", "c/x", "!apps/no", "!c/y", "z", "../v"}}},
		"two files":           {"include: {./c/a.yaml: [packages], ./c/b.yaml: '*'}", "packages: [..]", "overrides: {x: 1.0.0}", Settings{Packages: []string{"."}, Overrides: specs{"x": "1.0.0"}}},
		"missing":             {"overrides: {x: 1.0.0}\ninclude: {./none.yaml: [catalog]}", "", "", Settings{Overrides: specs{"x": "1.0.0"}, Unknown: true, PackagesUnknown: true}},
		"packages not listed": {"include: {./c/a.yaml: [overrides]}", "packages: [x]", "", Settings{PackagesUnknown: true}},

		"reserved, in the root":    {"overrides: {x: 1.0.0}\ninclude: {./c/a.yaml: [overrides]}", "", "", Settings{Overrides: specs{"x": "1.0.0"}, Unknown: true, PackagesUnknown: true}},
		"reserved, in a file":      {"include: {./c/a.yaml: [overrides], ./c/b.yaml: '*'}", "", "overrides: {x: 1.0.0}", Settings{Unknown: true}},
		"all catalogs reserved":    {"catalog: {x: 1.0.0}\ninclude: {./c/a.yaml: [catalogs]}", "", "", Settings{Catalogs: catalogs{"default": {"x": "1.0.0"}}, Unknown: true, PackagesUnknown: true}},
		"no catalogs and all":      {"catalogs: {}\ninclude: {./c/a.yaml: [catalogs]}", "catalogs: {x: {y: 1.0.0}}", "", Settings{Catalogs: catalogs{"x": {"y": "1.0.0"}}}},
		"all catalogs and one":     {"include: {./c/a.yaml: [catalogs], ./c/b.yaml: [catalogs.x]}", "", "", refused},
		"a catalog for each":       {"include: {./c/a.yaml: [catalogs.x], ./c/b.yaml: [catalog]}", "catalogs: {x: {y: 1.0.0}}", "catalog: {y: 2.0.0}", Settings{Catalogs: catalogs{"x": {"y": "1.0.0"}, "default": {"y": "2.0.0"}}}},
		"declared package":         {"configDependencies: {p: 1.0.0}\ninclude: {p: [trustPolicy]}", "", "", Settings{Hooks: true}},
		"declared in another file": {"include: {p: [trustPolicy], ./c/a.yaml: '*'}", "configDependencies: {p: 1.0.0}", "", Settings{Hooks: true}},
		"package with overrides":   {"configDependencies: {p: 1.0.0}\ninclude: {p: [overrides]}", "", "", Settings{Hooks: true, Unknown: true, PackagesUnknown: true}},
		"package with everything":  {"configDependencies: {p: 1.0.0}\ninclude: {p: '*'}", "", "", Settings{Hooks: true, Unknown: true, PackagesUnknown: true}},
		"undeclared package":       {"include: {p: [trustPolicy]}", "", "", refused},
	} {
		fsys := mapFS(map[string]string{"w/" + Name: tt.root, "w/c/a.yaml": tt.a, "w/c/b.yaml": tt.b})
		if d := cmp.Diff(tt.want, Read(fsys, "w/"+Name)); d != "" {
			t.Errorf("%s (-want +got):\n%s", name, d)
		}
	}
	if d := cmp.Diff(refused, Read(mapFS(nil), Name)); d != "" {
		t.Errorf("no file (-want +got):\n%s", d)
	}
	// In the root of the scan nothing tells the name of the directory.
	fsys := mapFS(map[string]string{Name: "include: {./c/a.yaml: '*'}", "c/a.yaml": "packages: [../a, b, ../../c]"})
	if got := Read(fsys, Name).Packages; !slices.Equal(got, []string{"a", "c/b", "../c"}) {
		t.Errorf("packages %q", got)
	}
}

// TestReadHostile: files at the size limit are read in a time that does not
// depend on what is in them.
func TestReadHostile(t *testing.T) {
	names := func(format string) string {
		var b strings.Builder
		for i := 0; b.Len() < MaxSize-100; i++ {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	merges := ""
	for i := 1; i <= 60; i++ {
		merges += fmt.Sprintf("a%d: &a%d {<<: [*a%d, *a%d]}\n", i, i, i-1, i-1)
	}
	start := time.Now()
	for name, files := range map[string]map[string]string{
		"catalogs":  {Name: "include: {./a.yaml: [catalogs]}", "a.yaml": "catalogs:\n" + names("  a%d: {}\n")},
		"overrides": {Name: "overrides:\n" + names("  a%d: 1\n")},
		"settings":  {Name: names("a%d: 1\n")},
		"anchors":   {Name: "x: &x {" + names("a%d: 1, ")[:MaxSize/2] + "}\ncatalogs:\n" + names("  a%d: *x\n")[:MaxSize/3]},
		"merges":    {Name: "a0: &a0 {x: 1}\n" + merges + "overrides: *a60\n"},
		"selectors": {Name: "include: {./a.yaml: [" + names("catalogs.a%d, ") + "]}", "a.yaml": "catalogs:\n" + names("  b%d: {}\n")},
	} {
		if s := Read(mapFS(files), Name); s.Unknown != slices.Contains([]string{"selectors", "anchors", "merges"}, name) {
			t.Errorf("%s: unknown %v", name, s.Unknown)
		}
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %s", d)
	}
}

func FuzzRead(f *testing.F) {
	for _, s := range [][2]string{
		{"overrides: {unused: ignore, rules: {a: 1}}\ninclude: {./c/a.yaml: [catalog, packages]}", "catalog: {mode: x, entries: {a: 1}}\npackages: ['!../x/*']"},
		{"overrides: &a {rules: *a}", ""},
		{"include: &a {./c/a.yaml: *a}", "catalogs: {default: {a: 1}}"},
		{"x: &x {rules: {a: b}}\noverrides: {<<: *x}\ninclude: {p: [overrides], ./c/a.yaml: '*'}", "include: {}\npackages: [/a, '~', '', '!']"},
	} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, root, a []byte) {
		fsys := fstest.MapFS{"w/" + Name: {Data: root}, "w/c/a.yaml": {Data: a}}
		s := Read(fsys, "w/"+Name)
		if d := cmp.Diff(s, Read(fsys, "w/"+Name)); d != "" {
			t.Fatalf("two readings differ:\n%s", d)
		}
	})
}
