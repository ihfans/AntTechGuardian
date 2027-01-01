// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// versions returns the packages of a graph as "name@version", with a "?" for
// those that are unresolved.
func versions(g *domain.DependencyGraph) map[string]string {
	out := map[string]string{}
	for _, k := range g.Keys() {
		p, _ := g.Package(k)
		id := p.Name + "@" + p.Version
		if p.Unresolved {
			id += "?"
		}
		out[id] = string(p.Scope)
	}
	return out
}

func TestManifestPins(t *testing.T) {
	g := mustParse(t, files("package.json", `{
  "dependencies": {
    "exact": "3.0.5", "spaces": " 1.0.0 ", "equals": "=1.2.3", "v": "v1.2.3", "pre": "1.0.0-rc.1",
    "range": "^3.0.5", "partial": "3.0", "either": "1.0.0 || 1.0.1", "hyphen": "1.0.0 - 1.0.0", "tag": "latest", "any": "",
    "mm": "npm:minimatch@3.0.5", "mr": "npm:@s/range@^1", "bare": "npm:real", "berry": "npm:2.0.0", "berryrange": "npm:^2.0.0",
    "git": "git+https://example.com/r.git#v1.0.0", "short": "owner/repo#1.0.0", "github": "github:owner/repo",
    "url": "https://example.com/a-1.0.0.tgz", "tgz": "file:a-1.0.0.tgz", "dir": "file:../dir", "ws": "workspace:1.0.0",
    "catalog": "catalog:"
  },
  "devDependencies": {"dev": "1.0.0", "exact": "3.0.5"},
  "peerDependencies": {"peer": "1.0.0", "dev": ">=1"},
  "optionalDependencies": {"opt": "1.0.0"}
}`), "package.json")
	want := map[string]string{
		"exact@3.0.5": "prod", "spaces@1.0.0": "prod", "equals@1.2.3": "prod", "v@1.2.3": "prod", "pre@1.0.0-rc.1": "prod",
		"range@^3.0.5?": "prod", "partial@3.0?": "prod", "either@1.0.0 || 1.0.1?": "prod", "hyphen@1.0.0 - 1.0.0?": "prod",
		"tag@latest?": "prod", "any@*?": "prod",
		"minimatch@3.0.5": "prod", "@s/range@^1?": "prod", "real@*?": "prod", "berry@2.0.0": "prod", "berryrange@^2.0.0?": "prod",
		"git@git+https://example.com/r.git#v1.0.0?": "prod", "short@owner/repo#1.0.0?": "prod", "github@github:owner/repo?": "prod",
		"url@https://example.com/a-1.0.0.tgz?": "prod", "tgz@file:a-1.0.0.tgz?": "prod", "catalog@catalog:?": "prod",
		"dev@1.0.0": "dev", "dev@>=1?": "peer", "peer@1.0.0": "peer", "opt@1.0.0": "optional",
	}
	if d := cmp.Diff(want, versions(g)); d != "" {
		t.Errorf("packages (-want +got):\n%s", d)
	}
}

// TestManifestPinsReplaced checks that a version which something else in the
// project can replace is not taken as installed.
func TestManifestPinsReplaced(t *testing.T) {
	const deps = `"dependencies": {"minimatch": "3.0.5", "mm": "npm:lodash@4.17.20"}`
	for name, tc := range map[string]struct {
		fields    string
		minimatch bool // whether the version is known
		lodash    bool
	}{
		"none":               {``, true, true},
		"npm override":       {`"overrides": {"minimatch": "3.1.2"}`, false, true},
		"npm same":           {`"overrides": {"minimatch": "3.0.5"}`, true, true},
		"npm reference":      {`"overrides": {"minimatch": "$minimatch"}`, true, true},
		"npm other ref":      {`"overrides": {"minimatch": "$mm"}`, false, true},
		"npm range selector": {`"overrides": {"minimatch@^3": "3.1.2"}`, false, true},
		"npm nested self":    {`"overrides": {"minimatch": {".": "3.1.2"}}`, false, true},
		"npm nested child":   {`"overrides": {"minimatch": {"brace-expansion": "1.1.12"}}`, true, true},
		"npm of a parent":    {`"overrides": {"glob": {"minimatch": "3.1.2"}}`, true, true},
		"npm bad value":      {`"overrides": {"x": 1}`, false, false},
		"pnpm override":      {`"pnpm": {"overrides": {"minimatch": "3.1.2"}}`, false, true},
		"pnpm comparator":    {`"pnpm": {"overrides": {"minimatch@>=3 <3.1.2": "3.1.2"}}`, false, true},
		"pnpm of a parent":   {`"pnpm": {"overrides": {"glob@7>minimatch": "3.1.2", "glob>minimatch": "3.1.2"}}`, true, true},
		"pnpm removes":       {`"pnpm": {"overrides": {"minimatch": "-"}}`, false, true},
		"yarn":               {`"resolutions": {"minimatch": "3.1.2"}`, false, true},
		"yarn everywhere":    {`"resolutions": {"**/minimatch": "3.1.2"}`, false, true},
		"yarn descriptor":    {`"resolutions": {"minimatch@npm:3.0.5": "3.1.2"}`, false, true},
		"yarn of a parent":   {`"resolutions": {"glob/minimatch": "3.1.2", "@s/p/minimatch": "3.1.2"}`, true, true},
		"yarn patch":         {`"resolutions": {"minimatch": "patch:minimatch@3.0.5#x.patch"}`, false, true},
		"alias by name":      {`"resolutions": {"mm": "4.17.20"}`, true, false},
		"alias by package":   {`"resolutions": {"lodash": "4.17.21"}`, true, false},
		"alias same":         {`"resolutions": {"lodash": "4.17.20"}`, true, true},
		"other package":      {`"resolutions": {"glob": "7.2.3"}`, true, true},
		"malformed":          {`"resolutions": {"minimatch": {"a": "b"}}`, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			fields := deps
			if tc.fields != "" {
				fields += ", " + tc.fields
			}
			g := mustParse(t, files("package.json", "{"+fields+"}"), "package.json")
			for key, known := range map[string]bool{"pkg:npm/minimatch@3.0.5": tc.minimatch, "pkg:npm/lodash@4.17.20": tc.lodash} {
				p, ok := g.Package(key)
				if !ok {
					t.Errorf("%s is missing: %v", key, g.Keys())
				} else if p.Unresolved == known {
					t.Errorf("%s: unresolved = %v", key, p.Unresolved)
				}
			}
		})
	}
}

func TestManifestPinsInWorkspace(t *testing.T) {
	fsys := files(
		"package.json", `{"workspaces": ["packages/*"], "resolutions": {"minimatch": "3.1.2", "same": "$same"}, "dependencies": {"same": "2.0.0"}}`,
		".npmrc", "registry=https://root.example/\n",
		"packages/a/package.json", `{"name": "a", "dependencies": {"b": "1.0.0", "minimatch": "3.0.5", "lodash": "4.17.20", "same": "1.0.0"}}`,
		"packages/a/.npmrc", "@s:registry=https://member.example/\n",
		"packages/b/package.json", `{"name": "b", "version": "1.0.0"}`,
		"examples/x/package.json", `{"dependencies": {"b": "1.0.0", "minimatch": "3.0.5"}}`,
		"pnpm/package.json", `{"dependencies": {"b": "1.0.0", "minimatch": "3.0.5"}}`,
		"pnpm/pnpm-workspace.yaml", "packages: ['libs/**', '!libs/skip']\noverrides:\n  minimatch: 3.1.2\n",
		"pnpm/libs/c/package.json", `{"name": "b", "dependencies": {"minimatch": "3.0.5", "lodash": "4.17.20"}}`,
		"pnpm/libs/skip/package.json", `{"dependencies": {"minimatch": "3.0.5"}}`,
		"broken/package.json", `{"dependencies": {"minimatch": "3.0.5"}}`,
		"broken/pnpm-workspace.yaml", "overrides: [",
		"escape/package.json", `{"workspaces": ["../x"], "dependencies": {"minimatch": "3.0.5"}}`,
	)
	for file, want := range map[string]map[string]string{
		"packages/a/package.json":     {"b@1.0.0?": "prod", "minimatch@3.0.5?": "prod", "lodash@4.17.20": "prod", "same@1.0.0?": "prod"},
		"examples/x/package.json":     {"b@1.0.0": "prod", "minimatch@3.0.5": "prod"},
		"pnpm/package.json":           {"b@1.0.0?": "prod", "minimatch@3.0.5?": "prod"},
		"pnpm/libs/c/package.json":    {"minimatch@3.0.5?": "prod", "lodash@4.17.20": "prod"},
		"pnpm/libs/skip/package.json": {"minimatch@3.0.5": "prod"},
		"broken/package.json":         {"minimatch@3.0.5?": "prod"},
		"escape/package.json":         {"minimatch@3.0.5?": "prod"},
	} {
		if d := cmp.Diff(want, versions(mustParse(t, fsys, file))); d != "" {
			t.Errorf("%s (-want +got):\n%s", file, d)
		}
	}

	// The registries of the project apply to its exact versions.
	res, err := Adapter{}.Parse(context.Background(), fsys, "packages/a/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, r := range res.Registries {
		urls = append(urls, r.Location.Path+" "+r.Scope+" "+r.URL)
	}
	if d := cmp.Diff([]string{"packages/a/.npmrc @s https://member.example/", ".npmrc  https://root.example/"}, urls); d != "" {
		t.Errorf("registries (-want +got):\n%s", d)
	}
}

// TestManifestPinsDeferToLockfile checks that a version is not read twice.
func TestManifestPinsDeferToLockfile(t *testing.T) {
	const manifest = `{"dependencies": {"a": "1.0.0"}}`
	for _, lock := range lockfileNames {
		if g := mustParse(t, files("package.json", manifest, lock, "x"), "package.json"); g.Len() != 0 {
			t.Errorf("%s: %v", lock, g.Keys())
		}
	}
	fsys := files("package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["m"]}, "m": {"dependencies": {"a": "1.0.0"}}, "node_modules/m": {"resolved": "m", "link": true}, "node_modules/a": {"version": "1.0.0"}}}`,
		"m/package.json", manifest)
	if g := mustParse(t, fsys, "m/package.json"); g.Len() != 0 {
		t.Errorf("member: %v", g.Keys())
	}
}

func FuzzPins(f *testing.F) {
	f.Add([]byte(`{"workspaces": ["m"], "overrides": {"a": {".": "1.0.0"}}, "resolutions": {"**/a": "$a"}, "dependencies": {"a": "1.0.0"}}`), []byte("packages: [m]\noverrides: {'a@>1': '2'}\n"))
	f.Fuzz(func(t *testing.T, manifest, workspace []byte) {
		fsys := fstest.MapFS{
			manifestName:        {Data: manifest},
			pnpmWorkspaceName:   {Data: workspace},
			"m/" + manifestName: {Data: []byte(`{"name": "m", "dependencies": {"a": "1.0.0", "b": "^1"}}`)},
		}
		for _, p := range []string{manifestName, "m/" + manifestName} {
			res, err := Adapter{}.Parse(context.Background(), fsys, p)
			if err != nil {
				continue
			}
			checkGraph(t, res.Graph)
			for _, k := range res.Graph.Keys() {
				if p, _ := res.Graph.Package(k); !p.Unresolved && !exactVersion(p.Version) {
					t.Fatalf("%s is taken as installed", k)
				}
			}
		}
	})
}
