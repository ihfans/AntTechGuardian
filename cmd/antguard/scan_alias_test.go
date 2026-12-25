// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const aliasSRI = "sha512-Wvss5ivl8TMRZXXESstBA4uR5iXgEN/VC5/sOcuXdVLzcdkz4HWetIoRfG5gb5X+ij/G9rw9YoGn3QoQ8OCSpw=="

// aliasLock describes a lockfile in which the root project depends on "foo"
// and "parent", and "parent" on "bar". Each name can be mapped to another
// package. The specifiers are what the lockfile repeats from the manifests,
// which whoever changes the lockfile can change too.
type aliasLock struct {
	foo, fooSpec string // installed as "foo", and the specifier recorded for it
	bar, barSpec string
	member       bool // "foo" is a dependency of packages/m instead
}

var aliasLocks = map[string]func(aliasLock) (name, content string){
	"npm v3": func(l aliasLock) (string, string) {
		entry := func(as, real, extra string) string {
			return fmt.Sprintf(`"node_modules/%s": {"name": %q, "version": "1.0.0", "resolved": "https://registry.npmjs.org/%s/-/%s-1.0.0.tgz", "integrity": %q%s}`,
				as, real, real, real, aliasSRI, extra)
		}
		root, member := fmt.Sprintf(`"foo": %q, `, l.fooSpec), ""
		if l.member {
			member = fmt.Sprintf(`"node_modules/m": {"resolved": "packages/m", "link": true}, "packages/m": {"version": "1.0.0", "dependencies": {"foo": %q}}, `, l.fooSpec)
			root = ""
		}
		return "package-lock.json", fmt.Sprintf(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {%s"parent": "^1.0.0"}}, %s%s, %s, %s}}`,
			root, member, entry("foo", l.foo, ""), entry("bar", l.bar, ""), entry("parent", "parent", fmt.Sprintf(`, "dependencies": {"bar": %q}`, l.barSpec)))
	},
	"npm v1": func(l aliasLock) (string, string) {
		entry := func(as, real, extra string) string {
			version := "1.0.0"
			if as != real {
				version = "npm:" + real + "@1.0.0"
			}
			return fmt.Sprintf(`%q: {"version": %q, "resolved": "https://registry.npmjs.org/%s/-/%s-1.0.0.tgz", "integrity": %q%s}`,
				as, version, real, real, aliasSRI, extra)
		}
		return "package-lock.json", fmt.Sprintf(`{"lockfileVersion": 1, "dependencies": {%s, %s, %s}}`,
			entry("foo", l.foo, ""), entry("bar", l.bar, ""), entry("parent", "parent", fmt.Sprintf(`, "requires": {"bar": %q}`, l.barSpec)))
	},
	"pnpm 9.0": func(l aliasLock) (string, string) {
		return "pnpm-lock.yaml", pnpmAliasLock(l, "9.0", "", func(as, real string) string {
			if as != real {
				return real + "@1.0.0"
			}
			return "1.0.0"
		})
	},
	"pnpm 6.0": func(l aliasLock) (string, string) {
		return "pnpm-lock.yaml", pnpmAliasLock(l, "6.0", "/", func(as, real string) string {
			if as != real {
				return "/" + real + "@1.0.0"
			}
			return "1.0.0"
		})
	},
	"bun": func(l aliasLock) (string, string) {
		root, member := fmt.Sprintf(`"foo": %q, `, l.fooSpec), ""
		if l.member {
			root, member = "", fmt.Sprintf(`, "packages/m": {"name": "m", "dependencies": {"foo": %q}}`, l.fooSpec)
		}
		return "bun.lock", fmt.Sprintf(`{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {%s"parent": "^1.0.0"}}%s}, "packages": {
			"foo": ["%s@1.0.0", "", {}, %q], "bar": ["%s@1.0.0", "", {}, %q],
			"parent": ["parent@1.0.0", "", {"dependencies": {"bar": %q}}, %q]}}`,
			root, member, l.foo, aliasSRI, l.bar, aliasSRI, l.barSpec, aliasSRI)
	},
	"yarn 2": func(l aliasLock) (string, string) {
		npm := func(spec string) string {
			if strings.HasPrefix(spec, "npm:") {
				return spec
			}
			return "npm:" + spec
		}
		entry := func(as, spec, real, extra string) string {
			return fmt.Sprintf("\"%s@%s\":\n  version: 1.0.0\n  resolution: \"%s@npm:1.0.0\"\n%s  checksum: 10/abcd\n  languageName: node\n  linkType: hard\n\n", as, npm(spec), real, extra)
		}
		foo := fmt.Sprintf("    foo: %q\n", npm(l.fooSpec))
		workspace := func(name, dir, deps string) string {
			return fmt.Sprintf("\"%s@workspace:%s\":\n  version: 0.0.0-use.local\n  resolution: \"%s@workspace:%s\"\n  dependencies:\n%s  languageName: unknown\n  linkType: soft\n\n", name, dir, name, dir, deps)
		}
		out := "__metadata:\n  version: 8\n  cacheKey: 10\n\n"
		root := "    parent: \"npm:^1.0.0\"\n"
		if l.member {
			out += workspace("m", "packages/m", foo)
		} else {
			root = foo + root
		}
		return "yarn.lock", out + workspace("app", ".", root) + entry("foo", l.fooSpec, l.foo, "") + entry("bar", l.barSpec, l.bar, "") +
			entry("parent", "^1.0.0", "parent", fmt.Sprintf("  dependencies:\n    bar: %q\n", npm(l.barSpec)))
	},
}

func pnpmAliasLock(l aliasLock, version, prefix string, ref func(as, real string) string) string {
	dep := func(name, spec, real string) string {
		return fmt.Sprintf("      %s:\n        specifier: %s\n        version: %s\n", name, spec, ref(name, real))
	}
	root, member := dep("foo", l.fooSpec, l.foo), ""
	if l.member {
		root, member = "", "  packages/m:\n    dependencies:\n"+root
	}
	out := "lockfileVersion: '" + version + "'\nimporters:\n  .:\n    dependencies:\n" + root + dep("parent", "^1.0.0", "parent") + member + "packages:\n"
	names := slices.Compact(slices.Sorted(slices.Values([]string{l.foo, l.bar, "parent"})))
	for _, n := range names {
		out += fmt.Sprintf("  %s%s@1.0.0:\n    resolution: {integrity: %s}\n", prefix, n, aliasSRI)
		if n == "parent" && version != "9.0" {
			out += "    dependencies:\n      bar: " + ref("bar", l.bar) + "\n"
		}
	}
	if version == "9.0" {
		out += "snapshots:\n"
		for _, n := range names {
			if n == "parent" {
				out += "  parent@1.0.0:\n    dependencies:\n      bar: " + ref("bar", l.bar) + "\n"
			} else {
				out += "  " + n + "@1.0.0: {}\n"
			}
		}
	}
	return out
}

// aliasGaps counts the entries whose alias no manifest confirms.
func aliasGaps(rep scanReport) int {
	n := 0
	for _, g := range rep.Integrity.NotChecked {
		if g.Check == "identity" && g.Reason == "alias_not_confirmed" {
			n += g.Packages
		}
	}
	return n
}

// TestScanUndeclaredAlias changes only the lockfile, so that a name of the
// project stands for another package, and checks that aliases with a
// declaration stay free of findings.
func TestScanUndeclaredAlias(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	const plain = `{"name": "app", "workspaces": ["packages/*"], "dependencies": {"foo": "^1.0.0", "parent": "^1.0.0"}}`
	manifest := func(foo, more string) map[string]string {
		return map[string]string{"package.json": fmt.Sprintf(`{"name": "app", "dependencies": {"foo": %q, "parent": "^1.0.0"}%s}`, foo, more)}
	}
	range1 := aliasLock{foo: "foo", fooSpec: "^1.0.0", bar: "bar", barSpec: "^1.0.0"}
	with := func(change func(l *aliasLock)) aliasLock {
		l := range1
		change(&l)
		return l
	}
	swapped := with(func(l *aliasLock) { l.foo = "evil" })
	hidden := with(func(l *aliasLock) { l.foo, l.fooSpec = "evil", "npm:evil@^1.0.0" })
	transitive := with(func(l *aliasLock) { l.bar, l.barSpec = "evil", "npm:evil@^1.0.0" })
	contradiction := with(func(l *aliasLock) { l.bar = "evil" })
	finding := []string{"006 critical evil"}

	type want struct {
		findings []string
		gaps     int
	}
	for name, tc := range map[string]struct {
		lock  aliasLock
		files map[string]string
		want  want
		// other holds different expectations by package manager, only the
		// ones the case applies to when it is set.
		only  []string
		other map[string]want
	}{
		"no alias":                     {lock: range1, files: manifest("^1.0.0", "")},
		"swapped":                      {lock: swapped, files: manifest("^1.0.0", ""), want: want{finding, 0}},
		"swapped, tag":                 {lock: swapped, files: manifest("latest", ""), want: want{finding, 0}},
		"swapped, copies changed":      {lock: hidden, files: manifest("^1.0.0", ""), want: want{finding, 0}},
		"alias of another package":     {lock: hidden, files: manifest("npm:good@^1.0.0", ""), want: want{finding, 0}},
		"declared alias not installed": {lock: range1, files: manifest("npm:good@^1.0.0", ""), want: want{[]string{"006 critical foo"}, 0}},
		"declared alias":               {lock: hidden, files: manifest("npm:evil@^1.0.0", "")},
		"git declaration":              {lock: hidden, files: manifest("github:owner/foo", ""), want: want{nil, 1}},
		"no manifest":                  {lock: hidden, files: map[string]string{}, want: want{nil, 1}},
		"manifest without the name":    {lock: hidden, files: map[string]string{"package.json": `{"name": "app", "dependencies": {"parent": "^1.0.0"}}`}, want: want{nil, 1}},
		"unreadable manifest":          {lock: hidden, files: map[string]string{"package.json": `{"name": "app", "name": "app"}`}, only: []string{"npm v3", "pnpm 9.0", "pnpm 6.0", "bun"}, want: want{nil, 1}},
		"transitive alias":             {lock: transitive, files: manifest("^1.0.0", ""), want: want{nil, 1}},
		"transitive contradiction": {lock: contradiction, files: manifest("^1.0.0", ""), want: want{finding, 0},
			// pnpm does not record what the package asks for.
			other: map[string]want{"pnpm 9.0": {nil, 1}, "pnpm 6.0": {nil, 1}}},
		"overrides": {lock: with(func(l *aliasLock) {
			l.foo, l.fooSpec, l.bar, l.barSpec = "evil", "npm:evil@^1.0.0", "evil", "npm:evil@^1.0.0"
		}),
			files: manifest("npm:evil@^1.0.0", `, "overrides": {"bar": "npm:evil@^1.0.0"}`), only: []string{"npm v3", "npm v1", "bun"}},
		"nested overrides": {lock: contradiction, files: manifest("^1.0.0", `, "overrides": {"parent": {".": "1.0.0", "bar@^1": "npm:evil@^1.0.0"}}`), only: []string{"npm v3", "npm v1"}},
		"override by reference": {lock: with(func(l *aliasLock) { l.foo, l.fooSpec, l.bar = "evil", "npm:evil@^1.0.0", "evil" }),
			files: manifest("npm:evil@^1.0.0", `, "overrides": {"bar": "$foo"}`), only: []string{"npm v3", "bun"}},
		"override of another package": {lock: contradiction, files: manifest("^1.0.0", `, "overrides": {"bar": "npm:good@^1.0.0"}`), only: []string{"npm v3", "bun"}, want: want{finding, 0}},
		"resolutions": {lock: hidden, files: manifest("^1.0.0", `, "resolutions": {"foo": "npm:evil@^1.0.0"}`),
			only: []string{"yarn 2", "bun", "pnpm 9.0"}},
		"pnpm overrides":           {lock: transitive, files: manifest("^1.0.0", `, "pnpm": {"overrides": {"parent@>1>bar@^1": "npm:evil@^1.0.0"}}`), only: []string{"pnpm 9.0", "pnpm 6.0"}},
		"pnpm workspace overrides": {lock: hidden, files: withFile(manifest("^1.0.0", ""), "pnpm-workspace.yaml", "overrides:\n  foo: npm:evil@^1.0.0\n"), only: []string{"pnpm 9.0"}},
		"pnpm catalog":             {lock: hidden, files: withFile(manifest("catalog:", ""), "pnpm-workspace.yaml", "catalog:\n  foo: npm:evil@^1.0.0\n"), only: []string{"pnpm 9.0"}},
		"pnpm named catalog":       {lock: hidden, files: withFile(manifest("catalog:x", ""), "pnpm-workspace.yaml", "catalogs:\n  x:\n    foo: npm:evil@^1.0.0\n"), only: []string{"pnpm 9.0"}},
		"pnpm catalog, swapped":    {lock: hidden, files: withFile(manifest("catalog:", ""), "pnpm-workspace.yaml", "catalog:\n  foo: ^1.0.0\n"), only: []string{"pnpm 9.0"}, want: want{finding, 0}},
		"pnpm catalog missing":     {lock: hidden, files: manifest("catalog:", ""), only: []string{"pnpm 9.0"}, want: want{nil, 1}},
		"pnpmfile":                 {lock: hidden, files: withFile(manifest("^1.0.0", ""), ".pnpmfile.cjs", ""), only: []string{"pnpm 9.0"}, want: want{nil, 1}},
		"bun catalog":              {lock: hidden, files: manifest("catalog:", `, "workspaces": {"packages": [], "catalog": {"foo": "npm:evil@^1.0.0"}}`), only: []string{"bun"}},
		"bun catalog, swapped":     {lock: hidden, files: manifest("catalog:", `, "catalog": {"foo": "^1.0.0"}`), only: []string{"bun"}, want: want{finding, 0}},
		"yarn catalog":             {lock: hidden, files: withFile(manifest("catalog:", ""), ".yarnrc.yml", "catalog:\n  foo: npm:evil@^1.0.0\n"), only: []string{"yarn 2"}},
		"yarn range with protocol": {lock: swapped, files: manifest("npm:^1.0.0", ""), only: []string{"yarn 2"}, want: want{finding, 0}},
		"jsr":                      {lock: hidden, files: manifest("jsr:@std/path@^1.0.0", ""), only: []string{"pnpm 9.0"}, want: want{finding, 0}},
		"member swapped": {lock: with(func(l *aliasLock) { l.foo, l.fooSpec, l.member = "evil", "npm:evil@^1.0.0", true }),
			files: map[string]string{"package.json": `{"name": "app", "workspaces": ["packages/*"], "dependencies": {"parent": "^1.0.0"}}`, "packages/m/package.json": `{"name": "m", "dependencies": {"foo": "^1.0.0"}}`},
			only:  []string{"npm v3", "pnpm 9.0", "bun", "yarn 2"}, want: want{finding, 0}},
		"member alias": {lock: with(func(l *aliasLock) { l.foo, l.fooSpec, l.member = "evil", "npm:evil@^1.0.0", true }),
			files: map[string]string{"package.json": `{"name": "app", "workspaces": ["packages/*"], "dependencies": {"parent": "^1.0.0"}}`, "packages/m/package.json": `{"name": "m", "dependencies": {"foo": "npm:evil@^1.0.0"}}`},
			only:  []string{"npm v3", "pnpm 9.0", "bun", "yarn 2"}},
		"npm member shares the alias of the root": {lock: hidden, files: map[string]string{
			"package.json": strings.Replace(plain, `"foo": "^1.0.0"`, `"foo": "npm:evil@^1.0.0"`, 1), "packages/m/package.json": `{"name": "m", "dependencies": {"foo": "^1.0.0"}}`}, only: []string{"npm v3"}},
	} {
		for _, pm := range slices.Sorted(maps.Keys(aliasLocks)) {
			if tc.only != nil && !slices.Contains(tc.only, pm) {
				continue
			}
			t.Run(name+"/"+pm, func(t *testing.T) {
				want := tc.want
				if o, ok := tc.other[pm]; ok {
					want = o
				}
				files := maps.Clone(tc.files)
				lockName, lock := aliasLocks[pm](tc.lock)
				files[lockName] = lock
				r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
				if r.stdout == "" {
					t.Fatalf("no report: %s", r.stderr)
				}
				rep := decodeScan(t, r)
				if rep.Summary.ParseErrors != 0 && name != "unreadable manifest" {
					t.Fatalf("parse errors: %s\n%s", r.stderr, lock)
				}
				if got := integritySummary(rep); !slices.Equal(got, want.findings) {
					t.Errorf("findings %v, want %v", got, want.findings)
				}
				if got := aliasGaps(rep); got != want.gaps {
					t.Errorf("%d aliases not confirmed, want %d", got, want.gaps)
				}
			})
		}
	}
}

func withFile(files map[string]string, name, content string) map[string]string {
	files[name] = content
	return files
}
