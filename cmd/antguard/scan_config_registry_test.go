// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// settingsProjects are projects of the package managers, each with a package
// whose source the lockfile states as the public registry where it can.
var settingsProjects = map[string]map[string]string{
	"npm": {
		"package-lock.json": `{"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"dependencies": {"@corp/tool": "1.0.0"}}, "node_modules/@corp/tool": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@corp/tool/-/tool-1.0.0.tgz", "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}`,
	},
	"bun": {
		"bun.lock": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"@corp/tool": "1.0.0"}}}, "packages": {"@corp/tool": ["@corp/tool@1.0.0", "https://registry.npmjs.org/@corp/tool/-/tool-1.0.0.tgz", {}, "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="]}}`,
	},
	"yarn 1": {
		"yarn.lock": "# yarn lockfile v1\n\n\n\"@corp/tool@1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/@corp/tool/-/tool-1.0.0.tgz#574c8138ce1d2b5861f0b44579dbadd60c6615b2\"\n  integrity sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n",
	},
	"yarn 2": {
		"yarn.lock": "__metadata:\n  version: 8\n\n\"@corp/tool@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"@corp/tool@npm:1.0.0\"\n  checksum: 10c0/00\n  languageName: node\n  linkType: hard\n",
	},
	"pnpm": {
		"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      '@corp/tool':\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  '@corp/tool@1.0.0':\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==, tarball: https://registry.npmjs.org/@corp/tool/-/tool-1.0.0.tgz}\n\nsnapshots:\n\n  '@corp/tool@1.0.0': {}\n",
	},
}

// TestScanSettingsOfOnePackageManager: a settings file counts for the package
// manager that reads it and for no other one.
func TestScanSettingsOfOnePackageManager(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	for _, tt := range []struct {
		file, content, manager string
	}{
		{"bunfig.toml", "[install]\nregistry = \"https://npm.example.invalid/\"\n", "bun"},
		{".yarnrc", "registry \"https://npm.example.invalid/\"\n", "yarn 1"},
		{"pnpm-workspace.yaml", "registry: https://npm.example.invalid/\n", "pnpm"},
	} {
		for manager, project := range settingsProjects {
			files := maps.Clone(project)
			files["package.json"] = `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0"}}`
			files[tt.file] = tt.content
			scan := func(config string) []string {
				files[".antguard.yaml"] = config
				r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
				return integritySummary(decodeScan(t, r))
			}
			var want []string
			if manager == tt.manager {
				want = []string{"005 medium https://npm.example.invalid"}
			}
			if got := scan(""); !slices.Equal(got, want) {
				t.Errorf("%s with %s: %q, want %q", manager, tt.file, got, want)
			}
			if got := scan("registries: {npm: ['https://npm.example.invalid/', 'https://registry.npmjs.org/']}\n"); got != nil {
				t.Errorf("%s with %s, configured: %q", manager, tt.file, got)
			}
		}
	}
}

// TestScanSettingsGrantNothing: the files never make a registry trusted or an
// internal name safe, and a mirror has to be declared for antguard.
func TestScanSettingsGrantNothing(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	for manager, settings := range map[string][2]string{
		"bun":    {"bunfig.toml", "[install.scopes]\ncorp = \"https://npm.example.invalid/\"\n"},
		"yarn 1": {".yarnrc", "\"@corp:registry\" \"https://npm.example.invalid/\"\n"},
		"pnpm":   {"pnpm-workspace.yaml", "registries:\n  https://npm.example.invalid/:\n    scopes: ['@corp']\n"},
	} {
		files := maps.Clone(settingsProjects[manager])
		files["package.json"] = `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0"}}`
		files[settings[0]] = settings[1]
		files[".antguard.yaml"] = "internal_packages: {npm: ['@corp']}\n"
		r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if !strings.Contains(r.stdout, `"rule_id": "AG-DEPCONF-001"`) || len(rep.Mirrors) != 0 || r.code != domain.ExitPolicyFail {
			t.Errorf("%s: an internal name from the public registry passes: exit %d", manager, r.code)
		}
		// The package itself is from the registry of the file.
		for name, text := range files {
			if name != settings[0] {
				files[name] = strings.ReplaceAll(text, "registry.npmjs.org", "npm.example.invalid")
			}
		}
		r = scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
		if got := integritySummary(decodeScan(t, r)); r.code != domain.ExitPolicyFail || !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "001 high") }) {
			t.Errorf("%s: a package from the registry of %s passes: exit %d, %q", manager, settings[0], r.code, got)
		}
	}
}

// TestRegistryLookupHonoursSettings: a scope that a settings file sends to
// another registry is not asked for at the public one.
func TestRegistryLookupHonoursSettings(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, lookupTimes())
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	for manager, settings := range map[string][2]string{
		"bun":    {"bunfig.toml", "[install.scopes]\ncorp = \"https://npm.example.invalid/\"\n"},
		"yarn 1": {".yarnrc", "\"@corp:registry\" \"https://npm.example.invalid/\"\n"},
		"pnpm":   {"pnpm-workspace.yaml", "registries: {'@corp': 'https://npm.example.invalid/'}\n"},
	} {
		for _, with := range []bool{false, true} {
			files := maps.Clone(settingsProjects[manager])
			files["package.json"] = `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0"}}`
			if with {
				files[settings[0]] = settings[1]
			}
			scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--registry-lookup")
			if asked := f.asked(); (len(asked) == 0) != with {
				t.Errorf("%s, with settings %v: the registry was told %v", manager, with, asked)
			}
		}
	}
}

// TestRegistryLookupWithoutLockfile: a package.json without a lockfile does not
// tell the package manager, so the settings files of all of them keep a name
// from the public registry.
func TestRegistryLookupWithoutLockfile(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, nil) // it knows no package, so no answer is kept
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	const (
		manifest = `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0", "plain": "1.0.0"}}`
		url      = "https://user:hidden-secret@npm.example.invalid/"
	)
	for _, tt := range []struct {
		file, scoped, all string
	}{
		{".npmrc", "@corp:registry=" + url + "\n", "registry=" + url + "\n"},
		{"bunfig.toml", "[install.scopes]\ncorp = \"" + url + "\"\n", "[install]\nregistry = \"" + url + "\"\n"},
		{".yarnrc", "\"@corp:registry\" \"" + url + "\"\n", "registry \"" + url + "\"\n"},
		{".yarnrc.yml", "npmScopes:\n  corp:\n    npmRegistryServer: " + url + "\n", "npmRegistryServer: " + url + "\n"},
		{"pnpm-workspace.yaml", "packages: ['apps/*']\nregistries: {'@corp': '" + url + "'}\n", "packages: ['apps/*']\nregistry: " + url + "\n"},
	} {
		// In the directory of the package.json, and in the root of a workspace.
		for _, dir := range []string{"", "apps/web/"} {
			for content, want := range map[string][]string{"": {"@corp/tool", "plain"}, tt.scoped: {"plain"}, tt.all: nil} {
				files := map[string]string{
					"package.json":   `{"private": true, "workspaces": ["apps/*"]}`,
					".antguard.yaml": "registries: {npm: ['https://registry.npmjs.org/']}\n",
				}
				files[dir+"package.json"] = manifest
				if content != "" {
					files[tt.file] = content
				}
				r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--registry-lookup", "--output", "json")
				if asked := f.asked(); !slices.Equal(asked, want) {
					t.Errorf("%s in %q, content %q: the registry was told %q, want %q", tt.file, dir, content, asked, want)
				}
				if strings.Contains(r.stdout+r.stderr, "hidden-secret") {
					t.Errorf("%s: the report has a credential", tt.file)
				}
				var reported []string
				if content != "" {
					reported = []string{"005 high https://npm.example.invalid"}
				}
				if got := integritySummary(decodeScan(t, r)); !slices.Equal(got, reported) {
					t.Errorf("%s in %q, content %q: findings %q, want %q", tt.file, dir, content, got, reported)
				}
			}
		}
	}
}

// TestRegistryLookupHonoursParentSettings: Yarn also reads the settings files of
// parent directories that are not the root of a workspace. A name that one of
// them sends elsewhere is not asked for at the public registry, with a lockfile
// and without one.
func TestRegistryLookupHonoursParentSettings(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, nil) // it knows no package, so no answer is kept
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	const url = "https://user:hidden-secret@npm.example.invalid/"
	all := []string{"@corp/tool"}
	for _, tt := range []struct {
		file, scoped, other, manager string
	}{
		{".npmrc", "@corp:registry=" + url + "\n", "@else:registry=" + url + "\n", "yarn 1"},
		{".yarnrc", "\"@corp:registry\" \"" + url + "\"\n", "\"@else:registry\" \"" + url + "\"\n", "yarn 1"},
		{".yarnrc.yml", "npmScopes:\n  corp:\n    npmRegistryServer: " + url + "\n", "npmScopes:\n  else:\n    npmRegistryServer: " + url + "\n", "yarn 2"},
	} {
		for _, manager := range []string{"", "yarn 1", "yarn 2", "npm"} {
			// Without a lockfile the files of every package manager count.
			reads := manager == "" || manager == tt.manager
			for content, private := range map[string]bool{"": false, tt.other: false, tt.scoped: reads} {
				files := map[string]string{".antguard.yaml": "registries: {npm: ['https://registry.npmjs.org/']}\n"}
				files["group/app/package.json"] = `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0"}}`
				for name, text := range settingsProjects[manager] {
					files["group/app/"+name] = text
				}
				if content != "" {
					files[tt.file] = content
				}
				want := all
				if private {
					want = nil
				}
				dir := temprepo.New(t, files, temprepo.Options{})
				r := scanIn(t, dir, "scan", "--db-path", db, "--registry-lookup", "--output", "json")
				if asked := f.asked(); !slices.Equal(asked, want) {
					t.Errorf("%s above %q, content %q: the registry was told %q, want %q", tt.file, manager, content, asked, want)
				}
				if strings.Contains(r.stdout+r.stderr, "hidden-secret") {
					t.Errorf("%s: the report has a credential", tt.file)
				}
				var reported []string
				if content != "" && reads {
					reported = []string{"005 high https://npm.example.invalid"}
				}
				if got := integritySummary(decodeScan(t, r)); !slices.Equal(got, reported) {
					t.Errorf("%s above %q, content %q: findings %q, want %q", tt.file, manager, content, got, reported)
				}
			}
		}
	}
}

// TestSettingsAboveTheScanAreNotRead: a scan of a subdirectory never opens the
// settings files above it, so it says nothing about them.
func TestSettingsAboveTheScanAreNotRead(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	files := map[string]string{
		"group/app/package.json": `{"name": "demo", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0"}}`,
		".npmrc":                 "registry=https://npm.example.invalid/\n",
		".yarnrc":                "registry \"https://npm.example.invalid/\"\n",
		".yarnrc.yml":            "npmRegistryServer: https://npm.example.invalid/\n",
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	for target, want := range map[string]int{".": 3, "group": 0, "group/app": 0} {
		r := scanIn(t, dir, "scan", target, "--db-path", db, "--output", "json")
		if got := integritySummary(decodeScan(t, r)); len(got) != want {
			t.Errorf("scan of %s: findings %q, want %d", target, got, want)
		}
	}
}
