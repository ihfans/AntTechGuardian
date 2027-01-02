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

// pnpmOverrideLock is what pnpm 12.25.1 writes for a dependency on "is-odd"
// that an override replaces by another package.
const pnpmOverrideLock = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  is-odd: npm:is-even@1.0.0

importers:

  .:
    dependencies:
      is-odd:
        specifier: npm:is-even@1.0.0
        version: is-even@1.0.0

packages:

  is-even@1.0.0:
    resolution: {integrity: sha512-LEhnkAdJqic4Dbqn58A0y52IXoHWlsueqQkKfMfdEnIYG8A1sm/GHidKkS6yvXlMoRrkM34csHnXQtOqcb+Jzg==}
    engines: {node: '>=0.10.0'}

snapshots:

  is-even@1.0.0: {}
`

// TestScanPNPMInclude: an override in a file that pnpm-workspace.yaml includes
// declares the alias, and one that cannot be read is not taken for none.
func TestScanPNPMInclude(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	const rule = "overrides:\n  is-odd: npm:is-even@1.0.0\n"
	finding := []string{"006 critical is-even"}
	for name, tt := range map[string]struct {
		files      map[string]string
		findings   []string
		gaps       int
		unreadable bool
	}{
		"in the file itself":  {files: map[string]string{"pnpm-workspace.yaml": rule}},
		"included":            {files: map[string]string{"pnpm-workspace.yaml": "include:\n  ./config/overrides.yaml: [overrides]\n", "config/overrides.yaml": rule}},
		"swapped":             {files: map[string]string{"pnpm-workspace.yaml": "include:\n  ./config/overrides.yaml: [overrides]\n", "config/overrides.yaml": "overrides:\n  other: 1.0.0\n"}, findings: finding},
		"not included":        {files: map[string]string{"pnpm-workspace.yaml": "packages: []\n", "config/overrides.yaml": rule}, findings: finding},
		"missing":             {files: map[string]string{"pnpm-workspace.yaml": "include:\n  ./config/overrides.yaml: [overrides]\n"}, gaps: 1, unreadable: true},
		"outside of the scan": {files: map[string]string{"pnpm-workspace.yaml": "include:\n  ../overrides.yaml: [overrides]\n"}, gaps: 1, unreadable: true},
	} {
		files := maps.Clone(tt.files)
		files["package.json"] = `{"name":"demo","version":"1.0.0","private":true,"dependencies":{"is-odd":"^3.0.0"}}`
		files["pnpm-lock.yaml"] = pnpmOverrideLock
		rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
		if got := integritySummary(rep); !slices.Equal(got, tt.findings) {
			t.Errorf("%s: findings %q, want %q", name, got, tt.findings)
		}
		if got := aliasGaps(rep); got != tt.gaps {
			t.Errorf("%s: %d aliases not confirmed, want %d", name, got, tt.gaps)
		}
		unreadable := false
		for _, g := range rep.Integrity.NotChecked {
			unreadable = unreadable || g.Path == "pnpm-workspace.yaml" && g.Reason == "source_unreadable"
		}
		if unreadable != tt.unreadable {
			t.Errorf("%s: listed as not readable %v, want %v", name, unreadable, tt.unreadable)
		}
	}
}

// TestPNPMWorkspaceRootNpmrc: the .npmrc in the root of a pnpm workspace
// counts for a member with its own lockfile, and for one without a lockfile.
func TestPNPMWorkspaceRootNpmrc(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, nil)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	const url = "https://user:hidden-secret@npm.example.invalid/"
	manifest := `{"name": "web", "version": "1.0.0", "dependencies": {"@corp/tool": "1.0.0", "plain": "1.0.0"}}`
	entry := func(format string) string {
		return fmt.Sprintf(format, "@corp/tool") + fmt.Sprintf(format, "plain")
	}
	lock := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
		entry("      '%s':\n        specifier: 1.0.0\n        version: 1.0.0\n") +
		"packages:\n" + entry("  '%s@1.0.0':\n    resolution: {integrity: "+aliasSRI+"}\n") +
		"snapshots:\n" + entry("  '%s@1.0.0': {}\n")
	for _, locked := range []bool{false, true} {
		for name, tt := range map[string]struct {
			workspace, packages, npmrc string
			want                       []string
			reported                   bool
		}{
			"none":     {"packages: ['apps/*']\n", "", "", []string{"@corp/tool", "plain"}, false},
			"scope":    {"packages: ['apps/*']\n", "", "@corp:registry=" + url + "\n", []string{"plain"}, true},
			"all":      {"packages: ['apps/*']\n", "", "registry=" + url + "\n", nil, true},
			"included": {"include: {./packages.yaml: [packages]}\n", "packages: ['apps/*']\n", "@corp:registry=" + url + "\n", []string{"plain"}, true},
		} {
			files := map[string]string{
				"package.json":          `{"private": true}`,
				"pnpm-workspace.yaml":   tt.workspace + "sharedWorkspaceLockfile: false\n",
				"apps/web/package.json": manifest,
				".antguard.yaml":        "registries: {npm: ['https://registry.npmjs.org/']}\n",
			}
			if tt.packages != "" {
				files["packages.yaml"] = tt.packages
			}
			if tt.npmrc != "" {
				files[".npmrc"] = tt.npmrc
			}
			if locked {
				files["apps/web/pnpm-lock.yaml"] = lock
			}
			r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--registry-lookup", "--output", "json")
			if asked := f.asked(); !slices.Equal(asked, tt.want) {
				t.Errorf("%s, locked %v: the registry was told %q, want %q", name, locked, asked, tt.want)
			}
			var reported []string
			if tt.reported {
				reported = []string{"005 high https://npm.example.invalid"}
			}
			if got := integritySummary(decodeScan(t, r)); !slices.Equal(got, reported) {
				t.Errorf("%s, locked %v: findings %q, want %q", name, locked, got, reported)
			}
			if strings.Contains(r.stdout+r.stderr, "hidden-secret") {
				t.Errorf("%s, locked %v: the report has a credential", name, locked)
			}
		}
	}
}
