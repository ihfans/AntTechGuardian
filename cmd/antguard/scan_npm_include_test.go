// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestScanIncludedOverrides: without a lockfile, a vulnerable exact version
// that an included override replaces is not taken for installed.
func TestScanIncludedOverrides(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for name, tt := range map[string]struct {
		workspace, included string
		unresolved          int
	}{
		"no override": {"include: {./c/a.yaml: [overrides]}\n", "", 0},
		"included":    {"include: {./c/a.yaml: [overrides]}\n", "overrides: {semver: 7.5.2}\n", 1},
		"rules":       {"include: {./c/a.yaml: [overrides]}\n", "overrides: {rules: {semver: 7.5.2}}\n", 1},
		"missing":     {"include: {./c/b.yaml: [overrides]}\n", "", 1},
	} {
		files := map[string]string{
			"package.json":        `{"name": "demo", "version": "1.0.0", "dependencies": {"semver": "7.5.1"}}`,
			"pnpm-workspace.yaml": tt.workspace, "c/a.yaml": tt.included,
		}
		rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
		if len(rep.Packages) != 1 || rep.Packages[0].Unresolved != (tt.unresolved == 1) || rep.Summary.NotChecked != tt.unresolved {
			t.Errorf("%s: packages %+v, %d not checked, want %d unresolved", name, rep.Packages, rep.Summary.NotChecked, tt.unresolved)
		}
		if got := len(rep.findingsOf(checkAdvisory)); got != 1-tt.unresolved {
			t.Errorf("%s: %d advisories, want %d", name, got, 1-tt.unresolved)
		}
	}
}

// TestScanPNPMNestedMaps: pnpm also takes the specifiers below "rules" and
// "entries".
func TestScanPNPMNestedMaps(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	for name, tt := range map[string]struct {
		spec, workspace string
		findings, gaps  int
	}{
		"rules":                 {"^3.0.0", "overrides:\n  unused: ignore\n  rules:\n    is-odd: npm:is-even@1.0.0\n", 0, 0},
		"rules, swapped":        {"^3.0.0", "overrides:\n  rules:\n    other: 1.0.0\n", 1, 0},
		"rules next to others":  {"^3.0.0", "overrides:\n  other: 1.0.0\n  rules:\n    is-odd: npm:is-even@1.0.0\n", 0, 1},
		"entries":               {"catalog:", "catalog:\n  mode: strict\n  entries:\n    is-odd: npm:is-even@1.0.0\n", 0, 0},
		"entries, swapped":      {"catalog:", "catalog:\n  entries:\n    is-odd: ^3.0.0\n", 1, 0},
		"entries below a named": {"catalog:x", "catalogs:\n  x:\n    entries:\n      is-odd: npm:is-even@1.0.0\n", 0, 1},
	} {
		files := map[string]string{
			"package.json":        fmt.Sprintf(`{"name": "demo", "version": "1.0.0", "dependencies": {"is-odd": %q}}`, tt.spec),
			"pnpm-workspace.yaml": tt.workspace, "pnpm-lock.yaml": pnpmOverrideLock,
		}
		rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
		if got := len(integritySummary(rep)); got != tt.findings {
			t.Errorf("%s: %d findings, want %d", name, got, tt.findings)
		}
		if got := aliasGaps(rep); got != tt.gaps {
			t.Errorf("%s: %d aliases not confirmed, want %d", name, got, tt.gaps)
		}
	}
}
