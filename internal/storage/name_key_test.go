// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// pypiNames are spellings whose PEP 503 keys the migration must compute
// exactly like domain.PackageNameKey.
var pypiNames = []string{
	"Django", "django", "zope.interface", "Zope_Interface", "a-_.-b", "_x_", "A.B.C",
	"x" + strings.Repeat("_", 63) + "y", "PyYAML", "ruamel.yaml.clib", "Flask-SQLAlchemy",
}

// actionNames are names of GitHub Actions advisories: letter case, paths and
// a URL as they occur in published records, and malformed ones.
var actionNames = []string{
	"Azure/setup-kubectl", "tj-actions/changed-files", "super-linter/super-linter/slim",
	"https://github.com/pytorch/pytorch/.github/actions/filter-test-configs", "HTTPS://GITHUB.COM/A/B",
	"owner", "Owner/Repo/", "/a/b", "a//b", "https://github.com/", "\u00c4/B/c",
}

func nameKeyAdvisories() []*domain.Advisory {
	var out []*domain.Advisory
	for i, n := range pypiNames {
		a := syntheticAdvisory(fmt.Sprintf("TEST-KEY-%02d", i))
		a.Provenance.Source = primarySource // the only source old databases have
		a.Affected = []domain.Affected{
			{Ecosystem: domain.EcosystemPyPI, Name: n, Versions: []string{"1.0"}},
			{Ecosystem: domain.EcosystemNPM, Name: "Mixed.Case_npm", Versions: []string{"1.0.0"}},
		}
		if i == 0 {
			for _, action := range actionNames {
				a.Affected = append(a.Affected, domain.Affected{Ecosystem: domain.EcosystemGitHubActions, Name: action, Versions: []string{"1"}})
			}
		}
		out = append(out, a)
	}
	return out
}

func storedKeys(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows, err := s.read.QueryContext(t.Context(), "SELECT ecosystem, name, name_key FROM affected")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var eco, name, key string
		if err := rows.Scan(&eco, &name, &key); err != nil {
			t.Fatal(err)
		}
		out[eco+" "+name] = key
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func checkKeys(t *testing.T, s *Store) {
	t.Helper()
	got := storedKeys(t, s)
	for _, n := range pypiNames {
		if want := domain.PackageNameKey(domain.EcosystemPyPI, n); got["PyPI "+n] != want {
			t.Errorf("PyPI %q: name_key %q, want %q", n, got["PyPI "+n], want)
		}
	}
	for _, n := range actionNames {
		if want := domain.PackageNameKey(domain.EcosystemGitHubActions, n); got["GitHub Actions "+n] != want {
			t.Errorf("GitHub Actions %q: name_key %q, want %q", n, got["GitHub Actions "+n], want)
		}
	}
	if got["npm Mixed.Case_npm"] != "Mixed.Case_npm" {
		t.Errorf("npm name_key = %q, want the name unchanged", got["npm Mixed.Case_npm"])
	}
}

func TestNameKeyLookup(t *testing.T) {
	s, _ := openTemp(t)
	if err := s.UpsertAdvisories(t.Context(), nameKeyAdvisories()); err != nil {
		t.Fatal(err)
	}
	checkKeys(t, s)
	for _, q := range []string{"DJANGO", "django", "Django"} {
		got, err := s.AdvisoriesByPackage(t.Context(), domain.EcosystemPyPI, q)
		if err != nil || len(got) != 2 {
			t.Fatalf("lookup %q: %d advisories, %v; want 2", q, len(got), err)
		}
		if got[0].Affected[0].Name != "Django" {
			t.Errorf("stored spelling changed: %q", got[0].Affected[0].Name)
		}
	}
	for _, q := range []string{"azure/setup-kubectl", "Azure/Setup-Kubectl", "Super-Linter/super-linter", "pytorch/pytorch"} {
		if got, err := s.AdvisoriesByPackage(t.Context(), domain.EcosystemGitHubActions, q); err != nil || len(got) != 1 {
			t.Errorf("action lookup %q: %d advisories, %v; want 1", q, len(got), err)
		}
	}
	// npm names are exact.
	if got, err := s.AdvisoriesByPackage(t.Context(), domain.EcosystemNPM, "mixed.case_npm"); err != nil || len(got) != 0 {
		t.Errorf("npm lookup is not exact: %d, %v", len(got), err)
	}
}

// TestNameKeyMigrationBackfill: a database written before the name_key
// column existed gets the same keys the application computes.
func TestNameKeyMigrationBackfill(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	if err := s.UpsertAdvisories(ctx, nameKeyAdvisories()); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateDownTo(ctx, 202612220001); err != nil {
		t.Fatalf("MigrateDownTo: %v", err)
	}
	if err := s.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	checkKeys(t, s)
	if err := s.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
}
