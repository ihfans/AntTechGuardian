// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"errors"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestFixes(t *testing.T) {
	type ev = domain.RangeEvent
	npm, golang := domain.EcosystemNPM, domain.EcosystemGo
	two := synthetic("TEST-2", npm, "demo", domain.RangeSemver,
		ev{Introduced: "0"}, ev{Fixed: "1.2.8"}, ev{Introduced: "2.0.0"}, ev{Fixed: "2.0.1"})
	alias := synthetic("TEST-3", npm, "demo", domain.RangeSemver, ev{Introduced: "0"}, ev{Fixed: "2.0.4"})
	alias.Aliases = []domain.AdvisoryID{"TEST-2"}
	git := synthetic("TEST-4", npm, "demo", domain.RangeGit, ev{Introduced: "0"}, ev{Fixed: "abc"})
	git.Affected[0].Ranges[0].Repo = "https://example.invalid/demo"
	git.Aliases = []domain.AdvisoryID{"TEST-2"}
	both := synthetic("TEST-9", npm, "demo", domain.RangeSemver, ev{Introduced: "0"}, ev{Fixed: "2.0.1"})
	both.Affected[0].Ranges = append(both.Affected[0].Ranges, git.Affected[0].Ranges...)
	withdrawn := synthetic("TEST-5", npm, "demo", domain.RangeSemver, ev{Introduced: "0"}, ev{Fixed: "1.0.0"})
	withdrawn.Withdrawn = withdrawn.Provenance.FetchedAt

	for _, c := range []struct {
		name, purl, pkg string
		advs            []*domain.Advisory
		fixedIn         string // empty: no fix
	}{
		{"fixed version itself", "pkg:npm/demo@2.0.1", "demo", []*domain.Advisory{two}, "2.0.1"},
		{"later version", "pkg:npm/demo@2.1.0", "demo", []*domain.Advisory{two}, "2.0.1"},
		{"older branch", "pkg:npm/demo@1.3.0", "demo", []*domain.Advisory{two}, "1.2.8"},
		{"still affected", "pkg:npm/demo@2.0.0", "demo", []*domain.Advisory{two}, ""},
		{"highest fix of the aliases", "pkg:npm/demo@2.0.4", "demo", []*domain.Advisory{two, alias}, "2.0.4"},
		{"affected by one alias", "pkg:npm/demo@2.0.2", "demo", []*domain.Advisory{two, alias}, ""},
		{"undetermined alias", "pkg:npm/demo@2.0.1", "demo", []*domain.Advisory{two, git}, ""},
		{"git range next to the versions", "pkg:npm/demo@2.0.1", "demo", []*domain.Advisory{both}, "2.0.1"},
		{"never affected", "pkg:npm/demo@1.0.0", "demo", []*domain.Advisory{
			synthetic("TEST-6", npm, "demo", domain.RangeSemver, ev{Introduced: "1.5.0"}, ev{Fixed: "1.6.0"})}, ""},
		{"only last affected known", "pkg:npm/demo@1.6.0", "demo", []*domain.Advisory{
			synthetic("TEST-7", npm, "demo", domain.RangeSemver, ev{Introduced: "0"}, ev{LastAffected: "1.5.0"})}, ""},
		{"withdrawn", "pkg:npm/demo@2.0.0", "demo", []*domain.Advisory{withdrawn}, ""},
		{"malicious", "pkg:npm/demo@2.0.0", "demo", []*domain.Advisory{
			synthetic("MAL-2026-1", npm, "demo", domain.RangeSemver, ev{Introduced: "0"}, ev{Fixed: "1.0.0"})}, ""},
		{"upper bound outside of the range", "pkg:npm/demo@2.0.4", "demo", []*domain.Advisory{
			alias, boundedAdvisory("TEST-8", "< 2.0.4", "TEST-3")}, ""},
		{"bound that is not a version", "pkg:golang/example.com/demo@v25.0.3%2Bincompatible", "example.com/demo", []*domain.Advisory{
			synthetic("TEST-10", golang, "example.com/demo", domain.RangeEcosystem, ev{Introduced: "0"}, ev{Fixed: "19.03.9"})}, ""},
		{"go versions", "pkg:golang/example.com/demo@v1.2.3", "example.com/demo", []*domain.Advisory{
			synthetic("GO-2026-0001", golang, "example.com/demo", domain.RangeSemver, ev{Introduced: "0"}, ev{Fixed: "1.2.3"})}, "1.2.3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := domain.NewPackage(c.purl, c.pkg, domain.ScopeProd, domain.RelationshipDirect, domain.Location{Path: "f"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := Fixes(t.Context(), &memSource{advs: c.advs}, nil, *p)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case c.fixedIn == "" && len(got) != 0:
				t.Errorf("got %+v, want none", got)
			case c.fixedIn != "" && (len(got) != 1 || got[0].FixedIn != c.fixedIn):
				t.Errorf("got %+v, want one fix in %s", got, c.fixedIn)
			}
		})
	}

	// A real record: the rating comes from its CVSS vector.
	p, err := domain.NewPackage("pkg:npm/semver@7.5.2", "semver", domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Fixes(t.Context(), &memSource{advs: []*domain.Advisory{realAdvisory(t, "GHSA-c2qf-rxjj-qqgw")}}, nil, *p)
	if err != nil || len(got) != 1 || got[0].FixedIn != "7.5.2" || got[0].Rating != domain.RatingHigh || got[0].KEV != nil {
		t.Errorf("semver: %+v, %v", got, err)
	}
	if _, err := Fixes(t.Context(), &memSource{err: errors.New("broken")}, nil, *p); err == nil {
		t.Error("source error was swallowed")
	}
}
