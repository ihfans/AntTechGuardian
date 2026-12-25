// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestJudge: a verdict sorts the advisories by what they say, and only a
// version that every advisory leaves alone is clear.
func TestJudge(t *testing.T) {
	npm := domain.EcosystemNPM
	withdrawn := synthetic("TEST-WITHDRAWN", npm, "acme-lib", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	at := withdrawn.Provenance.FetchedAt
	withdrawn.Withdrawn = at
	advs := []*domain.Advisory{
		synthetic("TEST-B", npm, "acme-lib", domain.RangeSemver, domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "2.0.0"}),
		synthetic("TEST-A", npm, "acme-lib", domain.RangeSemver, domain.RangeEvent{Introduced: "1.0.0"}, domain.RangeEvent{Fixed: "3.0.0"}),
		synthetic("MAL-2026-1", npm, "acme-lib", domain.RangeSemver, domain.RangeEvent{Introduced: "4.0.0"}, domain.RangeEvent{Fixed: "4.0.1"}),
		synthetic("TEST-BROKEN", npm, "acme-lib", domain.RangeSemver, domain.RangeEvent{Introduced: "5.0.0"}, domain.RangeEvent{Fixed: "not a version"}),
		synthetic("TEST-OTHER", npm, "acme-other", domain.RangeSemver, domain.RangeEvent{Introduced: "0"}),
		withdrawn,
	}
	for _, tt := range []struct {
		version string
		advs    []*domain.Advisory
		want    Verdict
	}{
		{"1.0.0", advs[:2], Verdict{Affected: []domain.AdvisoryID{"TEST-A", "TEST-B"}}},
		{"2.0.0", advs[:2], Verdict{Affected: []domain.AdvisoryID{"TEST-A"}}},
		{"3.0.0", advs[:2], Verdict{}},
		{"4.0.0", advs[:3], Verdict{Malicious: []domain.AdvisoryID{"MAL-2026-1"}}},
		{"4.0.1", advs, Verdict{Undetermined: []domain.AdvisoryID{"TEST-BROKEN"}}},
		{"9.0.0", advs[4:], Verdict{}},
		{"1.0.0", nil, Verdict{}},
	} {
		p, err := domain.NewPackage("pkg:npm/acme-lib@"+tt.version, "acme-lib", domain.ScopeProd, domain.RelationshipDirect)
		if err != nil {
			t.Fatal(err)
		}
		got := Judge(tt.advs, p)
		if d := cmp.Diff(tt.want, got, cmp.Comparer(slices.Equal[[]domain.AdvisoryID])); d != "" {
			t.Errorf("%s (-want +got):\n%s", tt.version, d)
		}
		if clear := len(tt.want.Affected)+len(tt.want.Malicious)+len(tt.want.Undetermined) == 0; got.Clear() != clear {
			t.Errorf("%s: Clear = %v", tt.version, got.Clear())
		}
	}
}

// TestJudgeAgreesWithMatch: for the version in use, the verdict names the
// same advisories as the findings and undetermined matches of a scan.
func TestJudgeAgreesWithMatch(t *testing.T) {
	for _, tt := range []struct{ purl, name, adv string }{
		{"pkg:npm/semver@7.5.1", "semver", "GHSA-c2qf-rxjj-qqgw"},
		{"pkg:npm/semver@7.5.2", "semver", "GHSA-c2qf-rxjj-qqgw"},
		{"pkg:pypi/requests@2.30.0", "requests", "PYSEC-2023-74"},
		{"pkg:pypi/requests@2.31.0", "requests", "PYSEC-2023-74"},
	} {
		src := &memSource{advs: []*domain.Advisory{realAdvisory(t, tt.adv)}}
		g := buildGraph(t, pkgSpec{purl: tt.purl, name: tt.name, locs: []string{"lock"}, root: true})
		res := match(t, src, g)
		p := g.Nodes()[0].Package
		v := Judge(src.advs, &p)
		if len(v.Affected) != len(res.Findings) || len(v.Undetermined) != len(res.Undetermined) {
			t.Errorf("%s: %+v; scan: %d findings, %d undetermined", tt.purl, v, len(res.Findings), len(res.Undetermined))
		}
	}
}

// TestJudgeUpperBound: a bound outside of the range counts for the target of
// an upgrade as it does for the version in use, and never against malware.
func TestJudgeUpperBound(t *testing.T) {
	p, err := domain.NewPackage("pkg:npm/demo@2.0.0", "demo", domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	bounded := boundedAdvisory("GHSA-2222-2222-2222", "< 2.0.0")
	if v := Judge([]*domain.Advisory{bounded}, p); !v.Clear() {
		t.Errorf("at the bound: %+v", v)
	}
	malware := boundedAdvisory("GHSA-2222-2222-2222", "< 2.0.0")
	malware.Malware = true
	if v := Judge([]*domain.Advisory{malware}, p); len(v.Malicious) != 1 {
		t.Errorf("malware at the bound: %+v", v)
	}
}
