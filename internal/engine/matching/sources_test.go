// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestMatchSeveralSources covers one vulnerability that the OSV exports and
// the GitHub Advisory Database both describe.
func TestMatchSeveralSources(t *testing.T) {
	const name = "antguard-fixture-a"
	rec := func(source, id, fixed string, aliases ...domain.AdvisoryID) *domain.Advisory {
		a := synthetic(id, domain.EcosystemNPM, name, domain.RangeEcosystem, domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: fixed})
		a.Aliases, a.Provenance.Source = aliases, source
		return a
	}
	withdrawn := func(a *domain.Advisory) *domain.Advisory {
		a.Withdrawn = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		return a
	}
	malware := func(a *domain.Advisory) *domain.Advisory {
		a.Malware = true
		return a
	}
	const id = "GHSA-2222-2222-2222"
	for test, c := range map[string]struct {
		advs         []*domain.Advisory
		findings     int
		undetermined int
		kind         domain.FindingKind
	}{
		"same ID":              {[]*domain.Advisory{rec("osv", id, "2.0.0"), rec("ghsa", id, "2.0.0")}, 1, 0, domain.FindingVulnerability},
		"linked by alias":      {[]*domain.Advisory{rec("osv", "CVE-0000-0001", "2.0.0"), rec("ghsa", id, "2.0.0", "CVE-0000-0001")}, 1, 0, domain.FindingVulnerability},
		"only one affected":    {[]*domain.Advisory{rec("osv", id, "0.5.0"), rec("ghsa", id, "2.0.0")}, 1, 0, domain.FindingVulnerability},
		"withdrawn at OSV":     {[]*domain.Advisory{withdrawn(rec("osv", id, "2.0.0")), rec("ghsa", id, "2.0.0")}, 1, 0, domain.FindingVulnerability},
		"withdrawn at GitHub":  {[]*domain.Advisory{rec("osv", id, "2.0.0"), withdrawn(rec("ghsa", id, "2.0.0"))}, 1, 0, domain.FindingVulnerability},
		"withdrawn everywhere": {[]*domain.Advisory{withdrawn(rec("osv", id, "2.0.0")), withdrawn(rec("ghsa", id, "2.0.0"))}, 0, 0, ""},
		"malware linked to MAL": {
			[]*domain.Advisory{rec("osv", "MAL-0000-0001", "2.0.0"), malware(rec("ghsa-malware", id, "2.0.0", "MAL-0000-0001"))}, 1, 0, domain.FindingMalicious,
		},
		"malware at GitHub only": {[]*domain.Advisory{rec("osv", id, "2.0.0"), malware(rec("ghsa-malware", id, "2.0.0"))}, 1, 0, domain.FindingMalicious},
		"not comparable twice":   {[]*domain.Advisory{rec("osv", id, "not a version"), rec("ghsa", id, "not a version")}, 0, 1, ""},
	} {
		t.Run(test, func(t *testing.T) {
			g := buildGraph(t, pkgSpec{purl: "pkg:npm/" + name + "@1.0.0", name: name, locs: []string{"package-lock.json"}, root: true})
			res := match(t, &memSource{advs: c.advs}, g)
			if len(res.Findings) != c.findings || len(res.Undetermined) != c.undetermined {
				t.Fatalf("findings %+v undetermined %+v", res.Findings, res.Undetermined)
			}
			if c.findings > 0 && res.Findings[0].Kind != c.kind {
				t.Errorf("kind = %s, want %s", res.Findings[0].Kind, c.kind)
			}
			if c.undetermined > 0 && len(res.Undetermined[0].Issues) != 1 {
				t.Errorf("the same issue is listed twice: %+v", res.Undetermined[0].Issues)
			}
		})
	}
}
