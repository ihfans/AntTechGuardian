// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestUpperBoundRealRecord: GHSA-vqf5-2xx6-9wfm has one entry for 3.26.11 up
// to the fix in 3.28.3 and one from 2.26.11 that only the bound "< 3.0.0"
// ends. Its text says the same: "3.26.11 to 3.28.2, or 2.26.11 and < 3".
func TestUpperBoundRealRecord(t *testing.T) {
	src := &memSource{advs: []*domain.Advisory{realAdvisory(t, "GHSA-vqf5-2xx6-9wfm")}}
	for v, bounded := range map[string]string{
		"v2.26.10": "", "v2.26.11": "< 3.0.0", "v2.28.1": "< 3.0.0", "v3.26.11": "none", "v3.28.2": "none",
		"v3.0.0": "", "v3.28.3": "", "v4.39.7": "",
	} {
		res := match(t, src, actionGraph(t, actionUse{ref: "github/codeql-action/init@" + v, file: "a.yml", line: 1}))
		if len(res.Undetermined) != 0 || (len(res.Findings) == 1) != (bounded != "") {
			t.Errorf("%s: %d findings, undetermined %+v", v, len(res.Findings), res.Undetermined)
			continue
		}
		if bounded == "" {
			continue
		}
		facts := findingFacts(res.Findings[0], domain.EvidenceVersionInRange)
		if len(facts) != 1 {
			t.Fatalf("%s: evidence %v", v, facts)
		}
		want := map[string]string{"< 3.0.0": "introduced 2.26.11", "none": "introduced 3.26.11, fixed 3.28.3"}[bounded]
		if facts[0]["range"] != want {
			t.Errorf("%s: range %q, want %q", v, facts[0]["range"], want)
		}
		if got := facts[0]["upper_bound"]; got != bounded && (got != "" || bounded != "none") {
			t.Errorf("%s: upper bound %q, want %q", v, got, bounded)
		}
		if (facts[0]["upper_bound_source"] == UpperBoundSource) != (bounded == "< 3.0.0") {
			t.Errorf("%s: source of the bound %q", v, facts[0]["upper_bound_source"])
		}
		if f := res.Findings[0].FixedVersions; len(f) != 1 || f[0] != "3.28.3" {
			t.Errorf("%s: fixed versions %v; the bound is not a fix", v, f)
		}
	}
}

func boundedAdvisory(id string, bound string, aliases ...domain.AdvisoryID) *domain.Advisory {
	a := synthetic(id, domain.EcosystemNPM, "demo", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	a.Affected[0].LastKnownAffected = bound
	a.Aliases = aliases
	return a
}

// TestUpperBoundGroups: a bound decides nothing for the other records of a
// group, and nothing at all in a group about a malicious package.
func TestUpperBoundGroups(t *testing.T) {
	malware := boundedAdvisory("GHSA-2222-2222-2222", "< 2.0.0")
	malware.Malware = true
	withdrawnMalware := boundedAdvisory("MAL-2026-9", "", "GHSA-2222-2222-2222")
	withdrawnMalware.Withdrawn = withdrawnMalware.Provenance.FetchedAt
	// This malware record does not contain the version itself.
	mal := synthetic("MAL-2026-1", domain.EcosystemNPM, "demo", domain.RangeSemver, domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "1.0.0"})
	mal.Aliases = []domain.AdvisoryID{"GHSA-2222-2222-2222"}
	plain := func() *domain.Advisory { return boundedAdvisory("GHSA-2222-2222-2222", "< 2.0.0") }

	for _, tt := range []struct {
		name     string
		advs     []*domain.Advisory
		findings int
		bounded  int
	}{
		{"alone", []*domain.Advisory{plain()}, 0, 1},
		{"other record is open", []*domain.Advisory{plain(), boundedAdvisory("TEST-1", "", "GHSA-2222-2222-2222")}, 1, 1},
		{"other advisory", []*domain.Advisory{plain(), boundedAdvisory("TEST-1", "")}, 1, 1},
		{"malware type", []*domain.Advisory{malware}, 1, 0},
		{"MAL alias", []*domain.Advisory{boundedAdvisory("GHSA-2222-2222-2222", "< 2.0.0", "MAL-2026-1")}, 1, 0},
		{"MAL record in the group", []*domain.Advisory{plain(), mal}, 1, 0},
		{"withdrawn MAL record", []*domain.Advisory{plain(), withdrawnMalware}, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := &memSource{advs: tt.advs}
			res := match(t, src, buildGraph(t, pkgSpec{purl: "pkg:npm/demo@2.5.0", name: "demo", locs: []string{"package-lock.json"}, root: true}))
			p, err := domain.NewPackage("pkg:npm/demo@2.5.0", "demo", domain.ScopeProd, domain.RelationshipDirect)
			if err != nil {
				t.Fatal(err)
			}
			out := BoundedOut(tt.advs, p)
			if len(res.Findings) != tt.findings || len(res.Undetermined) != 0 || len(out) != tt.bounded {
				t.Fatalf("findings %d, bounded %+v; want %d, %d", len(res.Findings), out, tt.findings, tt.bounded)
			}
			if tt.bounded == 1 && (out[0].AdvisoryID != "GHSA-2222-2222-2222" || out[0].Range != "introduced 0" ||
				out[0].UpperBound != "< 2.0.0" || out[0].Source != "osv-direct/test") {
				t.Errorf("bounded %+v", out[0])
			}
			if AnyAffects(tt.advs, p) != (tt.findings > 0) {
				t.Error("AnyAffects disagrees with Match")
			}
		})
	}
}
