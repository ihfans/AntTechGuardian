// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/risk"
)

// TestMatchPublisherRating: records without a vector count with the rating
// of their publisher, and among records that disagree the most severe wins.
func TestMatchPublisherRating(t *testing.T) {
	const (
		critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		medium   = "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	)
	type rec struct {
		word, vector string
		unaffected   bool
	}
	tests := []struct {
		name            string
		recs            []rec
		level           domain.RiskLevel
		cvss, publisher domain.Rating
		rule            string
		stated          int // evidence entries for a stated rating
	}{
		{"rating alone", []rec{{word: "MODERATE"}}, domain.RiskMedium, domain.RatingUnknown, domain.RatingMedium, risk.RuleBasePublisher, 1},
		{"vector of the same record wins", []rec{{word: "LOW", vector: critical}}, domain.RiskCritical, domain.RatingCritical, domain.RatingUnknown, risk.RuleBaseCVSS, 0},
		{"rating above the vector of an alias", []rec{{word: "HIGH"}, {vector: medium}}, domain.RiskHigh, domain.RatingMedium, domain.RatingHigh, risk.RuleBasePublisher, 1},
		{"rating below the vector of an alias", []rec{{word: "LOW"}, {vector: critical}}, domain.RiskCritical, domain.RatingCritical, domain.RatingLow, risk.RuleBaseCVSS, 1},
		{"equal: the score is named", []rec{{word: "MODERATE"}, {vector: medium}}, domain.RiskMedium, domain.RatingMedium, domain.RatingMedium, risk.RuleBaseCVSS, 1},
		{"two ratings", []rec{{word: "LOW"}, {word: "CRITICAL"}}, domain.RiskCritical, domain.RatingUnknown, domain.RatingCritical, risk.RuleBasePublisher, 2},
		{"alias without any severity", []rec{{word: "MODERATE"}, {}}, domain.RiskMedium, domain.RatingUnknown, domain.RatingMedium, risk.RuleBasePublisher, 1},
		{"word that is not known", []rec{{word: "SEVERE"}}, domain.RiskUnknown, domain.RatingUnknown, domain.RatingUnknown, risk.RuleBaseUnknown, 1},
		{"record that does not affect the version", []rec{{}, {word: "LOW", unaffected: true}}, domain.RiskUnknown, domain.RatingUnknown, domain.RatingUnknown, risk.RuleBaseUnknown, 0},
	}
	ids := []domain.AdvisoryID{"TEST-0001", "TEST-0002"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var advs []*domain.Advisory
			for i, r := range tt.recs {
				fixed := "2.0.0"
				if r.unaffected {
					fixed = "0.5.0"
				}
				a := synthetic(string(ids[i]), domain.EcosystemNPM, "antguard-fixture-a", domain.RangeSemver,
					domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: fixed})
				a.Aliases = []domain.AdvisoryID{ids[1-i]}
				a.PublisherRating = r.word
				if r.vector != "" {
					a.Severity = []domain.Severity{{Type: domain.SeverityCVSSv3, Vector: r.vector, Source: "test"}}
				}
				advs = append(advs, a)
			}
			g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-a@1.0.0", name: "antguard-fixture-a", locs: []string{"package-lock.json"}, root: true})
			res := match(t, &memSource{advs: advs}, g)
			if len(res.Findings) != 1 {
				t.Fatalf("findings = %d, want 1", len(res.Findings))
			}
			f := res.Findings[0]
			s := f.Risk.Signals
			if f.Risk.Level != tt.level || s.Rating != tt.cvss || s.PublisherRating != tt.publisher || !slices.Contains(f.Risk.Rules, tt.rule) {
				t.Errorf("level %v cvss %v publisher %v rules %v, want %v %v %v %s",
					f.Risk.Level, s.Rating, s.PublisherRating, f.Risk.Rules, tt.level, tt.cvss, tt.publisher, tt.rule)
			}
			stated := 0
			for _, facts := range findingFacts(f, domain.EvidenceSeverity) {
				if facts["type"] != domain.SeverityTypePublisher {
					continue
				}
				stated++
				for _, k := range []string{"score", "computed", "vector"} {
					if v, ok := facts[k]; ok {
						t.Errorf("a stated rating has %s %q", k, v)
					}
				}
			}
			if stated != tt.stated {
				t.Errorf("%d entries for stated ratings, want %d", stated, tt.stated)
			}
		})
	}
}

// TestFixesIgnorePublisherRating: only a score or a KEV entry can support the
// emergency exemption of the release cooldown, never a stated rating.
func TestFixesIgnorePublisherRating(t *testing.T) {
	a := synthetic("TEST-0001", domain.EcosystemNPM, "antguard-fixture-a", domain.RangeSemver,
		domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "2.0.0"})
	a.PublisherRating = "CRITICAL"
	p, err := domain.NewPackage("pkg:npm/antguard-fixture-a@2.0.0", "antguard-fixture-a", domain.ScopeProd, domain.RelationshipUnknown)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := Fixes(t.Context(), &memSource{advs: []*domain.Advisory{a}}, nil, *p)
	if err != nil || len(fixes) != 1 || fixes[0].Rating != domain.RatingUnknown {
		t.Errorf("fixes = %+v, %v", fixes, err)
	}
}
