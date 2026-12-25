// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

func originGraph(t *testing.T, purl, name string, origins ...domain.Origin) *graph.Graph {
	t.Helper()
	dg := domain.NewDependencyGraph()
	p, err := domain.NewPackage(purl, name, domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range origins {
		p.Locations = append(p.Locations, o.Location)
	}
	p.Origins = origins
	if _, err := dg.AddPackage(p); err != nil {
		t.Fatal(err)
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestMatchForeignSources: a package from git or another registry is neither
// treated as the public package nor assumed to be unaffected.
func TestMatchForeignSources(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	at := func(file, source string) domain.Origin {
		return domain.Origin{Location: domain.Location{Path: file, Line: 3}, Resolved: source}
	}
	const (
		public  = "registry+https://github.com/rust-lang/crates.io-index"
		private = "sparse+https://crates.example.invalid/index/"
		git     = "git+https://github.com/acme/demo?branch=main#" + sha
	)
	gitRange := synthetic("TEST-GIT", domain.EcosystemCratesIO, "demo", domain.RangeGit, domain.RangeEvent{Introduced: "0"})
	gitRange.Affected[0].Ranges[0].Repo = "https://example.invalid/demo"
	withdrawn := synthetic("TEST-WITHDRAWN", domain.EcosystemCratesIO, "demo", domain.RangeSemver, domain.RangeEvent{Introduced: "9.0.0"})
	withdrawn.Withdrawn = withdrawn.Provenance.FetchedAt
	src := &memSource{advs: []*domain.Advisory{
		synthetic("TEST-A", domain.EcosystemCratesIO, "demo", domain.RangeSemver, domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "1.5.0"}),
		synthetic("TEST-B", domain.EcosystemCratesIO, "demo", domain.RangeSemver, domain.RangeEvent{Introduced: "2.0.0"}, domain.RangeEvent{Fixed: "2.1.0"}),
		withdrawn,
	}}
	high, medium, low := domain.ConfidenceHigh, domain.ConfidenceMedium, domain.ConfidenceLow

	for _, tt := range []struct {
		name, version     string
		origins           []domain.Origin
		identity, number  domain.ConfidenceLevel // of the finding for TEST-A
		kind              lockintegrity.SourceKind
		open              []domain.AdvisoryID
		findings, entries int
	}{
		{"public, affected", "1.0.0", []domain.Origin{at("Cargo.lock", public)}, high, high, "", nil, 1, 0},
		{"public, fixed", "1.5.0", []domain.Origin{at("Cargo.lock", public)}, 0, 0, "", nil, 0, 0},
		{"other registry, affected", "1.0.0", []domain.Origin{at("Cargo.lock", private)}, medium, high, lockintegrity.SourceOtherHost, []domain.AdvisoryID{"TEST-B"}, 1, 1},
		{"other registry, fixed", "1.5.0", []domain.Origin{at("Cargo.lock", private)}, 0, 0, lockintegrity.SourceOtherHost, []domain.AdvisoryID{"TEST-A", "TEST-B"}, 0, 1},
		{"git, affected", "1.0.0", []domain.Origin{at("Cargo.lock", git)}, low, low, lockintegrity.SourceVCS, []domain.AdvisoryID{"TEST-B"}, 1, 1},
		{"git, fixed", "1.5.0", []domain.Origin{at("Cargo.lock", git)}, 0, 0, lockintegrity.SourceVCS, []domain.AdvisoryID{"TEST-A", "TEST-B"}, 0, 1},
		{"both in one file", "1.0.0", []domain.Origin{at("Cargo.lock", git), at("Cargo.lock", public)}, high, high, "", nil, 1, 0},
		{"both in two files", "1.5.0", []domain.Origin{at("a/Cargo.lock", public), at("b/Cargo.lock", git)}, 0, 0, lockintegrity.SourceVCS, []domain.AdvisoryID{"TEST-A", "TEST-B"}, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := match(t, src, originGraph(t, "pkg:cargo/demo@"+tt.version, "demo", tt.origins...))
			if len(res.Findings) != tt.findings || len(res.NotChecked) != tt.entries || len(res.Undetermined) != 0 || len(res.ExitReasons()) != 0 || res.Packages != 1 {
				t.Fatalf("findings %d, not checked %+v, undetermined %d", len(res.Findings), res.NotChecked, len(res.Undetermined))
			}
			for _, f := range res.Findings {
				facts := findingFacts(f, domain.EvidenceVersionOrigin)[0]
				if f.Confidence.PackageIdentification != tt.identity || f.Confidence.AffectedVersion != tt.number || facts["source_kind"] != string(tt.kind) {
					t.Errorf("confidence %+v, origin %v", f.Confidence, facts)
				}
			}
			for _, n := range res.NotChecked {
				if n.Source.Kind != tt.kind || n.Declared != tt.version || !slices.Equal(n.Advisories, tt.open) || n.Location.Path != tt.origins[len(tt.origins)-1].Location.Path {
					t.Errorf("not checked %+v, want %s %v", n, tt.kind, tt.open)
				}
			}
		})
	}

	// What cannot be evaluated stays undetermined, whatever the source.
	res := match(t, &memSource{advs: []*domain.Advisory{gitRange}}, originGraph(t, "pkg:cargo/demo@1.0.0", "demo", at("Cargo.lock", git)))
	if len(res.Undetermined) != 1 || len(res.NotChecked) != 0 {
		t.Errorf("undetermined %+v, not checked %+v", res.Undetermined, res.NotChecked)
	}
}
