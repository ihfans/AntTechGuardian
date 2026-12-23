// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// memSource is an in-memory advisory source.
type memSource struct {
	advs  []*domain.Advisory
	err   error
	calls atomic.Int64
}

func (m *memSource) AdvisoriesByPackage(_ context.Context, eco domain.Ecosystem, name string) ([]*domain.Advisory, error) {
	m.calls.Add(1)
	if m.err != nil {
		return nil, m.err
	}
	key := domain.PackageNameKey(eco, name)
	var out []*domain.Advisory
	for _, a := range m.advs {
		for _, af := range a.Affected {
			if af.Ecosystem == eco && domain.PackageNameKey(eco, af.Name) == key {
				out = append(out, a)
				break
			}
		}
	}
	return out, nil
}

// realAdvisory loads an unmodified OSV record from the osvrange test data
// (sources and licenses are listed in its README).
func realAdvisory(t *testing.T, id string) *domain.Advisory {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "version", "osvrange", "testdata", "osv", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := osv.Normalize(data, osv.Provenance{
		URL:       "https://osv-vulnerabilities.storage.googleapis.com/" + id + ".json",
		FetchedAt: time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	n.Advisory.Provenance.Source = "osv-direct/test"
	return n.Advisory
}

// synthetic builds a TEST- advisory for one package with one SEMVER or
// ECOSYSTEM range. Synthetic data uses invented package names.
func synthetic(id string, eco domain.Ecosystem, name string, rt domain.RangeType, events ...domain.RangeEvent) *domain.Advisory {
	return &domain.Advisory{
		ID: domain.AdvisoryID(id),
		Affected: []domain.Affected{{
			Ecosystem: eco, Name: name,
			Ranges: []domain.Range{{Type: rt, Events: events}},
		}},
		Provenance: domain.Provenance{Source: "osv-direct/test", FetchedAt: time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)},
	}
}

type pkgSpec struct {
	purl, name string
	locs       []string
	unresolved bool
	dependsOn  []string
	root       bool
}

func buildGraph(t *testing.T, specs ...pkgSpec) *graph.Graph {
	t.Helper()
	dg := domain.NewDependencyGraph()
	keys := map[string]string{}
	for _, s := range specs {
		var locs []domain.Location
		for _, l := range s.locs {
			locs = append(locs, domain.Location{Path: l, Line: 3})
		}
		p, err := domain.NewPackage(s.purl, s.name, domain.ScopeProd, domain.RelationshipUnknown, locs...)
		if err != nil {
			t.Fatal(err)
		}
		p.Unresolved = s.unresolved
		k, err := dg.AddPackage(p)
		if err != nil {
			t.Fatal(err)
		}
		keys[s.name] = k
		if s.root {
			if err := dg.AddRoot(k); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, s := range specs {
		for _, d := range s.dependsOn {
			if err := dg.AddEdge(keys[s.name], keys[d]); err != nil {
				t.Fatal(err)
			}
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func match(t *testing.T, src Source, g *graph.Graph, reqs ...domain.Requirement) *Result {
	t.Helper()
	res, err := Match(context.Background(), src, g, reqs, Options{})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return res
}

func evidenceKinds(f domain.Finding) []string {
	var out []string
	for _, e := range f.Evidence {
		out = append(out, string(e.Kind))
	}
	return out
}

func TestMatchRealNPMAdvisory(t *testing.T) {
	src := &memSource{advs: []*domain.Advisory{realAdvisory(t, "GHSA-c2qf-rxjj-qqgw")}}
	g := buildGraph(t,
		pkgSpec{purl: "pkg:npm/app-dep@1.0.0", name: "app-dep", locs: []string{"package-lock.json"}, root: true, dependsOn: []string{"semver"}},
		pkgSpec{purl: "pkg:npm/semver@7.5.1", name: "semver", locs: []string{"package-lock.json"}},
	)
	res := match(t, src, g)
	if len(res.Findings) != 1 || len(res.Undetermined) != 0 {
		t.Fatalf("findings %d undetermined %+v, want 1 and none", len(res.Findings), res.Undetermined)
	}
	f := res.Findings[0]
	if f.Kind != domain.FindingVulnerability || f.AdvisoryID != "GHSA-c2qf-rxjj-qqgw" || f.Package.Name != "semver" {
		t.Errorf("finding = %s %s %s", f.Kind, f.AdvisoryID, f.Package.Name)
	}
	if diff := cmp.Diff([]domain.AdvisoryID{"CVE-2022-25883"}, f.Aliases); diff != "" {
		t.Errorf("aliases (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"7.5.2", "6.3.1", "5.7.2"}, f.FixedVersions); diff != "" {
		t.Errorf("fixed versions (-want +got):\n%s", diff)
	}
	want := []string{"package_identity", "version_in_range", "advisory_source", "version_origin", "dependency_path"}
	if diff := cmp.Diff(want, evidenceKinds(f)); diff != "" {
		t.Errorf("evidence (-want +got):\n%s", diff)
	}
	inRange := f.Evidence[1].Facts
	if inRange["installed"] != "7.5.1" || inRange["range"] != "introduced 7.0.0, fixed 7.5.2" || inRange["range_type"] != "SEMVER" {
		t.Errorf("version_in_range facts = %v", inRange)
	}
	if p := f.Evidence[4].Facts; p["path"] != "pkg:npm/app-dep@1.0.0 > pkg:npm/semver@7.5.1" || p["depth"] != "2" {
		t.Errorf("dependency_path facts = %v", p)
	}
	if f.Confidence.AffectedVersion != domain.ConfidenceHigh || f.Confidence.Reachability != domain.ConfidenceNotAvailable {
		t.Errorf("confidence = %+v", f.Confidence)
	}
	if err := f.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if res.Packages != 2 || res.Advisories != 1 {
		t.Errorf("Packages=%d Advisories=%d, want 2 and 1", res.Packages, res.Advisories)
	}

	// The identity is stable across runs.
	again := match(t, src, g)
	if again.Findings[0].ID != f.ID {
		t.Errorf("ID changed: %s then %s", f.ID, again.Findings[0].ID)
	}

	// Versions outside the ranges, and the fixed versions, are not affected.
	for _, v := range []string{"7.5.2", "6.3.1", "5.7.2", "8.0.0"} {
		g := buildGraph(t, pkgSpec{purl: "pkg:npm/semver@" + v, name: "semver", locs: []string{"package-lock.json"}, root: true})
		if res := match(t, src, g); len(res.Findings) != 0 || len(res.Undetermined) != 0 {
			t.Errorf("semver %s: findings %d undetermined %d, want none", v, len(res.Findings), len(res.Undetermined))
		}
	}
}

// TestMatchPythonAliasGroup uses the real PYSEC and GHSA records of
// CVE-2023-32681 in requests. The PYSEC record has a GIT range next to its
// ECOSYSTEM range.
func TestMatchPythonAliasGroup(t *testing.T) {
	src := &memSource{advs: []*domain.Advisory{realAdvisory(t, "PYSEC-2023-74"), realAdvisory(t, "GHSA-j8r2-6x86-q33q")}}

	// 2.30.0 is affected according to both records: one finding, named
	// after the canonical record, citing both.
	g := buildGraph(t, pkgSpec{purl: "pkg:pypi/requests@2.30.0", name: "Requests", locs: []string{"requirements.txt"}, root: true})
	res := match(t, src, g)
	if len(res.Findings) != 1 || len(res.Undetermined) != 0 {
		t.Fatalf("2.30.0: findings %d undetermined %+v", len(res.Findings), res.Undetermined)
	}
	f := res.Findings[0]
	if f.AdvisoryID != "GHSA-j8r2-6x86-q33q" {
		t.Errorf("advisory = %s, want the canonical record GHSA-j8r2-6x86-q33q", f.AdvisoryID)
	}
	if diff := cmp.Diff([]domain.AdvisoryID{"CVE-2023-32681", "PYSEC-2023-74"}, f.Aliases); diff != "" {
		t.Errorf("aliases (-want +got):\n%s", diff)
	}
	var sources []string
	for _, e := range f.Evidence {
		if e.Kind == domain.EvidenceAdvisorySource {
			sources = append(sources, e.Facts["advisory"])
		}
	}
	if diff := cmp.Diff([]string{"PYSEC-2023-74", "GHSA-j8r2-6x86-q33q"}, sources); diff != "" {
		t.Errorf("advisory sources (-want +got):\n%s", diff)
	}

	// 2.31.0 is fixed according to the ECOSYSTEM ranges, but the PYSEC
	// record's GIT range cannot be evaluated. No record of the group finds
	// the version affected, so the group stays undetermined (fail-closed),
	// even though the GHSA alias alone would say "not affected".
	g = buildGraph(t, pkgSpec{purl: "pkg:pypi/requests@2.31.0", name: "requests", locs: []string{"requirements.txt"}, root: true})
	res = match(t, src, g)
	if len(res.Findings) != 0 || len(res.Undetermined) != 1 {
		t.Fatalf("2.31.0: findings %d undetermined %d, want 0 and 1", len(res.Findings), len(res.Undetermined))
	}
	u := res.Undetermined[0]
	if u.AdvisoryID != "PYSEC-2023-74" || len(u.Issues) != 1 || !strings.Contains(u.Issues[0], string(osvrange.ReasonGitRange)) {
		t.Errorf("undetermined = %+v", u)
	}
	reasons := res.ExitReasons()
	if len(reasons) != 1 || reasons[0].Code != domain.ReasonMatchIncomplete ||
		reasons[0].Subject != "PYSEC-2023-74 pkg:pypi/requests@2.31.0" || domain.ResolveExitCode(reasons) != domain.ExitIncomplete {
		t.Errorf("exit reasons = %+v", reasons)
	}

	// Only the GHSA record: 2.31.0 is decided as not affected.
	ghsaOnly := &memSource{advs: []*domain.Advisory{realAdvisory(t, "GHSA-j8r2-6x86-q33q")}}
	if res := match(t, ghsaOnly, g); len(res.Findings) != 0 || len(res.Undetermined) != 0 {
		t.Errorf("GHSA only: findings %d undetermined %d, want none", len(res.Findings), len(res.Undetermined))
	}
}

func TestMatchRealGoAndRustAdvisories(t *testing.T) {
	src := &memSource{advs: []*domain.Advisory{realAdvisory(t, "GO-2021-0113"), realAdvisory(t, "RUSTSEC-2021-0003")}}
	g := buildGraph(t,
		pkgSpec{purl: "pkg:golang/golang.org/x/text@v0.3.6", name: "golang.org/x/text", locs: []string{"go.mod"}, root: true},
		pkgSpec{purl: "pkg:cargo/smallvec@1.6.0", name: "smallvec", locs: []string{"Cargo.lock"}, root: true},
	)
	res := match(t, src, g)
	var got []string
	for _, f := range res.Findings {
		got = append(got, string(f.AdvisoryID)+" "+f.Package.Name)
	}
	slices.Sort(got)
	if diff := cmp.Diff([]string{"GO-2021-0113 golang.org/x/text", "RUSTSEC-2021-0003 smallvec"}, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
	g = buildGraph(t,
		pkgSpec{purl: "pkg:golang/golang.org/x/text@v0.3.7", name: "golang.org/x/text", locs: []string{"go.mod"}, root: true},
		pkgSpec{purl: "pkg:cargo/smallvec@1.6.1", name: "smallvec", locs: []string{"Cargo.lock"}, root: true},
	)
	if res := match(t, src, g); len(res.Findings) != 0 || len(res.Undetermined) != 0 {
		t.Errorf("fixed versions: findings %d undetermined %d", len(res.Findings), len(res.Undetermined))
	}
}

func TestMatchSkipsWithdrawnAndOtherEcosystems(t *testing.T) {
	withdrawn := synthetic("TEST-0001", domain.EcosystemNPM, "antguard-fixture-a", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	withdrawn.Withdrawn = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	other := synthetic("TEST-0002", domain.EcosystemPyPI, "antguard-fixture-a", domain.RangeEcosystem, domain.RangeEvent{Introduced: "0"})
	src := &memSource{advs: []*domain.Advisory{withdrawn, other}}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-a@1.0.0", name: "antguard-fixture-a", locs: []string{"package-lock.json"}, root: true})
	if res := match(t, src, g); len(res.Findings) != 0 || len(res.Undetermined) != 0 || res.Advisories != 1 {
		t.Errorf("findings %d undetermined %d advisories %d", len(res.Findings), len(res.Undetermined), res.Advisories)
	}
}

func TestMatchMaliciousPackage(t *testing.T) {
	mal := synthetic("MAL-2026-0001", domain.EcosystemNPM, "antguard-fixture-evil", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	src := &memSource{advs: []*domain.Advisory{mal}}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-evil@9.9.9", name: "antguard-fixture-evil", locs: []string{"package-lock.json"}, root: true})
	res := match(t, src, g)
	if len(res.Findings) != 1 || res.Findings[0].Kind != domain.FindingMalicious {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestMatchOneFindingPerLocation(t *testing.T) {
	adv := synthetic("TEST-0003", domain.EcosystemNPM, "antguard-fixture-b", domain.RangeSemver,
		domain.RangeEvent{Introduced: "1.0.0"}, domain.RangeEvent{Fixed: "1.2.0"})
	src := &memSource{advs: []*domain.Advisory{adv}}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-b@1.1.0", name: "antguard-fixture-b",
		locs: []string{"a/package-lock.json", "b/package-lock.json"}, root: true})
	res := match(t, src, g)
	if len(res.Findings) != 2 || res.Findings[0].ID == res.Findings[1].ID {
		t.Fatalf("findings = %d, want 2 with distinct IDs", len(res.Findings))
	}
	locs := []string{res.Findings[0].Location.Path, res.Findings[1].Location.Path}
	slices.Sort(locs)
	if diff := cmp.Diff([]string{"a/package-lock.json", "b/package-lock.json"}, locs); diff != "" {
		t.Errorf("locations (-want +got):\n%s", diff)
	}
	if src.calls.Load() != 1 {
		t.Errorf("database looked up %d times, want 1", src.calls.Load())
	}
}

func TestMatchUnresolvedVersionsAreNotCompared(t *testing.T) {
	adv := synthetic("TEST-0004", domain.EcosystemNPM, "antguard-fixture-c", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	py := synthetic("TEST-0005", domain.EcosystemPyPI, "Antguard_Fixture.D", domain.RangeEcosystem, domain.RangeEvent{Introduced: "0"})
	src := &memSource{advs: []*domain.Advisory{adv, py}}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-c@%5E1.0.0", name: "antguard-fixture-c", locs: []string{"package.json"}, root: true, unresolved: true})
	req := domain.Requirement{
		Ecosystem: domain.EcosystemPyPI, Name: "antguard-fixture-d", Specifier: ">=1.0", Kind: domain.RequirementRegistry,
		Location: domain.Location{Path: "requirements.txt", Line: 2},
	}
	pinned := domain.Requirement{Ecosystem: domain.EcosystemPyPI, Name: "x", Specifier: "==1.0", Kind: domain.RequirementRegistry,
		Package: "pkg:pypi/x@1.0", Location: domain.Location{Path: "requirements.txt", Line: 1}}
	res := match(t, src, g, req, pinned)
	if len(res.Findings) != 0 || len(res.Undetermined) != 0 || res.Packages != 0 {
		t.Fatalf("findings %d undetermined %d packages %d, want none", len(res.Findings), len(res.Undetermined), res.Packages)
	}
	want := []NotChecked{
		{Ecosystem: domain.EcosystemNPM, Name: "antguard-fixture-c", Declared: "^1.0.0", Location: domain.Location{Path: "package.json", Line: 3}, Advisories: []domain.AdvisoryID{"TEST-0004"}},
		{Ecosystem: domain.EcosystemPyPI, Name: "antguard-fixture-d", Declared: ">=1.0", Location: domain.Location{Path: "requirements.txt", Line: 2}, Advisories: []domain.AdvisoryID{"TEST-0005"}},
	}
	if diff := cmp.Diff(want, res.NotChecked); diff != "" {
		t.Errorf("not checked (-want +got):\n%s", diff)
	}
}

func TestMatchSourceErrorFails(t *testing.T) {
	src := &memSource{err: errors.New("disk I/O error")}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-e@1.0.0", name: "antguard-fixture-e", locs: []string{"package-lock.json"}, root: true})
	if _, err := Match(context.Background(), src, g, nil, Options{}); err == nil || !strings.Contains(err.Error(), "disk I/O error") {
		t.Fatalf("err = %v, want the source error", err)
	}
}

func TestMatchCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/antguard-fixture-f@1.0.0", name: "antguard-fixture-f", locs: []string{"package-lock.json"}, root: true})
	if _, err := Match(ctx, &memSource{}, g, nil, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// TestMatchDeterministic: the result does not depend on concurrency.
func TestMatchDeterministic(t *testing.T) {
	var advs []*domain.Advisory
	var specs []pkgSpec
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		name := "antguard-fixture-" + n
		advs = append(advs, synthetic("TEST-1"+n, domain.EcosystemNPM, name, domain.RangeSemver, domain.RangeEvent{Introduced: "0"}))
		specs = append(specs, pkgSpec{purl: "pkg:npm/" + name + "@1.0.0", name: name, locs: []string{"package-lock.json"}, root: true})
	}
	g := buildGraph(t, specs...)
	first, err := Match(context.Background(), &memSource{advs: advs}, g, nil, Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []int{2, 8, 64} {
		res, err := Match(context.Background(), &memSource{advs: advs}, g, nil, Options{Concurrency: c})
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(first, res); diff != "" {
			t.Errorf("concurrency %d differs (-1 +%d):\n%s", c, c, diff)
		}
	}
}
