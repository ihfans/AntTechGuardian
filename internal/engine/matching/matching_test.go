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
	want := []string{"package_identity", "version_in_range", "advisory_source", "severity", "version_origin", "dependency_path"}
	if diff := cmp.Diff(want, evidenceKinds(f)); diff != "" {
		t.Errorf("evidence (-want +got):\n%s", diff)
	}
	inRange := f.Evidence[1].Facts
	if inRange["installed"] != "7.5.1" || inRange["range"] != "introduced 7.0.0, fixed 7.5.2" || inRange["range_type"] != "SEMVER" {
		t.Errorf("version_in_range facts = %v", inRange)
	}
	if p := f.Evidence[5].Facts; p["path"] != "pkg:npm/app-dep@1.0.0 > pkg:npm/semver@7.5.1" || p["depth"] != "2" {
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
	// The commit named by the GIT range of the PYSEC record is no version.
	if diff := cmp.Diff([]string{"2.31.0"}, f.FixedVersions); diff != "" {
		t.Errorf("fixed versions (-want +got):\n%s", diff)
	}
	commit := domain.FixCommit{Repo: "https://github.com/psf/requests", Commit: "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}
	if diff := cmp.Diff([]domain.FixCommit{commit}, f.FixCommits); diff != "" {
		t.Errorf("fix commits (-want +got):\n%s", diff)
	}

	// 2.31.0 is fixed according to the ECOSYSTEM ranges. They decide, and the
	// GIT range of the PYSEC record is named as set aside.
	g = buildGraph(t, pkgSpec{purl: "pkg:pypi/requests@2.31.0", name: "requests", locs: []string{"requirements.txt"}, root: true})
	res = match(t, src, g)
	if len(res.Findings) != 0 || len(res.Undetermined) != 0 || len(res.ExitReasons()) != 0 {
		t.Fatalf("2.31.0: findings %d undetermined %+v, want none", len(res.Findings), res.Undetermined)
	}
	if len(res.SetAside) != 1 || res.SetAside[0].Package.Name != "requests" || !slices.Equal(res.SetAside[0].Advisories, []domain.AdvisoryID{"PYSEC-2023-74"}) {
		t.Errorf("set aside = %+v", res.SetAside)
	}

	// With the GIT range alone the record is open. Its GHSA alias says "not
	// affected", but another record never decides (fail-closed).
	gitOnly := realAdvisory(t, "PYSEC-2023-74")
	gitOnly.Affected[0].Ranges = slices.DeleteFunc(gitOnly.Affected[0].Ranges, func(r domain.Range) bool { return r.Type != domain.RangeGit })
	res = match(t, &memSource{advs: []*domain.Advisory{gitOnly, realAdvisory(t, "GHSA-j8r2-6x86-q33q")}}, g)
	if len(res.Findings) != 0 || len(res.Undetermined) != 1 || len(res.SetAside) != 0 {
		t.Fatalf("git range alone: findings %d undetermined %d set aside %+v, want 0, 1 and none", len(res.Findings), len(res.Undetermined), res.SetAside)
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

// TestMatchGitRangeNextToReleases: what decides when a record has a GIT range
// and ranges of releases, for vulnerabilities and malware.
func TestMatchGitRangeNextToReleases(t *testing.T) {
	type ev = domain.RangeEvent
	git := domain.Range{Type: domain.RangeGit, Repo: "https://example.invalid/demo", Events: []ev{{Introduced: "0"}}}
	release := func(from, fixed string) domain.Range {
		return domain.Range{Type: domain.RangeSemver, Events: []ev{{Introduced: from}, {Fixed: fixed}}}
	}
	record := func(id string, ranges ...domain.Range) *domain.Advisory {
		a := synthetic(id, domain.EcosystemNPM, "demo", domain.RangeSemver)
		a.Affected[0].Ranges = ranges
		return a
	}
	alias := record("TEST-ALIAS", release("0", "2.0.0"))
	alias.Aliases = []domain.AdvisoryID{"TEST-1"}
	// Each entry of a record needs its own range of releases.
	split := record("TEST-1", release("0", "2.0.0"))
	split.Affected = append(split.Affected, record("x", git).Affected...)

	const affected, open, setAside, clear = "affected", "open", "set aside", "clear"
	for _, tt := range []struct {
		name, version string
		advs          []*domain.Advisory
		want          string
	}{
		{"outside", "2.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "2.0.0"))}, setAside},
		{"inside", "1.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "2.0.0"))}, affected},
		{"no git range", "2.0.0", []*domain.Advisory{alias}, clear},
		{"git range alone", "2.0.0", []*domain.Advisory{record("TEST-1", git)}, open},
		{"git range alone, alias outside", "2.0.0", []*domain.Advisory{record("TEST-1", git), alias}, open},
		{"unreadable range", "2.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "x"))}, open},
		{"unreadable range, alias outside", "2.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "x")), alias}, open},
		{"one of two ranges unreadable", "3.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "2.0.0"), release("2.5.0", "x"))}, open},
		{"git range in an entry of its own", "2.0.0", []*domain.Advisory{split}, open},
		{"alias affected", "1.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "0.5.0")), alias}, affected},
		{"alias open", "2.0.0", []*domain.Advisory{record("TEST-1", git, release("0", "2.0.0")), func() *domain.Advisory {
			a := record("TEST-2", git)
			a.Aliases = []domain.AdvisoryID{"TEST-1"}
			return a
		}()}, open},
		{"malware, outside", "2.0.0", []*domain.Advisory{record("MAL-2026-1", git, release("1.0.0", "1.0.1"))}, setAside},
		{"malware, inside", "1.0.0", []*domain.Advisory{record("MAL-2026-1", git, release("1.0.0", "1.0.1"))}, affected},
		{"malware, git range alone", "2.0.0", []*domain.Advisory{record("MAL-2026-1", git)}, open},
		{"malware, unreadable range", "2.0.0", []*domain.Advisory{record("MAL-2026-1", git, release("1.0.0", "x"))}, open},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := buildGraph(t, pkgSpec{purl: "pkg:npm/demo@" + tt.version, name: "demo", locs: []string{"package-lock.json"}, root: true})
			res := match(t, &memSource{advs: tt.advs}, g)
			got := clear
			switch {
			case len(res.Findings) > 0:
				got = affected
			case len(res.Undetermined) > 0:
				got = open
			case len(res.SetAside) > 0:
				got = setAside
			}
			if got != tt.want || got != setAside && len(res.SetAside) != 0 || (got == open) != (domain.ResolveExitCode(res.ExitReasons()) == domain.ExitIncomplete) {
				t.Errorf("got %s, want %s; set aside %+v, reasons %+v", got, tt.want, res.SetAside, res.ExitReasons())
			}
			// An upgrade to this version is judged in the same way.
			p := g.Nodes()[0].Package
			v := Judge(tt.advs, &p)
			if v.Clear() != (tt.want == setAside || tt.want == clear) || (len(v.Undetermined) > 0) != (tt.want == open) {
				t.Errorf("judged as %+v, want %s", v, tt.want)
			}
		})
	}
}

// An advisory whose only fix is a commit names no version to upgrade to.
func TestMatchFixOnlyInCommit(t *testing.T) {
	adv := synthetic("TEST-2026-1", domain.EcosystemPyPI, "example-commit-fix", domain.RangeGit,
		domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"})
	adv.Affected[0].Ranges[0].Repo = "https://example.com/repo"
	adv.Affected[0].Versions = []string{"1.0"}
	g := buildGraph(t, pkgSpec{purl: "pkg:pypi/example-commit-fix@1.0", name: "example-commit-fix", locs: []string{"requirements.txt"}, root: true})
	res := match(t, &memSource{advs: []*domain.Advisory{adv}}, g)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]
	if len(f.FixedVersions) != 0 || f.Risk.Signals.FixAvailable {
		t.Errorf("fixed versions = %v, fix available = %v, want none", f.FixedVersions, f.Risk.Signals.FixAvailable)
	}
	if len(f.FixCommits) != 1 || f.FixCommits[0].Repo != "https://example.com/repo" {
		t.Errorf("fix commits = %v, want the commit of the GIT range", f.FixCommits)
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
	at := func() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }
	first, err := Match(context.Background(), &memSource{advs: advs}, g, nil, Options{Concurrency: 1, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []int{2, 8, 64} {
		res, err := Match(context.Background(), &memSource{advs: advs}, g, nil, Options{Concurrency: c, Now: at})
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(first, res); diff != "" {
			t.Errorf("concurrency %d differs (-1 +%d):\n%s", c, c, diff)
		}
	}
}

// memKEV is an in-memory KEV catalog keyed by CVE.
type memKEV map[domain.AdvisoryID]domain.KEV

func (m memKEV) KEVFor(_ context.Context, id domain.AdvisoryID) ([]KEVEntry, error) {
	if k, ok := m[id]; ok {
		return []KEVEntry{{CVE: id, KEV: k}}, nil
	}
	return nil, nil
}

func findingFacts(f domain.Finding, kind domain.EvidenceKind) []map[string]string {
	var out []map[string]string
	for _, e := range f.Evidence {
		if e.Kind == kind {
			out = append(out, e.Facts)
		}
	}
	return out
}

// TestMatchSeverityAndRisk uses the real GHSA-c2qf-rxjj-qqgw record, whose
// CVSS 3.1 vector scores 7.5 (high), as published on the advisory page.
func TestMatchSeverityAndRisk(t *testing.T) {
	adv := realAdvisory(t, "GHSA-c2qf-rxjj-qqgw")
	src := &memSource{advs: []*domain.Advisory{adv}}
	g := buildGraph(t, pkgSpec{purl: "pkg:npm/semver@7.5.1", name: "semver", locs: []string{"package-lock.json"}, root: true})

	// Without a KEV catalog the result says so.
	res := match(t, src, g)
	f := res.Findings[0]
	sev := findingFacts(f, domain.EvidenceSeverity)
	if len(sev) != 1 || sev[0]["vector"] != adv.Severity[0].Vector || sev[0]["computed"] != "true" {
		t.Fatalf("severity evidence = %v", sev)
	}
	if sev[0]["score"] != "7.5" || sev[0]["rating"] != "high" || sev[0]["version"] != "3.1" {
		t.Errorf("severity = %v, want 7.5 high", sev[0])
	}
	if f.Risk.Model != "risk-model/v0" || f.Risk.Signals.Rating.String() != sev[0]["rating"] ||
		!slices.Contains(f.Risk.Rules, "kev-unavailable") || !f.Risk.Signals.FixAvailable {
		t.Errorf("risk = %+v", f.Risk)
	}
	base := f.Risk.Level

	// Listed in KEV through the CVE alias: at least high.
	kev := memKEV{"CVE-2022-25883": {DateAdded: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), RansomwareUse: domain.RansomwareUnknown}}
	res, err := Match(context.Background(), src, g, nil, Options{KEV: kev})
	if err != nil {
		t.Fatal(err)
	}
	f = res.Findings[0]
	if f.Risk.Level < domain.RiskHigh || f.Risk.Level < base || !slices.Contains(f.Risk.Rules, "kev") || f.Risk.Signals.KEV == nil {
		t.Errorf("kev: risk = %+v", f.Risk)
	}
	if ex := findingFacts(f, domain.EvidenceExploitation); len(ex) != 1 || ex[0]["cve"] != "CVE-2022-25883" || ex[0]["kev_added"] != "2026-01-02" {
		t.Errorf("exploitation evidence = %v", ex)
	}

	// Known ransomware use: critical.
	kev["CVE-2022-25883"] = domain.KEV{RansomwareUse: domain.RansomwareKnown}
	res, err = Match(context.Background(), src, g, nil, Options{KEV: kev})
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Findings[0].Risk; r.Level != domain.RiskCritical || !slices.Contains(r.Rules, "kev-ransomware") {
		t.Errorf("ransomware: risk = %+v", r)
	}

	// A catalog without the CVE: no KEV signal, base level kept.
	res, err = Match(context.Background(), src, g, nil, Options{KEV: memKEV{}})
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Findings[0].Risk; r.Level != base || r.Signals.KEV != nil || slices.Contains(r.Rules, "kev-unavailable") {
		t.Errorf("not in kev: risk = %+v", r)
	}
}

func TestMatchMaliciousIsCriticalAndSortedFirst(t *testing.T) {
	mal := synthetic("MAL-2026-0002", domain.EcosystemNPM, "antguard-fixture-evil", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	low := synthetic("TEST-0010", domain.EcosystemNPM, "antguard-fixture-low", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	low.Severity = []domain.Severity{{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", Source: "test"}}
	src := &memSource{advs: []*domain.Advisory{low, mal}}
	g := buildGraph(t,
		pkgSpec{purl: "pkg:npm/antguard-fixture-low@1.0.0", name: "antguard-fixture-low", locs: []string{"package-lock.json"}, root: true},
		pkgSpec{purl: "pkg:npm/antguard-fixture-evil@1.0.0", name: "antguard-fixture-evil", locs: []string{"package-lock.json"}, root: true},
	)
	res := match(t, src, g)
	if len(res.Findings) != 2 || res.Findings[0].AdvisoryID != "MAL-2026-0002" || res.Findings[0].Risk.Level != domain.RiskCritical ||
		res.Findings[1].Risk.Level != domain.RiskLow {
		t.Fatalf("findings = %s %v, %s %v", res.Findings[0].AdvisoryID, res.Findings[0].Risk.Level, res.Findings[1].AdvisoryID, res.Findings[1].Risk.Level)
	}
}

func TestMatchSkipsEcosystemsWithoutAdvisories(t *testing.T) {
	adv := synthetic("TEST-0011", domain.EcosystemNPM, "antguard-fixture-g", domain.RangeSemver, domain.RangeEvent{Introduced: "0"})
	src := &memSource{advs: []*domain.Advisory{adv}}
	g := buildGraph(t,
		pkgSpec{purl: "pkg:npm/antguard-fixture-g@1.0.0", name: "antguard-fixture-g", locs: []string{"package-lock.json"}, root: true},
		pkgSpec{purl: "pkg:golang/example.com/antguard-fixture@v1.0.0", name: "example.com/antguard-fixture", locs: []string{"go.mod"}, root: true},
	)
	res, err := Match(context.Background(), src, g, nil, Options{Ecosystems: []domain.Ecosystem{domain.EcosystemNPM}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Packages != 1 || len(res.NotMatched) != 1 || res.NotMatched[0].Name != "example.com/antguard-fixture" {
		t.Errorf("findings %d packages %d not matched %+v", len(res.Findings), res.Packages, res.NotMatched)
	}
	if src.calls.Load() != 1 {
		t.Errorf("lookups = %d, want 1 (the Go package is not looked up)", src.calls.Load())
	}
}
