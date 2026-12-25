// SPDX-License-Identifier: AGPL-3.0-or-later

package cooldown

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// All packages, dates and advisories in these tests are synthetic.

const day = 24 * time.Hour

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// index is a release index over the last 30 days; the keys of the map are
// "name@version" and the values the ages of the releases.
func index(ages map[string]time.Duration) Lookup {
	cov := &storage.ReleaseCoverage{Source: "release-index/test", From: now.Add(-30 * day), To: now.Add(-time.Hour)}
	return func(_ context.Context, _ domain.Ecosystem, name, version string, _ time.Time) (releaseindex.Result, error) {
		if a, ok := ages[name+"@"+version]; ok {
			return releaseindex.Result{Status: releaseindex.Published, Published: now.Add(-a), Coverage: cov}, nil
		}
		return releaseindex.Result{Status: releaseindex.Older, Coverage: cov}, nil
	}
}

func pkg(t *testing.T, purl, name string, edit func(*domain.Package)) *domain.Package {
	t.Helper()
	file := "go.mod"
	for prefix, lock := range map[string]string{"pkg:npm/": "package-lock.json", "pkg:pypi/": "uv.lock", "pkg:cargo/": "Cargo.lock"} {
		if strings.HasPrefix(purl, prefix) {
			file = lock
		}
	}
	p, err := domain.NewPackage(purl, name, domain.ScopeProd, domain.RelationshipDirect,
		domain.Location{Path: "a/" + file, Line: 3}, domain.Location{Path: "b/" + file, Line: 4})
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(p)
	}
	return p
}

func buildGraph(t *testing.T, ps ...*domain.Package) *graph.Graph {
	t.Helper()
	dg := domain.NewDependencyGraph()
	for _, p := range ps {
		if _, err := dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func options(l Lookup) Options {
	return Options{
		MinAge: 3 * day, Now: now, Lookup: l, Match: &matching.Result{}, AdvisoriesCurrent: true,
		FetchedAt: map[string]time.Time{"release-index/test": now.Add(-time.Hour)},
	}
}

func one(t *testing.T, p *domain.Package, o Options) Check {
	t.Helper()
	r, err := Evaluate(t.Context(), buildGraph(t, p), nil, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 1 {
		t.Fatalf("checks = %+v", r.Checks)
	}
	return r.Checks[0]
}

func TestAgeBoundaries(t *testing.T) {
	for _, c := range []struct {
		age  time.Duration
		want Status
	}{
		{time.Hour, Violation},
		{3*day - time.Second, Violation},
		{3 * day, Older},
		{4 * day, Older},
		{-time.Minute, Violation}, // dated slightly in the future
	} {
		got := one(t, pkg(t, "pkg:pypi/demo@1.0", "demo", nil), options(index(map[string]time.Duration{"demo@1.0": c.age})))
		if got.Status != c.want {
			t.Errorf("age %v: %s, want %s", c.age, got.Status, c.want)
		}
	}
}

func TestViolationFindings(t *testing.T) {
	o := options(index(map[string]time.Duration{"demo@1.0": day}))
	r, err := Evaluate(t.Context(), buildGraph(t, pkg(t, "pkg:pypi/demo@1.0", "demo", nil)), nil, o)
	if err != nil {
		t.Fatal(err)
	}
	c := r.Checks[0]
	if len(c.Findings) != 2 || c.Findings[0].ID == c.Findings[1].ID {
		t.Fatalf("want one finding per file with distinct IDs: %+v", c.Findings)
	}
	for _, f := range c.Findings {
		if f.Kind != domain.FindingRule || f.RuleID != RuleID || f.Validate() != nil {
			t.Errorf("finding %+v: %v", f, f.Validate())
		}
	}
}

func TestUnknownIsNeverPassed(t *testing.T) {
	fresh := index(nil)
	unknown := func(r releaseindex.Reason) Lookup {
		return func(context.Context, domain.Ecosystem, string, string, time.Time) (releaseindex.Result, error) {
			return releaseindex.Result{Status: releaseindex.Unknown, Reason: r}, nil
		}
	}
	origin := func(o domain.Origin) func(*domain.Package) {
		return func(p *domain.Package) {
			for _, l := range p.Locations {
				o.Location = l
				p.Origins = append(p.Origins, o)
			}
		}
	}
	resolved := func(s string) func(*domain.Package) { return origin(domain.Origin{Resolved: s}) }
	registry := func(s string) func(*domain.Package) { return origin(domain.Origin{Registry: s}) }
	unresolved := func(p *domain.Package) { p.Unresolved = true }
	for _, c := range []struct {
		name, purl, pkg string
		edit            func(*domain.Package)
		lookup          Lookup
		status          Status
		reason          Reason
	}{
		{"no index", "pkg:npm/demo@1.0.0", "demo", nil, nil, Unknown, NoIndex},
		{"pseudo-version", "pkg:golang/example.com/a@v1.0.0", "example.com/a", nil, unknown(releaseindex.OutOfScope), Unknown, OutOfScope},
		{"short window", "pkg:pypi/demo@1.0", "demo", nil, unknown(releaseindex.WindowTooShort), Unknown, WindowTooShort},
		{"unresolved", "pkg:npm/demo@latest", "demo", unresolved, fresh, Unknown, UnresolvedVersion},
		{"standard library", "pkg:golang/stdlib@1.25.0", "stdlib", nil, fresh, Unknown, OutOfScope},
		{"private index", "pkg:pypi/demo@1.0?repository_url=https://pypi.example.com/simple", "demo", registry("https://pypi.example.com/simple"), fresh, Unknown, OtherRegistry},
		{"pypi.org named", "pkg:pypi/demo@1.0?repository_url=https://pypi.org/simple", "demo", registry("https://pypi.org/simple"), fresh, Older, ""},
		{"local version", "pkg:pypi/torch@2.1.0%2Bcu118", "torch", nil, fresh, Unknown, OtherRegistry},
		{"git", "pkg:cargo/demo@1.0.0?vcs_url=git%2Bhttps://example.com/x@abc", "demo", origin(domain.Origin{Resolved: "git+https://example.com/x#abc", VCS: true}), fresh, NotApplicable, NotARelease},
		{"archive URL", "pkg:pypi/demo@1.0?download_url=https://example.com/d.whl", "demo", resolved("https://example.com/d.whl"), fresh, NotApplicable, NotARelease},
		{"npm registry", "pkg:npm/demo@1.0.0", "demo", resolved("https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"), fresh, Older, ""},
		{"yarn registry", "pkg:npm/demo@1.0.0", "demo", resolved("https://registry.yarnpkg.com/demo/-/demo-1.0.0.tgz#abc"), fresh, Older, ""},
		{"yarn locator", "pkg:npm/%40acme/demo@1.0.0", "@acme/demo", func(p *domain.Package) {
			for _, l := range p.Locations {
				p.Origins = append(p.Origins, domain.Origin{Location: domain.Location{Path: l.Path + "/yarn.lock"}, Resolved: "@acme/demo@npm:1.0.0"})
			}
		}, fresh, Older, ""},
		{"npm other host", "pkg:npm/demo@1.0.0", "demo", resolved("https://npm.example.com/demo/-/demo-1.0.0.tgz"), fresh, Unknown, OtherRegistry},
		{"npm git", "pkg:npm/demo@1.0.0", "demo", resolved("git+ssh://git@github.com/a/demo.git#abc"), fresh, NotApplicable, NotARelease},
		{"npm git over https", "pkg:npm/demo@1.0.0", "demo", resolved("https://github.com/a/demo.git#abc"), fresh, NotApplicable, NotARelease},
		{"unreadable index", "pkg:pypi/demo@1.0", "demo", registry("https://${HOST}/simple"), fresh, Unknown, OtherRegistry},
		{"private index, public file", "pkg:pypi/demo@1.0", "demo", origin(domain.Origin{Registry: "https://pypi.example.com/simple",
			Artifacts: []domain.Artifact{{URL: "https://files.pythonhosted.org/packages/a/demo-1.0.whl"}}}), fresh, Older, ""},
		{"cargo registry", "pkg:cargo/demo@1.0.0", "demo", resolved("sparse+https://index.crates.io/"), fresh, Older, ""},
		{"cargo other registry", "pkg:cargo/demo@1.0.0", "demo", resolved("sparse+https://cargo.example.com/"), fresh, Unknown, OtherRegistry},
		{"npm file", "pkg:npm/demo@1.0.0", "demo", resolved("file:demo-1.0.0.tgz"), fresh, NotApplicable, NotARelease},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := one(t, pkg(t, c.purl, c.pkg, c.edit), options(c.lookup))
			if got.Status != c.status || got.Reason != c.reason {
				t.Errorf("got %s %q, want %s %q", got.Status, got.Reason, c.status, c.reason)
			}
		})
	}
}

// TestMirror: the release index describes what a declared mirror serves, and
// nothing that lies outside the declared URL.
func TestMirror(t *testing.T) {
	u, err := registryurl.Parse("https://npm.example.com/public/")
	if err != nil {
		t.Fatal(err)
	}
	o := options(index(map[string]time.Duration{"demo@1.0.0": day}))
	o.Sources = lockintegrity.NewSources(lockintegrity.Mirrors{domain.EcosystemNPM: {u}}, nil)
	for resolved, want := range map[string]Status{
		"https://npm.example.com/public/demo/-/demo-1.0.0.tgz":   Violation,
		"https://npm.example.com/private/demo/-/demo-1.0.0.tgz":  Unknown,
		"https://npm.example.com/public2/demo/-/demo-1.0.0.tgz":  Unknown,
		"http://npm.example.com/public/demo/-/demo-1.0.0.tgz":    Unknown,
		"https://npm.example.com.evil.example/public/demo-1.tgz": Unknown,
	} {
		p := pkg(t, "pkg:npm/demo@1.0.0", "demo", func(p *domain.Package) {
			p.Origins = []domain.Origin{{Location: p.Locations[0], Resolved: resolved}, {Location: p.Locations[1], Resolved: resolved}}
		})
		if got := one(t, p, o); got.Status != want {
			t.Errorf("%s: %s %s, want %s", resolved, got.Status, got.Reason, want)
		}
	}
}

// TestSourceByFile: one file has the public release, which is too young, and
// the other a package of the same name from elsewhere. Neither hides the other.
func TestSourceByFile(t *testing.T) {
	p := pkg(t, "pkg:npm/demo@1.0.0", "demo", func(p *domain.Package) {
		p.Origins = []domain.Origin{
			{Location: p.Locations[0], Resolved: "https://npm.example.com/demo/-/demo-1.0.0.tgz"},
			{Location: p.Locations[1], Resolved: "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"},
		}
	})
	r, err := Evaluate(t.Context(), buildGraph(t, p), nil, options(index(map[string]time.Duration{"demo@1.0.0": day})))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 2 {
		t.Fatalf("checks = %+v", r.Checks)
	}
	pub, other := r.Checks[0], r.Checks[1]
	if pub.Status != Violation || len(pub.Findings) != 1 || pub.Findings[0].Location.Path != "b/package-lock.json" {
		t.Errorf("public file: %+v", pub)
	}
	if other.Status != Unknown || other.Reason != OtherRegistry || other.Location.Path != "a/package-lock.json" {
		t.Errorf("other file: %+v", other)
	}
}

// TestOutdatedIndex: absence from an old index says nothing, presence
// still does.
func TestOutdatedIndex(t *testing.T) {
	l := index(map[string]time.Duration{"demo@2.0": day})
	for name, fetched := range map[string]time.Time{
		"old": now.Add(-25 * time.Hour), "future": now.Add(time.Hour), "never": {},
	} {
		o := options(l)
		o.FetchedAt["release-index/test"] = fetched
		if got := one(t, pkg(t, "pkg:pypi/demo@1.0", "demo", nil), o); got.Status != Unknown || got.Reason != IndexOutdated {
			t.Errorf("%s: absent version: %s %s", name, got.Status, got.Reason)
		}
		if got := one(t, pkg(t, "pkg:pypi/demo@2.0", "demo", nil), o); got.Status != Violation {
			t.Errorf("%s: recent version: %s", name, got.Status)
		}
	}
}

func TestRequirements(t *testing.T) {
	loc := domain.Location{Path: "requirements.txt", Line: 1}
	reqs := []domain.Requirement{
		{Ecosystem: domain.EcosystemPyPI, Name: "a", Specifier: ">=1", Kind: domain.RequirementRegistry, Location: loc},
		{Ecosystem: domain.EcosystemPyPI, Name: "b", Source: "../b", Kind: domain.RequirementPath, Location: loc},
		{Ecosystem: domain.EcosystemPyPI, Name: "c", Kind: domain.RequirementRegistry, Location: loc, Package: "pkg:pypi/c@1"},
	}
	r, err := Evaluate(t.Context(), buildGraph(t), reqs, options(index(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 2 || r.Checks[0].Reason != UnresolvedVersion || r.Checks[1].Status != NotApplicable {
		t.Errorf("checks = %+v", r.Checks)
	}
}

type fakeProvenance struct {
	status ProvenanceStatus
	err    error
}

func (f fakeProvenance) Provenance(context.Context, domain.Package) (Provenance, error) {
	return Provenance{Status: f.status}, f.err
}

func TestEmergencyExemption(t *testing.T) {
	p := pkg(t, "pkg:pypi/demo@1.2.4", "demo", nil)
	kev := matching.Fix{AdvisoryID: "TEST-1", FixedIn: "1.2.4", Rating: domain.RatingHigh, KEV: &matching.KEVEntry{CVE: "CVE-2026-0001"}}
	critical := matching.Fix{AdvisoryID: "TEST-2", FixedIn: "1.2.3", Rating: domain.RatingCritical}
	high := matching.Fix{AdvisoryID: "TEST-3", FixedIn: "1.2.4", Rating: domain.RatingHigh}
	old := matching.Fix{AdvisoryID: "TEST-4", FixedIn: "0.9", Rating: domain.RatingCritical}
	verified := fakeProvenance{status: ProvenanceVerified}

	for _, c := range []struct {
		name     string
		fixes    []matching.Fix
		edit     func(*Options)
		status   Status
		blockers []Blocker
		advisory domain.AdvisoryID // empty: no exemption assessed
	}{
		{"kev fix", []matching.Fix{kev}, nil, Exempt, nil, "TEST-1"},
		{"critical fix, one release later", []matching.Fix{critical}, nil, Exempt, nil, "TEST-2"},
		{"qualifying fix preferred", []matching.Fix{old, kev}, nil, Exempt, nil, "TEST-1"},
		{"only high", []matching.Fix{high}, nil, Violation, nil, ""},
		{"no fix", nil, nil, Violation, nil, ""},
		{"fixed long ago", []matching.Fix{old}, nil, Violation, []Blocker{BlockerOlderFix}, "TEST-4"},
		{
			"production provenance", []matching.Fix{kev}, func(o *Options) { o.Provenance = nil },
			Violation, []Blocker{BlockerProvenanceUnknown}, "TEST-1",
		},
		{
			"no attestation", []matching.Fix{kev}, func(o *Options) { o.Provenance = fakeProvenance{status: ProvenanceUnverified} },
			Violation, []Blocker{BlockerProvenanceUnverified}, "TEST-1",
		},
		{
			"attestation that is only claimed", []matching.Fix{kev}, func(o *Options) {
				o.Provenance = fakeProvenance{status: ProvenanceClaimed}
			},
			Violation, []Blocker{BlockerProvenanceClaimed}, "TEST-1",
		},
		{
			"undefined provenance answer", []matching.Fix{kev}, func(o *Options) { o.Provenance = fakeProvenance{} },
			Violation, []Blocker{BlockerProvenanceUnknown}, "TEST-1",
		},
		{
			"stale advisories", []matching.Fix{kev}, func(o *Options) { o.AdvisoriesCurrent = false },
			Violation, []Blocker{BlockerAdvisoryData}, "TEST-1",
		},
		{
			"matching did not run", []matching.Fix{kev}, func(o *Options) { o.Match = nil },
			Violation, []Blocker{BlockerAdvisoryData}, "TEST-1",
		},
		{
			"malicious", []matching.Fix{kev}, func(o *Options) {
				o.Match = &matching.Result{Findings: []domain.Finding{{Kind: domain.FindingMalicious, Package: p}}}
			}, Violation, []Blocker{BlockerMalicious}, "TEST-1",
		},
		{
			"undetermined advisory", []matching.Fix{kev}, func(o *Options) {
				o.Match = &matching.Result{Undetermined: []matching.Undetermined{{Package: *p}}}
			}, Violation, []Blocker{BlockerUndetermined}, "TEST-1",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := options(index(map[string]time.Duration{"demo@1.2.4": day, "demo@1.2.3": 2 * day}))
			o.Provenance = verified
			o.Fixes = func(context.Context, domain.Package) ([]matching.Fix, error) { return c.fixes, nil }
			if c.edit != nil {
				c.edit(&o)
			}
			got := one(t, p, o)
			if got.Status != c.status || (got.Exemption != nil) != (c.advisory != "") {
				t.Fatalf("got %s, exemption %+v", got.Status, got.Exemption)
			}
			if x := got.Exemption; x != nil && (x.Fix.AdvisoryID != c.advisory || !slices.Equal(x.Blockers, c.blockers)) {
				t.Errorf("fix %s blockers %v, want %s %v", x.Fix.AdvisoryID, x.Blockers, c.advisory, c.blockers)
			}
		})
	}
}

// TestGoFixSpelling: advisories write Go versions without "v" and
// "+incompatible", the index keeps both.
func TestGoFixSpelling(t *testing.T) {
	o := options(index(map[string]time.Duration{"example.com/a@v4.0.1+incompatible": day}))
	o.Provenance = fakeProvenance{status: ProvenanceVerified}
	o.Fixes = func(context.Context, domain.Package) ([]matching.Fix, error) {
		return []matching.Fix{{AdvisoryID: "TEST-1", FixedIn: "4.0.1", Rating: domain.RatingCritical}}, nil
	}
	if got := one(t, pkg(t, "pkg:golang/example.com/a@v4.0.1%2Bincompatible", "example.com/a", nil), o); got.Status != Exempt {
		t.Errorf("got %s %+v", got.Status, got.Exemption)
	}
}

func TestErrors(t *testing.T) {
	g := buildGraph(t, pkg(t, "pkg:pypi/demo@1.0", "demo", nil))
	boom := errors.New("boom")
	recent := index(map[string]time.Duration{"demo@1.0": day})
	kev := func(context.Context, domain.Package) ([]matching.Fix, error) {
		return []matching.Fix{{AdvisoryID: "TEST-1", FixedIn: "1.0", Rating: domain.RatingCritical}}, nil
	}
	for name, edit := range map[string]func(*Options){
		"lookup": func(o *Options) {
			o.Lookup = func(context.Context, domain.Ecosystem, string, string, time.Time) (releaseindex.Result, error) {
				return releaseindex.Result{}, boom
			}
		},
		"fixes": func(o *Options) {
			o.Fixes = func(context.Context, domain.Package) ([]matching.Fix, error) { return nil, boom }
		},
		"provenance": func(o *Options) { o.Fixes, o.Provenance = kev, fakeProvenance{err: boom} },
	} {
		o := options(recent)
		edit(&o)
		if _, err := Evaluate(t.Context(), g, nil, o); !errors.Is(err, boom) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := Evaluate(t.Context(), g, nil, Options{Now: now}); err == nil {
		t.Error("zero minimum age accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Evaluate(ctx, g, nil, options(recent)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// TestListedIndex: an index that lists every version knows that a listed
// version is older however old the snapshot is, and nothing about a version
// that is not listed.
func TestListedIndex(t *testing.T) {
	cov := &storage.ReleaseCoverage{Source: "release-index/test", From: now.Add(-30 * day), To: now.Add(-40 * time.Hour), Listed: true}
	o := options(func(_ context.Context, _ domain.Ecosystem, name, _ string, _ time.Time) (releaseindex.Result, error) {
		if name == "listed" {
			return releaseindex.Result{Status: releaseindex.Older, Coverage: cov}, nil
		}
		return releaseindex.Result{Status: releaseindex.Unknown, Reason: releaseindex.NotListed, Coverage: cov}, nil
	})
	o.MinAge = day // the snapshot is older than the whole cooldown
	if got := one(t, pkg(t, "pkg:cargo/listed@1.0.0", "listed", nil), o); got.Status != Older {
		t.Errorf("listed: %s %s, want older", got.Status, got.Reason)
	}
	if got := one(t, pkg(t, "pkg:cargo/absent@1.0.0", "absent", nil), o); got.Status != Unknown || got.Reason != NotListed {
		t.Errorf("absent: %s %s, want unknown not_listed", got.Status, got.Reason)
	}
}

// TestCheckVersion: a version outside the graph is judged like one in it,
// but without findings and without the emergency exemption.
func TestCheckVersion(t *testing.T) {
	o := options(index(map[string]time.Duration{"acme@2.0.0": day}))
	for version, want := range map[string]Status{"1.0.0": Older, "2.0.0": Violation} {
		p := pkg(t, "pkg:npm/acme@"+version, "acme", nil)
		c, err := CheckVersion(t.Context(), *p, o)
		if err != nil || c.Status != want || c.Version != version || len(c.Findings) != 0 || c.Exemption != nil {
			t.Errorf("%s: %+v, %v", version, c, err)
		}
		if c.Published.IsZero() != (want != Violation) {
			t.Errorf("%s: published %v", version, c.Published)
		}
		if in := one(t, p, o); in.Status != c.Status || in.Reason != c.Reason {
			t.Errorf("%s: in the graph %s %s, alone %s %s", version, in.Status, in.Reason, c.Status, c.Reason)
		}
	}
	p := pkg(t, "pkg:npm/acme@1.0.0", "acme", nil)
	if _, err := CheckVersion(t.Context(), *p, Options{}); err == nil {
		t.Error("no error without a minimum age")
	}
	boom := errors.New("boom")
	o.Lookup = func(context.Context, domain.Ecosystem, string, string, time.Time) (releaseindex.Result, error) {
		return releaseindex.Result{}, boom
	}
	if _, err := CheckVersion(t.Context(), *p, o); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}
