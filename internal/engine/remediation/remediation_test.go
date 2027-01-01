// SPDX-License-Identifier: AGPL-3.0-or-later

package remediation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// The packages, advisories and dates in these tests are synthetic.

const day = 24 * time.Hour

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

type source struct {
	advs []*domain.Advisory
	err  error
}

func (s source) AdvisoriesByPackage(_ context.Context, eco domain.Ecosystem, name string) ([]*domain.Advisory, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []*domain.Advisory
	for _, a := range s.advs {
		if slices.ContainsFunc(a.Affected, func(af domain.Affected) bool {
			return af.Ecosystem == eco && domain.PackageNameKey(eco, af.Name) == domain.PackageNameKey(eco, name)
		}) {
			out = append(out, a)
		}
	}
	return out, nil
}

// adv is an advisory with one range per "introduced,fixed" text; without a
// fixed version the range has no end. "<=" before the end makes it the last
// affected version.
func adv(id string, eco domain.Ecosystem, name string, ranges ...string) *domain.Advisory {
	a := &domain.Advisory{
		ID: domain.AdvisoryID(id), Affected: []domain.Affected{{Ecosystem: eco, Name: name}},
		Provenance: domain.Provenance{Source: "osv-direct/test", FetchedAt: now},
	}
	rt := domain.RangeSemver
	if eco == domain.EcosystemPyPI || eco == domain.EcosystemGitHubActions {
		rt = domain.RangeEcosystem
	}
	for _, r := range ranges {
		from, to, _ := strings.Cut(r, ",")
		ev := []domain.RangeEvent{{Introduced: from}}
		if last, ok := strings.CutPrefix(to, "<="); ok {
			ev = append(ev, domain.RangeEvent{LastAffected: last})
		} else if to != "" {
			ev = append(ev, domain.RangeEvent{Fixed: to})
		}
		a.Affected[0].Ranges = append(a.Affected[0].Ranges, domain.Range{Type: rt, Events: ev})
	}
	return a
}

// gitFix adds a fixing commit.
func gitFix(a *domain.Advisory) *domain.Advisory {
	a.Affected[0].Ranges = append(a.Affected[0].Ranges, domain.Range{
		Type: domain.RangeGit, Repo: "https://git.example/acme", Events: []domain.RangeEvent{{Introduced: "0"}, {Fixed: strings.Repeat("a", 40)}},
	})
	return a
}

type spec struct {
	purl, name string
	rel        domain.Relationship
	files      []string
	deps       []int
}

func build(t testing.TB, specs ...spec) *graph.Graph {
	t.Helper()
	return merge(t, specs)
}

// merge builds the graph of several files, each parsed on its own.
func merge(t testing.TB, files ...[]spec) *graph.Graph {
	t.Helper()
	var results []*domain.ParseResult
	for _, specs := range files {
		results = append(results, parsed(t, specs))
	}
	g, err := graph.Build(results...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func parsed(t testing.TB, specs []spec) *domain.ParseResult {
	t.Helper()
	dg := domain.NewDependencyGraph()
	keys := make([]string, len(specs))
	for i, s := range specs {
		var locs []domain.Location
		for _, f := range s.files {
			locs = append(locs, domain.Location{Path: f, Line: i + 1})
		}
		p, err := domain.NewPackage(s.purl, s.name, domain.ScopeProd, s.rel, locs...)
		if err != nil {
			t.Fatal(err)
		}
		if keys[i], err = dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
		if s.rel == domain.RelationshipDirect {
			if err := dg.AddRoot(keys[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, s := range specs {
		for _, d := range s.deps {
			if err := dg.AddEdge(keys[i], keys[d]); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &domain.ParseResult{Graph: dg}
}

func plan(t *testing.T, g *graph.Graph, opts Options, advs ...*domain.Advisory) []Advice {
	t.Helper()
	src := source{advs: advs}
	m, err := matching.Match(t.Context(), src, g, nil, matching.Options{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := Plan(t.Context(), src, m, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ages answers the cooldown question from a table of ages. Versions that
// are not in it are old.
func ages(m map[string]time.Duration, reasons map[string]cooldown.Reason) Options {
	return Options{MinAge: 3 * day, CheckAge: func(_ context.Context, p domain.Package) (cooldown.Check, error) {
		c := cooldown.Check{Version: p.Version, Status: cooldown.Older}
		if a, ok := m[p.Version]; ok && a < 3*day {
			c.Status, c.Published = cooldown.Violation, now.Add(-a)
		}
		if r, ok := reasons[p.Version]; ok {
			c.Status, c.Reason = cooldown.Unknown, r
		}
		return c, nil
	}}
}

// rejections is a short form of the rejected versions.
func rejections(a *Advice) string {
	var out []string
	for _, r := range a.Rejected {
		out = append(out, r.Version+" "+string(r.Reason))
	}
	return strings.Join(out, ", ")
}

func TestPlanChoosesVersion(t *testing.T) {
	const (
		npm   = domain.EcosystemNPM
		pypi  = domain.EcosystemPyPI
		gomod = domain.EcosystemGo
		cargo = domain.EcosystemCratesIO
	)
	withdrawn := adv("TEST-GONE", npm, "acme", "1.0.0,9.0.0")
	withdrawn.Withdrawn = now
	for _, tt := range []struct {
		name         string
		purl, pkg    string
		advs         []*domain.Advisory
		opts         Options
		status       Status
		safe, target string
		change       Change
		rejected     string
	}{
		{
			name: "one advisory", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.2")},
			status: Recommended, safe: "1.0.2", target: "1.0.2", change: ChangePatch,
		},
		{
			// TEST-2 does not affect the installed version, so it has no
			// finding, but it affects the version that fixes TEST-1.
			name: "advisory without a finding", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.1.0"), adv("TEST-2", npm, "acme", "1.1.0,1.2.0")},
			status: Recommended, safe: "1.2.0", target: "1.2.0", change: ChangeMinor, rejected: "1.1.0 affected",
		},
		{
			name: "fix of every branch", purl: "pkg:npm/acme@1.5.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.2.0", "1.3.0,1.5.1", "2.0.0,2.0.3")},
			status: Recommended, safe: "1.5.1", target: "1.5.1", change: ChangePatch,
		},
		{
			name: "malicious target", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{
				adv("TEST-1", npm, "acme", "0,1.0.1"), adv("TEST-2", npm, "acme", "0,2.0.0"), adv("MAL-2026-1", npm, "acme", "1.0.1,1.0.2"),
			},
			status: Recommended, safe: "2.0.0", target: "2.0.0", change: ChangeMajor, rejected: "1.0.1 malicious, 1.0.2 affected",
		},
		{
			name: "undetermined", purl: "pkg:pypi/acme@1.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", pypi, "acme", "0,1.1"), gitFix(adv("TEST-2", pypi, "acme"))},
			status: NoneUsable, rejected: "1.1 undetermined",
		},
		{
			name: "unreadable range next to a git range", purl: "pkg:pypi/acme@1.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", pypi, "acme", "0,1.1"), gitFix(adv("TEST-2", pypi, "acme", "0,?"))},
			status: NoneUsable, rejected: "1.1 undetermined",
		},
		{
			name: "git range next to the versions", purl: "pkg:pypi/acme@1.0", pkg: "acme",
			advs:   []*domain.Advisory{gitFix(adv("TEST-1", pypi, "acme", "0,1.1"))},
			status: Recommended, safe: "1.1", target: "1.1", change: ChangeMinor,
		},
		{
			name: "withdrawn advisories do not count", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.2"), withdrawn},
			status: Recommended, safe: "1.0.2", target: "1.0.2", change: ChangePatch,
		},
		{
			name: "no fix", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0")}, status: NoFix,
		},
		{
			// The version after the last affected one is not known.
			name: "last affected only", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,<=1.4.0")}, status: NoFix,
		},
		{
			name: "fix below the installed version", purl: "pkg:npm/acme@2.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.1", "2.0.0")}, status: NoFix,
		},
		{
			name: "commit only", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{gitFix(adv("TEST-1", npm, "acme", "0"))}, status: CommitsOnly,
		},
		{
			name: "one advisory without a fix", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.2"), adv("TEST-2", npm, "acme", "0")},
			status: NoneUsable, rejected: "1.0.2 affected",
		},
		{
			name: "pre-release", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,2.0.0-rc.1"), adv("TEST-2", npm, "acme", "0,1.9.0")},
			status: NoneUsable, rejected: "1.9.0 affected, 2.0.0-rc.1 prerelease",
		},
		{
			name: "pre-release installed", purl: "pkg:npm/acme@2.0.0-beta.1", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", npm, "acme", "0,2.0.0-rc.1")},
			status: Recommended, safe: "2.0.0-rc.1", target: "2.0.0-rc.1", change: ChangePatch,
		},
		{
			name: "PyPI order", purl: "pkg:pypi/acme@1.9", pkg: "acme",
			advs:   []*domain.Advisory{adv("TEST-1", pypi, "acme", "0,1.10"), adv("TEST-2", pypi, "acme", "0,1.9.post1")},
			status: Recommended, safe: "1.10", target: "1.10", change: ChangeMinor, rejected: "1.9.post1 affected",
		},
		{
			name: "Go adds the v", purl: "pkg:golang/example.com/acme@v1.0.0", pkg: "example.com/acme",
			advs:   []*domain.Advisory{adv("TEST-1", gomod, "example.com/acme", "0,1.2.0")},
			status: Recommended, safe: "v1.2.0", target: "v1.2.0", change: ChangeMinor,
		},
		{
			name: "Go incompatible", purl: "pkg:golang/example.com/acme@v2.0.0%2Bincompatible", pkg: "example.com/acme",
			advs:   []*domain.Advisory{adv("TEST-1", gomod, "example.com/acme", "0,2.1.0")},
			status: Recommended, safe: "v2.1.0+incompatible", target: "v2.1.0+incompatible", change: ChangeMinor,
		},
		{
			name: "Go major version has another path", purl: "pkg:golang/example.com/acme@v1.0.0", pkg: "example.com/acme",
			advs:   []*domain.Advisory{adv("TEST-1", gomod, "example.com/acme", "0,2.0.0")},
			status: NoneUsable, rejected: "v2.0.0 other_module",
		},
		{
			name: "short versions of actions", purl: "pkg:github/acme/setup@v2.0.0", pkg: "acme/setup",
			advs:   []*domain.Advisory{adv("TEST-1", domain.EcosystemGitHubActions, "acme/setup", "0,3")},
			status: Recommended, safe: "3", target: "3", change: ChangeMajor,
		},
		{
			name: "cooldown", purl: "pkg:cargo/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", cargo, "acme", "0,1.0.1", "2.0.0,2.0.1")},
			opts: ages(map[string]time.Duration{"1.0.1": day}, nil), status: Recommended,
			safe: "1.0.1", target: "2.0.1", change: ChangeMajor, rejected: "1.0.1 release_cooldown",
		},
		{
			name: "missing from the index", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.1")},
			opts: ages(nil, map[string]cooldown.Reason{"1.0.1": cooldown.NotListed}), status: NoneUsable,
			safe: "1.0.1", rejected: "1.0.1 not_listed",
		},
		{
			name: "age unknown", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.1", "2.0.0,2.0.1")},
			opts: ages(nil, map[string]cooldown.Reason{"1.0.1": cooldown.NoIndex, "2.0.1": cooldown.NoIndex}), status: AgeUnknown,
			safe: "1.0.1", target: "1.0.1", change: ChangePatch,
		},
		{
			name: "age of a higher version known", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.1", "2.0.0,2.0.1")},
			opts: ages(nil, map[string]cooldown.Reason{"1.0.1": cooldown.UnresolvedVersion}), status: Recommended,
			safe: "1.0.1", target: "2.0.1", change: ChangeMajor, rejected: "1.0.1 age_unknown",
		},
		{
			// Unknown is better than too new, and is shown as unknown.
			name: "too new, then unknown", purl: "pkg:npm/acme@1.0.0", pkg: "acme",
			advs: []*domain.Advisory{adv("TEST-1", npm, "acme", "0,1.0.1", "2.0.0,2.0.1", "3.0.0,3.0.1")},
			opts: ages(map[string]time.Duration{"1.0.1": day, "3.0.1": day}, map[string]cooldown.Reason{"2.0.1": cooldown.UnresolvedVersion}),
			safe: "1.0.1", target: "2.0.1", status: AgeUnknown, change: ChangeMajor, rejected: "1.0.1 release_cooldown",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			if opts.CheckAge == nil {
				opts = ages(nil, nil)
			}
			g := build(t, spec{purl: tt.purl, name: tt.pkg, rel: domain.RelationshipDirect, files: []string{"lock"}})
			out := plan(t, g, opts, tt.advs...)
			if len(out) != 1 {
				t.Fatalf("%d advices", len(out))
			}
			a := &out[0]
			if a.Status != tt.status || a.MinimumSafe != tt.safe || a.Target != tt.target || a.Change != tt.change || rejections(a) != tt.rejected {
				t.Errorf("status %s safe %q target %q change %q rejected %q", a.Status, a.MinimumSafe, a.Target, a.Change, rejections(a))
			}
			if len(a.Findings) == 0 || len(a.Advisories) == 0 {
				t.Errorf("findings %v advisories %v", a.Findings, a.Advisories)
			}
		})
	}
}

func acme(t testing.TB, files ...string) *graph.Graph {
	t.Helper()
	return build(t, spec{purl: "pkg:npm/acme@1.0.0", name: "acme", rel: domain.RelationshipDirect, files: files})
}

// TestPlanWaiting: when every safe version is too new, the first moment at
// which one leaves the cooldown is given, and no target.
// A bound that is not a version can decide whether a version is affected,
// but nobody can install it, so it is never suggested in any form.
func TestPlanNeverSuggestsInvalidBound(t *testing.T) {
	for _, tt := range []struct {
		eco                      domain.Ecosystem
		purl, name, bound, valid string
		target                   string
	}{
		{domain.EcosystemGo, "pkg:golang/example.com/acme@v18.9.0%2Bincompatible", "example.com/acme", "19.03.9", "", ""},
		{domain.EcosystemGo, "pkg:golang/example.com/acme@v1.0.0", "example.com/acme", "1.07.1", "1.8.0", "v1.8.0"},
		{domain.EcosystemGo, "pkg:golang/example.com/acme@v1.0.0", "example.com/acme", "1.0.25.1", "1.1.0", "v1.1.0"},
		{domain.EcosystemGo, "pkg:golang/example.com/acme@v1.0.0", "example.com/acme", "1.10-rc2", "1.11.0", "v1.11.0"},
		{domain.EcosystemGo, "pkg:golang/example.com/acme@v1.0.0", "example.com/acme", "1.0.6+security-01", "1.0.7", "v1.0.7"},
		{domain.EcosystemNPM, "pkg:npm/acme@1.0.0", "acme", "13.0", "13.0.1", "13.0.1"},
		{domain.EcosystemNPM, "pkg:npm/acme@1.0.0", "acme", "1.6.0b1", "1.6.1", "1.6.1"},
		{domain.EcosystemCratesIO, "pkg:cargo/acme@0.1.0", "acme", "0.65", "0.65.1", "0.65.1"},
		{domain.EcosystemPyPI, "pkg:pypi/acme@0.1", "acme", "0.9.3.5ubuntu3", "", ""},
		{domain.EcosystemPyPI, "pkg:pypi/acme@0.1", "acme", "2.6.0-NA", "2.6.1", "2.6.1"},
	} {
		t.Run(tt.bound, func(t *testing.T) {
			advs := []*domain.Advisory{adv("TEST-1", tt.eco, tt.name, "0,"+tt.bound)}
			if tt.valid != "" {
				advs = append(advs, adv("TEST-2", tt.eco, tt.name, "0,"+tt.valid))
			}
			if tt.eco != domain.EcosystemPyPI {
				advs[0].Affected[0].Ranges[0].Type = domain.RangeEcosystem
			}
			g := build(t, spec{purl: tt.purl, name: tt.name, rel: domain.RelationshipDirect, files: []string{"lock"}})
			out := plan(t, g, ages(nil, nil), advs...)
			if len(out) != 1 {
				t.Fatalf("%d advices", len(out))
			}
			a, want := &out[0], Recommended
			if tt.target == "" {
				want = NoFix
			}
			// A rejected version would mean that the bound was a candidate.
			if a.Status != want || a.Target != tt.target || a.MinimumSafe != tt.target || len(a.Rejected) != 0 {
				t.Errorf("status %s safe %q target %q rejected %q", a.Status, a.MinimumSafe, a.Target, rejections(a))
			}
		})
	}
}

func TestPlanWaiting(t *testing.T) {
	out := plan(t, acme(t, "lock"), ages(map[string]time.Duration{"1.0.1": day, "2.0.1": 2 * day}, nil),
		adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1", "2.0.0,2.0.1"))
	if a := out[0]; a.Status != Waiting || a.Target != "" || a.MinimumSafe != "1.0.1" || !a.AvailableAfter.Equal(now.Add(day)) || len(a.Rejected) != 2 {
		t.Errorf("%+v", a)
	}
}

// TestPlanCooldownOff: without a cooldown the age stays visibly unchecked.
func TestPlanCooldownOff(t *testing.T) {
	out := plan(t, acme(t, "lock"), Options{}, adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1"))
	if a := out[0]; a.Status != AgeUnknown || a.Target != "1.0.1" || a.Age.Status != "" {
		t.Errorf("%+v", a)
	}
}

// TestPlanMalicious: a malicious version is not something to upgrade away
// from, even when another advisory publishes a fix.
func TestPlanMalicious(t *testing.T) {
	out := plan(t, acme(t, "lock"), ages(nil, nil),
		adv("MAL-2026-1", domain.EcosystemNPM, "acme", "1.0.0,1.0.1"), adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1"))
	if len(out) != 1 || out[0].Status != Malicious || out[0].Target != "" || len(out[0].Findings) != 2 {
		t.Errorf("%+v", out)
	}
}

// TestPlanIncompleteData: without all advisories of the ecosystem no
// version is called safe.
func TestPlanIncompleteData(t *testing.T) {
	opts := ages(nil, nil)
	opts.Incomplete = func(e domain.Ecosystem) bool { return e == domain.EcosystemNPM }
	out := plan(t, acme(t, "lock"), opts, adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1"))
	if a := out[0]; a.Status != DataIncomplete || a.Target != "" || a.MinimumSafe != "" {
		t.Errorf("%+v", a)
	}
}

// TestPlanPerFile: one advice per file, each with its own findings.
func TestPlanPerFile(t *testing.T) {
	out := plan(t, acme(t, "a/lock", "b/lock"), ages(nil, nil),
		adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1"), adv("TEST-2", domain.EcosystemNPM, "acme", "0,1.0.1"))
	if len(out) != 2 || out[0].Location.Path == out[1].Location.Path {
		t.Fatalf("%+v", out)
	}
	for _, a := range out {
		if len(a.Findings) != 2 || !slices.Equal(a.Advisories, []domain.AdvisoryID{"TEST-1", "TEST-2"}) {
			t.Errorf("%s: findings %v advisories %v", a.Location.Path, a.Findings, a.Advisories)
		}
	}
	if slices.Contains(out[1].Findings, out[0].Findings[0]) {
		t.Error("a finding belongs to two files")
	}
}

func TestPlanErrors(t *testing.T) {
	src := source{advs: []*domain.Advisory{adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1")}}
	m, err := matching.Match(t.Context(), src, acme(t, "lock"), nil, matching.Options{})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if _, err := Plan(t.Context(), source{err: boom}, m, Options{}); !errors.Is(err, boom) {
		t.Errorf("source: %v", err)
	}
	fail := func(context.Context, domain.Package) (cooldown.Check, error) { return cooldown.Check{}, boom }
	if _, err := Plan(t.Context(), src, m, Options{CheckAge: fail}); !errors.Is(err, boom) {
		t.Errorf("age: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Plan(ctx, src, m, Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// TestPlanExistence: a version that a complete list of the registry lacks is
// not suggested, also without a cooldown. Anything less stays unknown.
func TestPlanExistence(t *testing.T) {
	crate := func(files ...string) *graph.Graph {
		return build(t, spec{purl: "pkg:cargo/acme@1.0.0", name: "acme", rel: domain.RelationshipDirect, files: files})
	}
	advisory := adv("TEST-1", domain.EcosystemCratesIO, "acme", "0,1.0.1", "2.0.0,2.0.1")
	listed := func(versions ...string) func(context.Context, domain.Ecosystem, string, string) (releaseindex.Existence, error) {
		return func(_ context.Context, _ domain.Ecosystem, _, v string) (releaseindex.Existence, error) {
			if slices.Contains(versions, v) {
				return releaseindex.Existence{Presence: releaseindex.Present, AsOf: now}, nil
			}
			return releaseindex.Existence{Presence: releaseindex.Absent, AsOf: now}, nil
		}
	}
	for name, cooled := range map[string]bool{"cooldown": true, "no cooldown": false} {
		opts, status := Options{}, AgeUnknown
		if cooled {
			opts, status = ages(nil, nil), Recommended
		}
		opts.Find = listed("1.0.1", "2.0.1")
		if a := plan(t, crate("Cargo.lock"), opts, advisory)[0]; a.Status != status || a.Target != "1.0.1" || a.Existence.Presence != releaseindex.Present || !a.Existence.AsOf.Equal(now) {
			t.Errorf("%s, listed: %+v", name, a)
		}
		opts.Find = listed("2.0.1")
		if a := plan(t, crate("Cargo.lock"), opts, advisory)[0]; a.Status != status || a.Target != "2.0.1" || rejections(&a) != "1.0.1 not_listed" {
			t.Errorf("%s, lowest missing: %+v", name, a)
		}
		opts.Find = listed()
		if a := plan(t, crate("Cargo.lock"), opts, advisory)[0]; a.Status != NoneUsable || a.Target != "" || a.Existence != (releaseindex.Existence{}) || rejections(&a) != "1.0.1 not_listed, 2.0.1 not_listed" {
			t.Errorf("%s, none listed: %+v", name, a)
		}
		opts.Find = nil
		if a := plan(t, crate("Cargo.lock"), opts, advisory)[0]; a.Target != "1.0.1" || a.Existence.Presence != releaseindex.NotKnown || a.Existence.Reason != releaseindex.NoIndex {
			t.Errorf("%s, no index: %+v", name, a)
		}
	}

	boom := errors.New("boom")
	m, err := matching.Match(t.Context(), source{advs: []*domain.Advisory{advisory}}, crate("Cargo.lock"), nil, matching.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Plan(t.Context(), source{advs: []*domain.Advisory{advisory}}, m, Options{Find: func(context.Context, domain.Ecosystem, string, string) (releaseindex.Existence, error) {
		return releaseindex.Existence{}, boom
	}}); !errors.Is(err, boom) {
		t.Errorf("error: %v", err)
	}
}

// TestPlanExistenceOtherRegistry: the index of the public registry says
// nothing about a file that uses another one.
func TestPlanExistenceOtherRegistry(t *testing.T) {
	dg := domain.NewDependencyGraph()
	for path, host := range map[string]string{"a/package-lock.json": "registry.npmjs.org", "b/package-lock.json": "npm.example.com"} {
		p, err := domain.NewPackage("pkg:npm/acme@1.0.0", "acme", domain.ScopeProd, domain.RelationshipDirect, domain.Location{Path: path, Line: 1})
		if err != nil {
			t.Fatal(err)
		}
		p.Resolved = "https://" + host + "/acme/-/acme-1.0.0.tgz"
		if _, err := dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	opts := ages(nil, nil)
	opts.Sources = &lockintegrity.Sources{}
	opts.Find = func(context.Context, domain.Ecosystem, string, string) (releaseindex.Existence, error) {
		return releaseindex.Existence{Presence: releaseindex.Present, AsOf: now}, nil
	}
	out := plan(t, g, opts, adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1"))
	if len(out) != 2 {
		t.Fatalf("%+v", out)
	}
	for _, a := range out {
		want := releaseindex.Existence{Presence: releaseindex.Present, AsOf: now}
		if strings.HasPrefix(a.Location.Path, "b/") {
			want = releaseindex.NothingKnown(OtherRegistry)
		}
		if a.Target != "1.0.1" || a.Existence != want {
			t.Errorf("%s: %+v", a.Location.Path, a.Existence)
		}
	}
}

// TestPlanYanked: a version that its publisher withdrew is not suggested,
// also without a cooldown, and an unknown state is not a reason against it.
func TestPlanYanked(t *testing.T) {
	g := build(t, spec{purl: "pkg:cargo/acme@1.0.0", name: "acme", rel: domain.RelationshipDirect, files: []string{"Cargo.lock"}})
	advisory := adv("TEST-1", domain.EcosystemCratesIO, "acme", "0,1.0.1", "2.0.0,2.0.1")
	for _, tt := range []struct {
		name           string
		known          bool
		yanked         []string
		young          map[string]time.Duration
		status         Status
		safe, target   string
		rejected       string
		yank           releaseindex.YankStatus
		available, off bool
	}{
		{name: "none", known: true, status: Recommended, safe: "1.0.1", target: "1.0.1", yank: releaseindex.NotYanked},
		{name: "lowest", known: true, yanked: []string{"1.0.1"}, status: Recommended, safe: "2.0.1", target: "2.0.1", rejected: "1.0.1 yanked", yank: releaseindex.NotYanked},
		{name: "lowest, no cooldown", known: true, yanked: []string{"1.0.1"}, off: true, status: AgeUnknown, safe: "2.0.1", target: "2.0.1", rejected: "1.0.1 yanked", yank: releaseindex.NotYanked},
		{name: "all", known: true, yanked: []string{"1.0.1", "2.0.1"}, status: NoneUsable, rejected: "1.0.1 yanked, 2.0.1 yanked"},
		{
			// The yanked version is not one to wait for.
			name: "the other too new", known: true, yanked: []string{"1.0.1"}, young: map[string]time.Duration{"1.0.1": day, "2.0.1": day},
			status: Waiting, safe: "2.0.1", rejected: "1.0.1 yanked, 2.0.1 release_cooldown", available: true,
		},
		{name: "unknown", yanked: []string{"1.0.1"}, status: Recommended, safe: "1.0.1", target: "1.0.1", yank: releaseindex.YankNotKnown},
	} {
		opts := ages(tt.young, nil)
		if tt.off {
			opts = Options{}
		}
		opts.Find = func(_ context.Context, _ domain.Ecosystem, _, v string) (releaseindex.Existence, error) {
			e := releaseindex.Existence{Presence: releaseindex.Present, AsOf: now, Yanked: releaseindex.NotYanked}
			if !tt.known {
				e.Yanked, e.YankedReason = releaseindex.YankNotKnown, releaseindex.NotRecorded
			} else if slices.Contains(tt.yanked, v) {
				e.Yanked = releaseindex.Yanked
			}
			return e, nil
		}
		a := plan(t, g, opts, advisory)[0]
		if a.Status != tt.status || a.MinimumSafe != tt.safe || a.Target != tt.target || rejections(&a) != tt.rejected || a.Existence.Yanked != tt.yank || a.AvailableAfter.IsZero() == tt.available {
			t.Errorf("%s: %+v", tt.name, a)
		}
	}
}

// TestPlanCooldownPerFile: the age of the public release holds for the file
// that uses the public registry, and not for the one that uses another.
func TestPlanCooldownPerFile(t *testing.T) {
	dg := domain.NewDependencyGraph()
	for path, host := range map[string]string{"a/package-lock.json": "registry.npmjs.org", "b/package-lock.json": "npm.example.com"} {
		p, err := domain.NewPackage("pkg:npm/acme@1.0.0", "acme", domain.ScopeProd, domain.RelationshipDirect, domain.Location{Path: path, Line: 1})
		if err != nil {
			t.Fatal(err)
		}
		p.Resolved = "https://" + host + "/acme/-/acme-1.0.0.tgz"
		if _, err := dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	sources := &lockintegrity.Sources{}
	for name, tt := range map[string]struct {
		published time.Duration // age of 1.0.1, 0 when it is not recent
		status    Status
		target    string
		rejected  string
	}{
		"old":     {status: Recommended, target: "1.0.1"},
		"too new": {published: day, status: Recommended, target: "2.0.1", rejected: "1.0.1 release_cooldown"},
	} {
		co := cooldown.Options{MinAge: 3 * day, Now: now, Sources: sources, Lookup: func(_ context.Context, _ domain.Ecosystem, _, v string, _ time.Time) (releaseindex.Result, error) {
			cov := &storage.ReleaseCoverage{Listed: true}
			if v == "1.0.1" && tt.published > 0 {
				return releaseindex.Result{Status: releaseindex.Published, Published: now.Add(-tt.published), Coverage: cov}, nil
			}
			return releaseindex.Result{Status: releaseindex.Older, Coverage: cov}, nil
		}}
		out := plan(t, g, Options{
			MinAge: co.MinAge, Sources: sources,
			CheckAge: func(ctx context.Context, p domain.Package) (cooldown.Check, error) {
				return cooldown.CheckVersion(ctx, p, co)
			},
			Find: func(_ context.Context, _ domain.Ecosystem, _, _ string) (releaseindex.Existence, error) {
				return releaseindex.Existence{Presence: releaseindex.Present, AsOf: now, Yanked: releaseindex.NotYanked}, nil
			},
		}, adv("TEST-1", domain.EcosystemNPM, "acme", "0,1.0.1", "2.0.0,2.0.1"))
		if len(out) != 2 {
			t.Fatalf("%s: %+v", name, out)
		}
		slices.SortFunc(out, func(x, y Advice) int { return strings.Compare(x.Location.Path, y.Location.Path) })
		a, b := out[0], out[1]
		if a.Status != tt.status || a.Target != tt.target || rejections(&a) != tt.rejected || a.Age.Status != cooldown.Older || a.Existence.Yanked != releaseindex.NotYanked {
			t.Errorf("%s, public registry: %+v", name, a)
		}
		if b.Status != AgeUnknown || b.Target != "1.0.1" || len(b.Rejected) != 0 || b.Age.Reason != cooldown.OtherRegistry || b.Existence != releaseindex.NothingKnown(OtherRegistry) {
			t.Errorf("%s, other registry: %+v", name, b)
		}
		if len(a.Package.Locations) != 2 || len(b.Package.Locations) != 2 {
			t.Errorf("%s: the package lost a file: %+v, %+v", name, a.Package.Locations, b.Package.Locations)
		}
	}
}
