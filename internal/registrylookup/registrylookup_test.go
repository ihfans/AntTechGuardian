// SPDX-License-Identifier: AGPL-3.0-or-later

package registrylookup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/npmregistry"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

var now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func pkg(name string, resolved ...string) *domain.Package {
	p := &domain.Package{Ecosystem: domain.EcosystemNPM, Name: name, Version: "1.0.0"}
	for i, r := range resolved {
		p.Origins = append(p.Origins, domain.Origin{Resolved: r, Location: domain.Location{Path: fmt.Sprintf("d%d/package-lock.json", i)}})
	}
	return p
}

func public(name string) string { return "https://registry.npmjs.org/" + name + "/-/x-1.0.0.tgz" }

func mustURL(t *testing.T, raw string) registryurl.URL {
	t.Helper()
	u, err := registryurl.ParseRegistry(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRules(t *testing.T) {
	const (
		ok       = releaseindex.Reason("")
		other    = releaseindex.OtherRegistry
		open     = releaseindex.RegistryNotRecorded
		internal = releaseindex.InternalPackage
	)
	pattern, err := pkgpattern.Parse(domain.EcosystemNPM, "@acme")
	if err != nil {
		t.Fatal(err)
	}
	npmrc := func(scope, url string) []domain.RegistryRef {
		return []domain.RegistryRef{{Ecosystem: domain.EcosystemNPM, Kind: domain.RegistryConfig, Scope: scope, URL: url}}
	}
	private := "https://npm.example.invalid/a/-/a-1.0.0.tgz"
	npmOnly := []string{"https://registry.npmjs.org"}
	for _, tt := range []struct {
		name       string
		pkgs       []*domain.Package
		configured []domain.RegistryRef
		declared   []string
		mirrors    []string
		ask        string
		want       releaseindex.Reason
	}{
		{name: "public", pkgs: []*domain.Package{pkg("a", public("a"))}, ask: "a", want: ok},
		{name: "public scope", pkgs: []*domain.Package{pkg("@b/a", public("@b/a"))}, ask: "@b/a", want: ok},
		{name: "yarn host", pkgs: []*domain.Package{pkg("a", "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc")}, ask: "a", want: ok},
		{name: "not in the scan", pkgs: []*domain.Package{pkg("a", public("a"))}, ask: "b", want: open},
		{name: "internal", pkgs: []*domain.Package{pkg("@Acme/a", public("@Acme/a"))}, ask: "@Acme/a", want: internal},
		{name: "other registry", pkgs: []*domain.Package{pkg("a", private)}, ask: "a", want: other},
		{name: "other registry in one file", pkgs: []*domain.Package{pkg("a", public("a"), private)}, ask: "a", want: other},
		{name: "other registry for one version", pkgs: []*domain.Package{pkg("a", public("a")), pkg("a", private)}, ask: "a", want: other},
		{name: "other registry, other case", pkgs: []*domain.Package{pkg("A", public("A")), pkg("a", private)}, ask: "A", want: other},
		{name: "git", pkgs: []*domain.Package{pkg("a", "git+ssh://git@example.invalid/a.git#"+strings.Repeat("0", 40))}, ask: "a", want: other},
		{name: "third-party mirror", pkgs: []*domain.Package{pkg("a", "https://registry.npmmirror.com/a/-/a-1.0.0.tgz")}, ask: "a", want: other},
		{name: "declared mirror", pkgs: []*domain.Package{pkg("a", private)}, mirrors: []string{"https://npm.example.invalid"}, ask: "a", want: other},
		{name: "file of another package", pkgs: []*domain.Package{pkg("a", public("b"))}, ask: "a", want: other},
		{name: "public host, other port", pkgs: []*domain.Package{pkg("a", "https://registry.npmjs.org:8443/a/-/a-1.0.0.tgz")}, ask: "a", want: other},
		{name: "not recorded", pkgs: []*domain.Package{pkg("a", "")}, ask: "a", want: open},
		{name: "no origin", pkgs: []*domain.Package{pkg("a")}, ask: "a", want: open},
		{name: "not recorded in one file", pkgs: []*domain.Package{pkg("a", public("a"), "")}, ask: "a", want: open},
		{name: "not recorded, declared", pkgs: []*domain.Package{pkg("a", "")}, declared: npmOnly, ask: "a", want: ok},
		{name: "not recorded, more declared", pkgs: []*domain.Package{pkg("a", "")}, declared: append(npmOnly, "https://npm.example.invalid"), ask: "a", want: open},
		{name: "declared does not free a private one", pkgs: []*domain.Package{pkg("a", private)}, declared: npmOnly, ask: "a", want: other},
		{name: "scope configured", pkgs: []*domain.Package{pkg("@b/a", public("@b/a"))}, configured: npmrc("@B", "https://npm.example.invalid/"), declared: npmOnly, ask: "@b/a", want: other},
		{name: "another scope configured", pkgs: []*domain.Package{pkg("@bc/a", public("@bc/a"))}, configured: npmrc("@b", "https://npm.example.invalid/"), ask: "@bc/a", want: ok},
		{name: "default configured", pkgs: []*domain.Package{pkg("a", public("a"))}, configured: npmrc("", "https://npm.example.invalid/"), ask: "a", want: other},
		{name: "public configured", pkgs: []*domain.Package{pkg("a", public("a"))}, configured: npmrc("", "https://registry.npmjs.org/"), ask: "a", want: ok},
		{name: "configured by a variable", pkgs: []*domain.Package{pkg("a", public("a"))}, configured: npmrc("", "${REGISTRY}"), ask: "a", want: other},
		{name: "unreadable configuration", pkgs: []*domain.Package{pkg("a", public("a"))}, configured: npmrc("", ""), ask: "a", want: other},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{Packages: tt.pkgs, Configured: tt.configured, Internal: []pkgpattern.Pattern{pattern}, Declared: map[domain.Ecosystem][]registryurl.URL{}}
			mirrors := lockintegrity.Mirrors{}
			for _, u := range tt.declared {
				in.Declared[domain.EcosystemNPM] = append(in.Declared[domain.EcosystemNPM], mustURL(t, u))
			}
			for _, u := range tt.mirrors {
				mirrors[domain.EcosystemNPM] = append(mirrors[domain.EcosystemNPM], mustURL(t, u))
			}
			in.Sources = lockintegrity.NewSources(mirrors, nil)
			if got := NewRules(in).Refusal(domain.EcosystemNPM, tt.ask); got != tt.want {
				t.Errorf("refusal = %q, want %q", got, tt.want)
			}
		})
	}
}

// fake is a registry that records which names it was told.
type fake struct {
	mu    sync.Mutex
	asked []string
	busy  int
	peak  int
	times func(ctx context.Context, name string) (map[string]time.Time, error)
}

func (f *fake) Times(ctx context.Context, name string) (map[string]time.Time, error) {
	f.mu.Lock()
	f.asked = append(f.asked, name)
	f.busy++
	f.peak = max(f.peak, f.busy)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.busy--
		f.mu.Unlock()
	}()
	return f.times(ctx, name)
}

func newSource(f *fake, pkgs []*domain.Package, change func(*Options)) *Source {
	o := Options{Registry: f, Name: "registry.test", Rules: NewRules(Input{Packages: pkgs}), Now: now}
	if change != nil {
		change(&o)
	}
	return New(o)
}

func publicPkgs(n int) []*domain.Package {
	out := make([]*domain.Package, n)
	for i := range out {
		name := fmt.Sprintf("p%03d", i)
		out[i] = pkg(name, public(name))
	}
	return out
}

func TestSource(t *testing.T) {
	published := now.Add(-time.Hour)
	f := &fake{times: func(_ context.Context, name string) (map[string]time.Time, error) {
		if name == "gone" {
			return nil, npmregistry.ErrNotFound
		}
		return map[string]time.Time{"1.0.0": published, "2.0.0": {}}, nil
	}}
	pkgs := []*domain.Package{pkg("a", public("a")), pkg("gone", public("gone")), pkg("private", "https://npm.example.invalid/x.tgz")}
	s := newSource(f, pkgs, nil)
	if err := s.Prefetch(t.Context(), pkgs); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, version string
		status        releaseindex.Status
		reason        releaseindex.Reason
	}{
		{"a", "1.0.0", releaseindex.Published, ""},
		{"a", "2.0.0", releaseindex.Unknown, releaseindex.LookupFailed},
		{"a", "3.0.0", releaseindex.Unknown, releaseindex.NotInRegistry},
		{"gone", "1.0.0", releaseindex.Unknown, releaseindex.NotInRegistry},
		{"private", "1.0.0", releaseindex.Unknown, releaseindex.OtherRegistry},
		{"unheard", "1.0.0", releaseindex.Unknown, releaseindex.RegistryNotRecorded},
	} {
		r, err := s.Lookup(t.Context(), tt.name, tt.version)
		if err != nil || r.Status != tt.status || r.Reason != tt.reason {
			t.Errorf("%s %s = %+v, %v", tt.name, tt.version, r, err)
		}
		if tt.status == releaseindex.Published && (!r.Published.Equal(published) || r.Source != "registry.test" || !r.ObservedAt.Equal(now)) {
			t.Errorf("%s = %+v", tt.name, r)
		}
	}
	slices.Sort(f.asked)
	if !slices.Equal(f.asked, []string{"a", "gone"}) {
		t.Errorf("the registry was told %v", f.asked)
	}
	if got, want := s.Stats(), (Stats{Sent: 2, Withheld: 1}); got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

// TestSourceLimits: whatever stops the lookups leaves versions unknown.
func TestSourceLimits(t *testing.T) {
	fail := func(context.Context, string) (map[string]time.Time, error) { return nil, errors.New("down") }
	slow := func(ctx context.Context, _ string) (map[string]time.Time, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	answer := func(context.Context, string) (map[string]time.Time, error) {
		time.Sleep(time.Millisecond)
		return map[string]time.Time{"1.0.0": now.Add(-1000 * time.Hour)}, nil
	}
	for _, tt := range []struct {
		name    string
		times   func(context.Context, string) (map[string]time.Time, error)
		change  func(*Options)
		reason  releaseindex.Reason // of the last package
		maxSent int
	}{
		{"unreachable", fail, func(o *Options) { o.Concurrency = 2 }, releaseindex.LookupFailed, maxFailures + 1},
		{"time", slow, func(o *Options) { o.MaxTime = 20 * time.Millisecond }, releaseindex.LookupLimit, DefaultConcurrency},
		{"packages", answer, func(o *Options) { o.MaxPackages = 10 }, releaseindex.LookupLimit, 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fake{times: tt.times}
			pkgs := publicPkgs(40)
			s := newSource(f, pkgs, tt.change)
			if err := s.Prefetch(t.Context(), pkgs); err != nil {
				t.Fatal(err)
			}
			r, err := s.Lookup(t.Context(), "p039", "1.0.0")
			if err != nil || r.Status != releaseindex.Unknown || r.Reason != tt.reason {
				t.Errorf("last = %+v, %v", r, err)
			}
			st := s.Stats()
			if len(f.asked) > tt.maxSent || st.Sent != len(f.asked) || st.Sent+st.Skipped != len(pkgs) || f.peak > DefaultConcurrency {
				t.Errorf("sent %d, peak %d, %+v", len(f.asked), f.peak, st)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &fake{times: slow}
	s := newSource(f, publicPkgs(3), nil)
	if err := s.Prefetch(ctx, publicPkgs(3)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "times.json")
	published := now.Add(-time.Hour)
	f := &fake{times: func(context.Context, string) (map[string]time.Time, error) {
		return map[string]time.Time{"1.0.0": published}, nil
	}}
	pkgs := []*domain.Package{pkg("a", public("a"))}
	scan := func(at time.Time, pkgs []*domain.Package, version string) (releaseindex.Result, Stats) {
		t.Helper()
		c, err := OpenCache(path, at)
		if err != nil {
			t.Fatal(err)
		}
		s := newSource(f, pkgs, func(o *Options) { o.Cache, o.Now = c, at })
		if err := s.Prefetch(t.Context(), pkgs); err != nil {
			t.Fatal(err)
		}
		r, err := s.Lookup(t.Context(), "a", version)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Save(); err != nil {
			t.Fatal(err)
		}
		return r, s.Stats()
	}
	if r, st := scan(now, pkgs, "1.0.0"); r.Status != releaseindex.Published || st.Sent != 1 {
		t.Fatalf("first: %+v %+v", r, st)
	}
	// Known for good; the evidence names the time of the answer.
	r, st := scan(now.Add(1000*time.Hour), pkgs, "1.0.0")
	if !r.Published.Equal(published) || !r.ObservedAt.Equal(now) || st != (Stats{Cached: 1}) {
		t.Errorf("second: %+v %+v", r, st)
	}
	// A missing version is asked for every time.
	newer := []*domain.Package{pkg("a", public("a"))}
	newer[0].Version = "2.0.0"
	for range 2 {
		if r, st := scan(now, newer, "2.0.0"); r.Reason != releaseindex.NotInRegistry || st.Sent != 1 {
			t.Errorf("missing: %+v %+v", r, st)
		}
	}
	// A name that became private is not answered from the cache either.
	if r, _ := scan(now, []*domain.Package{pkg("a", "https://npm.example.invalid/a.tgz")}, "1.0.0"); r.Reason != releaseindex.OtherRegistry {
		t.Errorf("private: %+v", r)
	}
	// A clock before the answer cannot trust it.
	if _, st := scan(now.Add(-time.Minute), pkgs, "1.0.0"); st.Sent != 1 {
		t.Errorf("clock went back: %+v", st)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := OpenCache(path, now)
	if _, ok := c.get("a", "1.0.0"); err == nil || ok {
		t.Errorf("broken cache: %v, %v", err, ok)
	}
	c.put("b", "1.0.0", entry{Published: published, Observed: now})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(path + ".tmp-*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

func FuzzParseCache(f *testing.F) {
	f.Add([]byte(`{"schema":1,"npm":{"a":{"1.0.0":{"published":"2020-01-01T00:00:00Z","observed":"2026-01-01T00:00:00Z"}}}}`))
	f.Add([]byte(`{"schema":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		npm, err := parseCache(bytes.NewReader(data), now)
		for name, versions := range npm {
			for v, e := range versions {
				if err != nil || e.Published.IsZero() || e.Published.After(now) {
					t.Fatalf("%q %q: %+v, %v", name, v, e, err)
				}
			}
		}
	})
}
