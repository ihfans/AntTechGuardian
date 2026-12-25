// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases/releasestest"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

var relNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func relClient() *inet.Client { return inet.New(inet.Options{Backoff: time.Millisecond, Retries: 1}) }

func goSource(t *testing.T, url string) releases.Source {
	t.Helper()
	s, err := releases.NewGo(releases.GoOptions{BaseURL: url, Client: relClient(), PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pypiSource(t *testing.T, url string) releases.Source {
	t.Helper()
	s, err := releases.NewPyPI(releases.PyPIOptions{URL: url, Client: relClient()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func updateRel(t *testing.T, path string, now time.Time, window time.Duration, srcs ...releases.Source) (*ReleasesReport, error) {
	t.Helper()
	return UpdateReleases(context.Background(), ReleasesOptions{
		Path: path, Sources: srcs, Window: window, Now: func() time.Time { return now },
	})
}

func TestUpdateReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	day := 24 * time.Hour
	idx := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/old", Version: "v1.0.0", Time: relNow.Add(-40 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-20 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v0.0.0-20261231000000-abcdefabcdef", Time: relNow.Add(-19 * day)},
		releasestest.GoEntry{Path: "example.com/b", Version: "v2.0.0", Time: relNow.Add(-2 * day)},
	)
	py := releasestest.NewPyPI(t,
		releasestest.PyPIEvent{Name: "Old", Version: "1.0", Action: "new release", Time: relNow.Add(-50 * day)},
		releasestest.PyPIEvent{Name: "Requests", Version: "2.40.0", Action: "new release", Time: relNow.Add(-day)},
		releasestest.PyPIEvent{Name: "Requests", Version: "2.40.0", Action: "add py3 file requests-2.40.0-py3-none-any.whl", Time: relNow.Add(-day)},
	)
	var progress int
	rep, err := UpdateReleases(context.Background(), ReleasesOptions{
		Path: path, Sources: []releases.Source{goSource(t, idx.URL), pypiSource(t, py.URL)},
		Window:   DefaultReleaseWindow,
		Now:      func() time.Time { return relNow },
		Progress: func(string, time.Time, int64) { progress++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Ecosystems) != 2 || progress == 0 {
		t.Fatalf("report = %+v, progress calls %d", rep, progress)
	}
	g := rep.Ecosystems[0]
	if g.Ecosystem != "Go" || g.Window != DefaultReleaseWindow || g.Resumed || g.Releases != 2 || g.Coverage.Scope != storage.ScopeTagged ||
		!g.Coverage.From.Equal(relNow.Add(-30*day)) || !g.Coverage.To.Equal(relNow.Add(-2*day)) {
		t.Fatalf("go = %+v", g)
	}
	p := rep.Ecosystems[1]
	if p.Ecosystem != "PyPI" || p.Releases != 1 || p.Coverage.Scope != storage.ScopeAll {
		t.Fatalf("pypi = %+v", p)
	}

	st, err := storage.Open(context.Background(), path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Release(context.Background(), "PyPI", "requests", "2.40.0"); !ok {
		t.Error("requests 2.40.0 missing (name must be normalized)")
	}
	if _, ok, _ := st.Release(context.Background(), "Go", "example.com/old", "v1.0.0"); ok {
		t.Error("release before the window stored")
	}
	meta, err := st.Metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	found := map[string]bool{}
	for _, s := range meta.Sources {
		found[s.Source] = true
	}
	if !found[releases.GoSourceName] || !found[releases.PyPISourceName] {
		t.Errorf("sources = %+v", meta.Sources)
	}
	lic := map[string]string{}
	for _, l := range meta.Licenses {
		lic[l.Source] = l.License
	}
	if lic[releases.GoSourceName] != "NOASSERTION" {
		t.Errorf("licenses = %+v", meta.Licenses)
	}

	// A day later: continued from the stored position, nothing read twice
	// beyond the inclusive boundary.
	idx.Add(releasestest.GoEntry{Path: "example.com/c", Version: "v0.1.0", Time: relNow.Add(time.Hour)})
	before := idx.Requests.Load()
	rep, err = updateRel(t, path, relNow.Add(day), DefaultReleaseWindow, goSource(t, idx.URL))
	if err != nil {
		t.Fatal(err)
	}
	g = rep.Ecosystems[0]
	if !g.Resumed || g.Releases != 3 || !g.Coverage.To.Equal(relNow.Add(time.Hour)) || !g.Coverage.From.Equal(relNow.Add(-29*day)) {
		t.Fatalf("resumed go = %+v", g)
	}
	if n := idx.Requests.Load() - before; n > 2 {
		t.Errorf("resume made %d requests, want at most 2", n)
	}

	// A longer window than stored cannot be continued: read again.
	rep, err = updateRel(t, path, relNow.Add(day), 45*day, goSource(t, idx.URL))
	if err != nil {
		t.Fatal(err)
	}
	if g = rep.Ecosystems[0]; g.Resumed || g.Releases != 4 {
		t.Fatalf("rebuilt go = %+v", g)
	}
}

// Without a window every ecosystem gets its own default, and a Go index
// that was built over a longer window is cut to it together with its
// recorded coverage.
func TestUpdateReleasesDefaultWindow(t *testing.T) {
	const day = 24 * time.Hour
	for eco, want := range map[string]time.Duration{"Go": 7 * day, "PyPI": 30 * day, "crates.io": 30 * day, "npm": 30 * day} {
		if got := ReleaseWindow(eco); got != want {
			t.Errorf("ReleaseWindow(%s) = %v, want %v", eco, got, want)
		}
	}

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-20 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.1.0", Time: relNow.Add(-8 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.2.0", Time: relNow.Add(-2 * day)},
	)
	py := releasestest.NewPyPI(t,
		releasestest.PyPIEvent{Name: "demo", Version: "1.0", Action: "new release", Time: relNow.Add(-20 * day)},
		releasestest.PyPIEvent{Name: "demo", Version: "1.1", Action: "new release", Time: relNow.Add(-day)},
	)
	update := func(window time.Duration) (goRep, pyRep ReleaseEcosystemReport) {
		t.Helper()
		rep, err := updateRel(t, path, relNow, window, goSource(t, idx.URL), pypiSource(t, py.URL))
		if err != nil {
			t.Fatal(err)
		}
		return rep.Ecosystems[0], rep.Ecosystems[1]
	}
	check := func(step string, e ReleaseEcosystemReport, window time.Duration, resumed bool, releases int64) {
		t.Helper()
		if e.Window != window || !e.Coverage.From.Equal(relNow.Add(-window)) || e.Resumed != resumed || e.Releases != releases {
			t.Errorf("%s: %+v, want window %v, resumed %v, %d releases", step, e, window, resumed, releases)
		}
	}
	lookup := func(version string, age time.Duration) releaseindex.Result {
		t.Helper()
		st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		r, err := releaseindex.Lookup(ctx, st, domain.EcosystemGo, "example.com/a", version, relNow.Add(-age))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// An explicit window holds for every ecosystem.
	g, p := update(30 * day)
	check("30d go", g, 30*day, false, 3)
	check("30d pypi", p, 30*day, false, 2)
	if r := lookup("v1.1.0", 14*day); r.Status != releaseindex.Published {
		t.Errorf("30d index: v1.1.0 = %+v, want published", r)
	}

	// The default cuts Go to 7 days. A version that was cut must not turn
	// into an old one for a cooldown that asks further back.
	g, p = update(0)
	check("default go", g, 7*day, true, 1)
	check("default pypi", p, 30*day, true, 2)
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		if r := lookup(v, 14*day); r.Status != releaseindex.Unknown || r.Reason != releaseindex.WindowTooShort {
			t.Errorf("default index: %s = %+v, want unknown (window too short)", v, r)
		}
		if r := lookup(v, 3*day); r.Status != releaseindex.Older {
			t.Errorf("default index: %s for 3 days = %+v, want older", v, r)
		}
	}

	// Going back to a longer window reads it again instead of claiming it.
	g, _ = update(30 * day)
	check("30d go again", g, 30*day, false, 3)
}

func TestUpdateReleasesFailureKeepsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-time.Hour)})
	if _, err := updateRel(t, path, relNow, 0, goSource(t, idx.URL)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	idx.Fail.Store(http.StatusInternalServerError)
	_, err = updateRel(t, path, relNow.Add(time.Hour), 0, goSource(t, idx.URL))
	if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || !errors.Is(err, releases.ErrNetwork) {
		t.Fatalf("err = %v, want DB_UPDATE_FAILED wrapping ErrNetwork", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("database changed by a failed update")
	}
}

func TestUpdateReleasesRejectsFutureTimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(time.Hour)})
	_, err := updateRel(t, path, relNow, 0, goSource(t, idx.URL))
	if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || !errors.Is(err, releases.ErrFeed) {
		t.Fatalf("err = %v, want DB_UPDATE_FAILED wrapping ErrFeed", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("database created by a failed update: %v", err)
	}
}

// stuckSource never advances its cursor.
type stuckSource struct{ releases.Source }

func (stuckSource) Next(context.Context, string) (releases.Page, error) {
	return releases.Page{Next: "same"}, nil
}
func (stuckSource) Start(context.Context, time.Time) (string, error) { return "same", nil }

func TestUpdateReleasesNoProgress(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t)
	_, err := updateRel(t, path, relNow, 0, stuckSource{goSource(t, idx.URL)})
	if !errors.Is(err, releases.ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed", err)
	}
}

func TestUpdateReleasesCancelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-time.Hour)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := UpdateReleases(ctx, ReleasesOptions{Path: path, Sources: []releases.Source{goSource(t, idx.URL)}, Now: func() time.Time { return relNow }})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, err := UpdateReleases(context.Background(), ReleasesOptions{Path: path}); err == nil {
		t.Error("update without sources accepted")
	}
}

func TestUpdateReleasesCrates(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), storage.FileName)
	day := 24 * time.Hour
	made := relNow.Add(-22 * time.Hour)
	versions := []releasestest.CrateVersion{
		{Name: "Synthetic_One", Version: "1.0.0", Time: made.Add(-300 * day)},
		{Name: "Synthetic_One", Version: "1.0.1", Time: made.Add(-2 * day), Yanked: true},
	}
	d := releasestest.NewCratesDump(t, made, versions...)
	src, err := releases.NewCrates(releases.CratesOptions{URL: d.URL, Client: relClient()})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(name, version string) releaseindex.Result {
		t.Helper()
		st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		r, err := releaseindex.Lookup(ctx, st, domain.EcosystemCratesIO, name, version, relNow.Add(-3*day))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	yanked := func(step, version string, want releaseindex.YankStatus) {
		t.Helper()
		st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if e, err := releaseindex.Find(ctx, st, domain.EcosystemCratesIO, "Synthetic_One", version); err != nil || e.Presence != releaseindex.Present || e.Yanked != want {
			t.Errorf("%s: %s = %+v, %v, want %s", step, version, e, err, want)
		}
	}

	rep, err := updateRel(t, path, relNow, 0, src)
	if err != nil {
		t.Fatal(err)
	}
	e := rep.Ecosystems[0]
	if e.Resumed || e.Releases != 1 || !e.Coverage.Listed || !e.Coverage.To.Equal(made) {
		t.Fatalf("first = %+v", e)
	}
	if r := lookup("synthetic-one", "1.0.1"); r.Status != releaseindex.Published {
		t.Errorf("recent version = %+v", r)
	}
	if r := lookup("Synthetic_One", "1.0.0"); r.Status != releaseindex.Older {
		t.Errorf("old version = %+v", r)
	}
	// Published after the dump was made: not old.
	if r := lookup("Synthetic_One", "1.0.2"); r.Status != releaseindex.Unknown || r.Reason != releaseindex.NotListed {
		t.Errorf("version after the dump = %+v", r)
	}

	// The same dump an hour later: nothing is lost, and the coverage still
	// ends when the dump was made.
	rep, err = updateRel(t, path, relNow.Add(time.Hour), 0, src)
	if err != nil {
		t.Fatal(err)
	}
	e = rep.Ecosystems[0]
	if !e.Resumed || e.Added != 0 || e.Releases != 1 || !e.Coverage.Listed || !e.Coverage.To.Equal(made) {
		t.Fatalf("unchanged = %+v", e)
	}
	if r := lookup("Synthetic_One", "1.0.0"); r.Status != releaseindex.Older {
		t.Errorf("old version after an unchanged dump = %+v", r)
	}

	yanked("unchanged dump", "1.0.0", releaseindex.NotYanked)
	yanked("unchanged dump", "1.0.1", releaseindex.Yanked)

	// A database from before yanked versions were stored does not know them,
	// also after an update that finds the same dump.
	st, err := storage.Open(ctx, path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.MigrateDownTo(ctx, 202612251200), st.Close()); err != nil {
		t.Fatal(err)
	}
	if rep, err = updateRel(t, path, relNow.Add(time.Hour), 0, src); err != nil || !rep.Ecosystems[0].Resumed || rep.Ecosystems[0].Coverage.YankedListed {
		t.Fatalf("old database = %+v, %v", rep, err)
	}
	for _, v := range []string{"1.0.0", "1.0.1"} {
		yanked("old database", v, releaseindex.YankNotKnown)
	}

	// The next dump lists the new version, and the first one is yanked by now.
	versions[0].Yanked, versions[1].Yanked = true, false
	d.Set(t, releasestest.CratesDumpFiles(made.Add(day), append(versions,
		releasestest.CrateVersion{Name: "Synthetic_One", Version: "1.0.2", Time: made.Add(time.Hour)})...)...)
	rep, err = updateRel(t, path, relNow.Add(day), 0, src)
	if err != nil {
		t.Fatal(err)
	}
	if e = rep.Ecosystems[0]; !e.Resumed || e.Added != 1 || e.Releases != 2 || !e.Coverage.To.Equal(made.Add(day)) {
		t.Fatalf("next dump = %+v", e)
	}
	if r := lookup("Synthetic_One", "1.0.2"); r.Status != releaseindex.Published {
		t.Errorf("version in the next dump = %+v", r)
	}
	yanked("next dump", "1.0.0", releaseindex.Yanked)
	yanked("next dump", "1.0.1", releaseindex.NotYanked)

	// A window that starts after the dump was made cannot be covered.
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = updateRel(t, path, relNow.Add(day), 6*time.Hour, src)
	if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || !errors.Is(err, releases.ErrFeed) {
		t.Fatalf("short window: err = %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the failed update changed the database (%v)", err)
	}
}

// A shorter window is reported as a cut of the stored index before a feed is
// read. The same window, which moves on with every update, is not.
func TestUpdateReleasesReportsCut(t *testing.T) {
	day := 24 * time.Hour
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-2 * day)})
	now := relNow
	update := func(window, took time.Duration, fresh bool) ReleaseEcosystemReport {
		t.Helper()
		var planned []ReleaseEcosystemReport
		before := idx.Requests.Load()
		at := now
		rep, err := UpdateReleases(t.Context(), ReleasesOptions{
			Path: path, Sources: []releases.Source{goSource(t, idx.URL)}, Window: window, Fresh: fresh,
			Now: func() time.Time { return at },
			Planned: func(p []ReleaseEcosystemReport) {
				planned = p
				if idx.Requests.Load() != before {
					t.Error("the plan is reported after a request")
				}
			},
			Progress: func(string, time.Time, int64) { at = now.Add(took) },
		})
		if err != nil {
			t.Fatal(err)
		}
		e := rep.Ecosystems[0]
		if len(planned) != 1 || planned[0].Cut != e.Cut || planned[0].StoredWindow != e.StoredWindow || planned[0].Window != e.Window {
			t.Errorf("planned %+v, reported %+v", planned, e)
		}
		return e
	}
	for _, step := range []struct {
		name         string
		later        time.Duration // since the previous update
		window, took time.Duration
		fresh        bool
		stored       time.Duration
		cut          bool
	}{
		{name: "first", window: 30 * day, took: 3 * time.Hour},
		{name: "same window a day later", later: day, window: 30 * day, took: 40 * time.Hour, stored: 30 * day},
		{name: "same window after a slow update", later: 2 * day, window: 30 * day, stored: 30 * day},
		{name: "same window after a gap", later: 40 * day, window: 30 * day, stored: 30 * day},
		{name: "longer window", later: day, window: 45 * day, stored: 30 * day},
		{name: "default window", later: day, stored: 45 * day, cut: true},
		{name: "default window again", later: day, stored: 7 * day},
		{name: "an hour shorter", later: day, window: 7*day - time.Hour, stored: 7 * day, cut: true},
		{name: "a day shorter", later: day, window: 6 * day, stored: 7*day - time.Hour, cut: true},
		{name: "shorter after a gap", later: 40 * day, window: day, stored: 6 * day, cut: true},
		{name: "hours", later: time.Hour, window: 12 * time.Hour, stored: day, cut: true},
		{name: "fewer hours", later: time.Hour, window: 6 * time.Hour, stored: 12 * time.Hour, cut: true},
		{name: "rebuilt", later: time.Hour, window: time.Hour, fresh: true},
	} {
		now = now.Add(step.later)
		if e := update(step.window, step.took, step.fresh); e.Cut != step.cut || e.StoredWindow != step.stored {
			t.Errorf("%s: cut %t, stored window %s, want %t, %s", step.name, e.Cut, e.StoredWindow, step.cut, step.stored)
		}
	}
}

// TestUpdateReleasesWindowUnknown: an index from before the window was stored
// gives no warning, whatever the new window is, and the update records it.
func TestUpdateReleasesWindowUnknown(t *testing.T) {
	const day = 24 * time.Hour
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-2 * day)})
	src := goSource(t, idx.URL)
	if _, err := updateRel(t, path, relNow, 30*day, src); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(t.Context(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.MigrateDownTo(t.Context(), 202612251200), st.Close()); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		window, stored time.Duration
		cut            bool
	}{{window: 7 * day}, {window: 7 * day, stored: 7 * day}, {window: 7*day - time.Minute, stored: 7 * day, cut: true}} {
		rep, err := updateRel(t, path, relNow.Add(day), step.window, src)
		if err != nil {
			t.Fatal(err)
		}
		if e := rep.Ecosystems[0]; !e.Resumed || e.StoredWindow != step.stored || e.Cut != step.cut || e.Coverage.Window != step.window {
			t.Errorf("window %s: %+v, want stored %s, cut %t", step.window, e, step.stored, step.cut)
		}
	}
}

// failingSource fails after a number of pages.
type failingSource struct {
	releases.Source
	pages int
	err   error
}

func (s *failingSource) Next(ctx context.Context, cursor string) (releases.Page, error) {
	if s.pages == 0 {
		return releases.Page{}, s.err
	}
	s.pages--
	return s.Source.Next(ctx, cursor)
}

// TestUpdateReleasesUnfinishedWindow: an update that stops after some pages
// leaves the window of the last completed one.
func TestUpdateReleasesUnfinishedWindow(t *testing.T) {
	const day = 24 * time.Hour
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t)
	for i := range 9 {
		idx.Add(releasestest.GoEntry{Path: "example.com/a", Version: "v1.0." + string(rune('0'+i)), Time: relNow.Add(time.Duration(i-20) * day)})
	}
	if _, err := updateRel(t, path, relNow, 10*day, goSource(t, idx.URL)); err != nil {
		t.Fatal(err)
	}
	for _, stop := range []error{releases.ErrNetwork, context.Canceled} {
		for _, window := range []time.Duration{30 * day, 5 * day} {
			src := &failingSource{Source: goSource(t, idx.URL), pages: 1, err: stop}
			if window < 10*day {
				src.pages = 0 // Continued, with a single page.
			}
			if _, err := updateRel(t, path, relNow.Add(time.Hour), window, src); !errors.Is(err, stop) {
				t.Fatalf("err = %v, want %v", err, stop)
			}
			st, err := storage.Open(t.Context(), path, storage.Options{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			cov, _, err := st.ReleaseCoverage(t.Context(), "Go")
			if err := errors.Join(err, st.Close()); err != nil {
				t.Fatal(err)
			}
			if cov.Window != 10*day || !cov.From.Equal(relNow.Add(-10*day)) {
				t.Errorf("after %v with window %s: %+v", stop, window, cov)
			}
		}
	}
}
