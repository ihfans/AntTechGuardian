// SPDX-License-Identifier: AGPL-3.0-or-later

package freshness

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func src(name string, age time.Duration) storage.SourceFreshness {
	return storage.SourceFreshness{Source: name, FetchedAt: now.Add(-age)}
}

func TestFeedsOf(t *testing.T) {
	if got := FeedsOf("osv-direct/Go"); len(got) != 2 || got[1] != FeedMalware {
		t.Errorf("osv-direct: %v", got)
	}
	for _, s := range []string{"ghsa", "ghsa-malware"} {
		if got := FeedsOf(s); len(got) != 2 || got[1] != FeedMalware {
			t.Errorf("FeedsOf(%q) = %v", s, got)
		}
	}
	if got := FeedsOf("cisa-kev"); len(got) != 1 || got[0] != FeedKEV {
		t.Errorf("kev: %v", got)
	}
	if got := FeedsOf("release-index/go"); len(got) != 1 || got[0] != FeedReleases || DefaultLimit(got[0]) != 24*time.Hour {
		t.Errorf("release index: %v", got)
	}
	if got := FeedsOf("something-new"); len(got) != 3 {
		t.Errorf("unknown source must get every feed: %v", got)
	}
}

// The source name the KEV provider records is the KEV feed with the 24
// hour limit.
func TestKEVSource(t *testing.T) {
	if got := FeedsOf(kev.SourceName); len(got) != 1 || got[0] != FeedKEV {
		t.Fatalf("FeedsOf(%q) = %v", kev.SourceName, got)
	}
	r := Evaluate([]storage.SourceFreshness{src(kev.SourceName, 23*time.Hour)}, Policy{CI: true}, now)
	if s := r.Sources[0]; s.Stale || s.LimitFeed != FeedKEV || s.MaxAge != 24*time.Hour || r.Err() != nil {
		t.Errorf("23h: %+v", s)
	}
	r = Evaluate([]storage.SourceFreshness{src(kev.SourceName, 25*time.Hour)}, Policy{CI: true}, now)
	if !r.Sources[0].Stale || !errors.Is(r.Err(), ErrStale) {
		t.Errorf("25h: %+v, %v", r.Sources[0], r.Err())
	}
}

func TestEvaluateLimits(t *testing.T) {
	r := Evaluate([]storage.SourceFreshness{
		src("osv-direct/npm", 23*time.Hour),
		src("osv-direct/Go", 25*time.Hour), // carries MAL-*: 24 h
		src("cisa-kev", 2*time.Hour),
		{Source: "advisories-only", FetchedAt: now.Add(-time.Hour)},
	}, Policy{}, now)
	got := map[string]SourceStatus{}
	for _, s := range r.Sources {
		got[s.Source] = s
	}
	if s := got["osv-direct/npm"]; s.Stale || s.MaxAge != DefaultFastMaxAge || s.LimitFeed != FeedMalware || s.Age != 23*time.Hour {
		t.Errorf("npm: %+v", s)
	}
	if s := got["osv-direct/Go"]; !s.Stale {
		t.Errorf("Go must be stale after 25 h: %+v", s)
	}
	if !r.Stale() || r.OK() || r.Missing {
		t.Errorf("report: stale %v ok %v missing %v", r.Stale(), r.OK(), r.Missing)
	}
	if r.Sources[0].Source != "advisories-only" {
		t.Errorf("sources not sorted: %v", r.Sources)
	}

	// The 3 day limit applies to a source that only carries advisories.
	sourceFeeds = append(sourceFeeds, struct {
		prefix string
		feeds  []Feed
	}{"test-advisories", []Feed{FeedAdvisories}})
	t.Cleanup(func() { sourceFeeds = sourceFeeds[:len(sourceFeeds)-1] })
	for age, stale := range map[time.Duration]bool{71 * time.Hour: false, 72 * time.Hour: false, 72*time.Hour + time.Second: true} {
		r := Evaluate([]storage.SourceFreshness{src("test-advisories", age)}, Policy{}, now)
		if r.Sources[0].MaxAge != DefaultMaxAge || r.Stale() != stale {
			t.Errorf("age %v: %+v", age, r.Sources[0])
		}
	}
}

func TestEvaluateClock(t *testing.T) {
	r := Evaluate([]storage.SourceFreshness{
		{Source: "osv-direct/Go", FetchedAt: now.Add(time.Minute)},     // small skew: fresh
		{Source: "osv-direct/npm", FetchedAt: now.Add(10 * time.Hour)}, // future: unknown age
		{Source: "osv-direct/PyPI"},                                    // never fetched
	}, Policy{}, now)
	for _, s := range r.Sources {
		switch s.Source {
		case "osv-direct/Go":
			if s.Stale || s.Age != 0 {
				t.Errorf("%+v", s)
			}
		case "osv-direct/npm":
			if !s.Stale || !s.Future {
				t.Errorf("%+v", s)
			}
		case "osv-direct/PyPI":
			if !s.Stale {
				t.Errorf("%+v", s)
			}
		}
	}
}

func TestPolicy(t *testing.T) {
	sources := []storage.SourceFreshness{src("osv-direct/Go", 4*24*time.Hour)}

	// Interactive: a warning, the run continues.
	r := Evaluate(sources, Policy{}, now)
	if r.Err() != nil || len(r.Failing()) != 0 || len(r.Reasons()) != 1 {
		t.Errorf("interactive: err %v, failing %v, reasons %v", r.Err(), r.Failing(), r.Reasons())
	}

	// CI: fail closed with DB_STALE.
	r = Evaluate(sources, Policy{CI: true}, now)
	err := r.Err()
	if reason, _ := exitcode.ReasonOf(err); reason != domain.ReasonDBStale || !errors.Is(err, ErrStale) {
		t.Fatalf("CI: %v (%s)", err, reason)
	}
	if exitcode.FromError(err) != domain.ExitIncomplete {
		t.Errorf("CI exit %d", exitcode.FromError(err))
	}
	if got := r.Failing(); len(got) != 1 || got[0].Subject != "osv-direct/Go" {
		t.Errorf("failing %v", got)
	}

	// An explicit, recorded relaxation lets it pass in CI.
	p := Policy{CI: true, MaxAge: 7 * 24 * time.Hour}
	if r := Evaluate(sources, p, now); r.Err() != nil || !p.Relaxed() {
		t.Errorf("relaxed: %v", r.Err())
	}
	if (Policy{MaxAge: 12 * time.Hour}).Relaxed() || (Policy{}).Relaxed() {
		t.Error("a tighter or default limit is not a relaxation")
	}

	// Air-gapped: the explicit limit is enforced even interactively.
	r = Evaluate([]storage.SourceFreshness{src("osv-direct/Go", 8*24*time.Hour)}, Policy{Airgapped: true, MaxAge: 7 * 24 * time.Hour}, now)
	if reason, _ := exitcode.ReasonOf(r.Err()); reason != domain.ReasonDBStale {
		t.Errorf("airgapped: %v", r.Err())
	}
	r = Evaluate([]storage.SourceFreshness{src("osv-direct/Go", 6*24*time.Hour)}, Policy{Airgapped: true, MaxAge: 7 * 24 * time.Hour}, now)
	if r.Err() != nil {
		t.Errorf("airgapped within limit: %v", r.Err())
	}
}

func TestMissingFailsEverywhere(t *testing.T) {
	for _, p := range []Policy{{}, {CI: true}, {Airgapped: true, MaxAge: time.Hour}} {
		for name, r := range map[string]Report{
			"no file":    Missing(p, now),
			"no sources": Evaluate(nil, p, now),
		} {
			reason, _ := exitcode.ReasonOf(r.Err())
			if reason != domain.ReasonDBMissing || !errors.Is(r.Err(), storage.ErrMissing) {
				t.Errorf("%s %+v: %v", name, p, r.Err())
			}
		}
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulndb.sqlite")

	r, err := Check(ctx, path, Policy{CI: true}, now)
	if err != nil || !r.Missing {
		t.Fatalf("missing file: %+v, %v", r, err)
	}
	if reason, _ := exitcode.ReasonOf(r.Err()); reason != domain.ReasonDBMissing {
		t.Errorf("missing file in CI: %v", r.Err())
	}

	st, err := storage.Open(ctx, path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(ctx, func(tx *storage.Tx) error {
		return tx.SetSourceFreshness(ctx, src("osv-direct/Go", 30*time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// The DoD test: a stale database fails closed in CI.
	r, err = Check(ctx, path, Policy{CI: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if reason, _ := exitcode.ReasonOf(r.Err()); reason != domain.ReasonDBStale || exitcode.FromError(r.Err()) != domain.ExitIncomplete {
		t.Errorf("stale database in CI: %v", r.Err())
	}
	// The same database, interactively, only warns.
	if r, _ := Check(ctx, path, Policy{}, now); r.Err() != nil || !r.Stale() {
		t.Errorf("interactive: %v", r.Err())
	}
	// Fresh at an earlier moment: the clock is injected, nothing sleeps.
	if r, _ := Check(ctx, path, Policy{CI: true}, now.Add(-10*time.Hour)); r.Err() != nil {
		t.Errorf("fresh: %v", r.Err())
	}
}
