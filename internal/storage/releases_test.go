// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestApplyReleases(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cov := ReleaseCoverage{Ecosystem: "Go", Source: "release-index/go", From: t0, To: t0.Add(48 * time.Hour), Cursor: "c1", Scope: ScopeTagged}
	err = st.Update(ctx, func(tx *Tx) error {
		return tx.ApplyReleases(ctx, cov, []Release{
			{Name: "example.com/a", Version: "v1.0.0", Published: t0.Add(time.Hour)},
			{Name: "example.com/a", Version: "v1.1.0", Published: t0.Add(30 * time.Hour)},
			// Before the window: ignored.
			{Name: "example.com/old", Version: "v1.0.0", Published: t0.Add(-time.Hour)},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seen again later: the earliest time stays.
	cov.To = t0.Add(50 * time.Hour)
	if err := st.Update(ctx, func(tx *Tx) error {
		return tx.ApplyReleases(ctx, cov, []Release{{Name: "example.com/a", Version: "v1.0.0", Published: t0.Add(40 * time.Hour)}})
	}); err != nil {
		t.Fatal(err)
	}
	p, ok, err := st.Release(ctx, "Go", "example.com/a", "v1.0.0")
	if err != nil || !ok || !p.Equal(t0.Add(time.Hour)) {
		t.Fatalf("v1.0.0: %v %v %v", p, ok, err)
	}
	if _, ok, _ := st.Release(ctx, "Go", "example.com/old", "v1.0.0"); ok {
		t.Error("release before the window stored")
	}
	got, ok, err := st.ReleaseCoverage(ctx, "Go")
	if err != nil || !ok || got.Cursor != "c1" || !got.To.Equal(cov.To) || got.Scope != ScopeTagged || !got.From.Equal(t0) {
		t.Fatalf("coverage = %+v, %v, %v", got, ok, err)
	}

	// Moving the window forward prunes what fell out of it.
	cov.From = t0.Add(2 * time.Hour)
	if err := st.Update(ctx, func(tx *Tx) error { return tx.ApplyReleases(ctx, cov, nil) }); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Release(ctx, "Go", "example.com/a", "v1.0.0"); ok {
		t.Error("release older than the new window kept")
	}
	if n, _ := st.CountReleases(ctx, "Go"); n != 1 {
		t.Errorf("count = %d, want 1", n)
	}
	all, err := st.ReleaseCoverages(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("coverages = %v, %v", all, err)
	}

	if err := st.Update(ctx, func(tx *Tx) error { return tx.ClearReleases(ctx, "Go") }); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.ReleaseCoverage(ctx, "Go"); ok {
		t.Error("coverage left after ClearReleases")
	}
	if n, _ := st.CountReleases(ctx, "Go"); n != 0 {
		t.Errorf("count after clear = %d", n)
	}
}

func TestApplyReleasesRejects(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	good := ReleaseCoverage{Ecosystem: "PyPI", Source: "release-index/pypi", From: t0, To: t0}
	bad := []ReleaseCoverage{
		{Source: "s", From: t0, To: t0},
		{Ecosystem: "PyPI", From: t0, To: t0},
		{Ecosystem: "PyPI", Source: "s", From: t0, To: t0.Add(-time.Second)},
		{Ecosystem: "PyPI", Source: "s", To: t0},
		{Ecosystem: "PyPI", Source: "s", From: t0, To: t0, Scope: "weird"},
	}
	for i, c := range bad {
		if err := st.Update(ctx, func(tx *Tx) error { return tx.ApplyReleases(ctx, c, nil) }); err == nil {
			t.Errorf("coverage %d accepted: %+v", i, c)
		}
	}
	if err := st.Update(ctx, func(tx *Tx) error {
		return tx.ApplyReleases(ctx, good, []Release{{Name: "a", Published: t0}})
	}); err == nil {
		t.Error("release without version accepted")
	}
}

func TestReleaseListings(t *testing.T) {
	ctx := t.Context()
	st, _ := openTemp(t)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cov := ReleaseCoverage{Ecosystem: "crates.io", Source: "release-index/crates.io", From: t0, To: t0, Listed: true, YankedListed: true}
	replace := func(names ...string) error {
		return st.Update(ctx, func(tx *Tx) error {
			if err := tx.ReplaceReleaseListings(ctx, "crates.io", func(yield func(ReleaseListing) bool) {
				for _, n := range names {
					if !yield(ReleaseListing{Name: n, Versions: []string{"1.0.0", "1.0.10"}, Yanked: []string{"1.0.10"}}) {
						return
					}
				}
			}); err != nil {
				return err
			}
			return tx.ApplyReleases(ctx, cov, nil)
		})
	}
	listed := func(name, version string) bool {
		t.Helper()
		ok, yanked, err := st.ReleaseListed(ctx, "crates.io", name, version)
		if err != nil {
			t.Fatal(err)
		}
		if yanked != (ok && version == "1.0.10") {
			t.Errorf("%s %s: yanked = %t", name, version, yanked)
		}
		return ok
	}
	if err := replace("a", "b"); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := st.ReleaseCoverage(ctx, "crates.io"); err != nil || !ok || !got.Listed || !got.YankedListed {
		t.Fatalf("coverage = %+v, %v, %v", got, ok, err)
	}
	if !listed("a", "1.0.0") || !listed("b", "1.0.10") || listed("a", "1.0.1") || listed("c", "1.0.0") {
		t.Error("wrong listing")
	}
	if err := replace("c"); err != nil {
		t.Fatal(err)
	}
	if listed("a", "1.0.0") || !listed("c", "1.0.0") {
		t.Error("the listing was not replaced")
	}
	// Invalid listings change nothing.
	if err := replace("d", "d"); err == nil {
		t.Error("package listed twice accepted")
	}
	for _, bad := range [][]string{nil, {""}, {"1 0"}} {
		if err := st.Update(ctx, func(tx *Tx) error {
			return tx.ReplaceReleaseListings(ctx, "crates.io", func(yield func(ReleaseListing) bool) { yield(ReleaseListing{Name: "e", Versions: bad}) })
		}); err == nil {
			t.Errorf("versions %q accepted", bad)
		}
	}
	if err := st.Update(ctx, func(tx *Tx) error {
		return tx.ReplaceReleaseListings(ctx, "crates.io", func(yield func(ReleaseListing) bool) {
			yield(ReleaseListing{Name: "e", Versions: []string{"1.0.0"}, Yanked: []string{"1.0"}})
		})
	}); err == nil {
		t.Error("yanked version that is not listed accepted")
	}
	bad := cov
	bad.Listed = false
	if err := st.Update(ctx, func(tx *Tx) error { return tx.ApplyReleases(ctx, bad, nil) }); err == nil {
		t.Error("yanked versions without a listing accepted")
	}
	if !listed("c", "1.0.0") {
		t.Error("a failed replacement removed the listing")
	}
	if err := st.Update(ctx, func(tx *Tx) error { return tx.ClearReleases(ctx, "crates.io") }); err != nil {
		t.Fatal(err)
	}
	if listed("c", "1.0.0") {
		t.Error("listing left after ClearReleases")
	}
}

// TestReleaseWindowMigration: an index from before the window was stored has
// none after the upgrade.
func TestReleaseWindowMigration(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cov := ReleaseCoverage{Ecosystem: "Go", Source: "release-index/go", From: t0, To: t0.Add(48 * time.Hour), Cursor: "c1", Window: 72 * time.Hour}
	apply := func() error {
		return s.Update(ctx, func(tx *Tx) error {
			return tx.ApplyReleases(ctx, cov, []Release{{Name: "example.com/a", Version: "v1.0.0", Published: t0}})
		})
	}
	window := func(want time.Duration) {
		t.Helper()
		got, ok, err := s.ReleaseCoverage(ctx, "Go")
		if err != nil || !ok || got.Window != want || !got.From.Equal(t0) {
			t.Fatalf("coverage = %+v, %v, %v, want window %s", got, ok, err, want)
		}
	}
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	window(cov.Window)
	cov.Window = -time.Second
	if err := apply(); err == nil {
		t.Error("negative window accepted")
	}
	if err := s.MigrateDownTo(ctx, 202612251200); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	window(0)
	if n, err := s.CountReleases(ctx, "Go"); err != nil || n != 1 {
		t.Errorf("releases after the upgrade: %d, %v", n, err)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestYankedMigration: a listing from before yanked versions were stored
// keeps its versions and does not claim that none was yanked.
func TestYankedMigration(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := s.Update(ctx, func(tx *Tx) error {
		if err := tx.ReplaceReleaseListings(ctx, "crates.io", func(yield func(ReleaseListing) bool) {
			yield(ReleaseListing{Name: "a", Versions: []string{"1.0.0", "1.0.1"}, Yanked: []string{"1.0.1"}})
		}); err != nil {
			return err
		}
		return tx.ApplyReleases(ctx, ReleaseCoverage{
			Ecosystem: "crates.io", Source: "release-index/crates.io", From: t0, To: t0, Listed: true, YankedListed: true,
		}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateDownTo(ctx, 202612251200); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.ReleaseCoverage(ctx, "crates.io"); err != nil || !ok || !got.Listed || got.YankedListed {
		t.Errorf("coverage = %+v, %v, %v", got, ok, err)
	}
	if listed, _, err := s.ReleaseListed(ctx, "crates.io", "a", "1.0.1"); err != nil || !listed {
		t.Errorf("listed = %t, %v", listed, err)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
}
