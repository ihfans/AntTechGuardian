// SPDX-License-Identifier: AGPL-3.0-or-later

package releaseindex

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

func TestKey(t *testing.T) {
	for _, c := range []struct {
		eco                   domain.Ecosystem
		name, version, wn, wv string
	}{
		{domain.EcosystemPyPI, "Zope.Interface", "7.0.0RC1", "zope-interface", "7.0.0rc1"},
		{domain.EcosystemPyPI, "a__b-.c", " 1.0-1 ", "a-b-c", "1.0.post1"},
		{domain.EcosystemPyPI, "legacy", "2004d", "legacy", "2004d"},
		{domain.EcosystemGo, "github.com/Foo/Bar", "v1.0.0", "github.com/Foo/Bar", "v1.0.0"},
		{domain.EcosystemCratesIO, "Synthetic_Crate-x", "1.0.0+Build", "synthetic-crate-x", "1.0.0+Build"},
	} {
		n, v := Key(c.eco, c.name, c.version)
		if n != c.wn || v != c.wv {
			t.Errorf("Key(%s, %q, %q) = %q, %q; want %q, %q", c.eco, c.name, c.version, n, v, c.wn, c.wv)
		}
	}
}

func TestLookup(t *testing.T) {
	ctx := context.Background()
	st, err := storage.Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"), storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	if err := st.Update(ctx, func(tx *storage.Tx) error {
		if err := tx.ApplyReleases(ctx, storage.ReleaseCoverage{Ecosystem: "Go", Source: "release-index/go", From: from, To: now, Cursor: "x", Scope: storage.ScopeTagged},
			[]storage.Release{{Name: "example.com/a", Version: "v1.2.0", Published: now.Add(-24 * time.Hour)}}); err != nil {
			return err
		}
		// A snapshot made 30 hours ago.
		if err := tx.ReplaceReleaseListings(ctx, "crates.io", func(yield func(storage.ReleaseListing) bool) {
			yield(storage.ReleaseListing{Name: "syn-crate", Versions: []string{"1.0.0", "1.10.0"}, Yanked: []string{"1.0.0"}})
		}); err != nil {
			return err
		}
		if err := tx.ApplyReleases(ctx, storage.ReleaseCoverage{Ecosystem: "crates.io", Source: "release-index/crates.io", From: from, To: now.Add(-30 * time.Hour), Cursor: "x", Listed: true, YankedListed: true},
			[]storage.Release{{Name: "syn-crate", Version: "1.10.0", Published: now.Add(-40 * time.Hour)}}); err != nil {
			return err
		}
		return tx.ApplyReleases(ctx, storage.ReleaseCoverage{Ecosystem: "PyPI", Source: "release-index/pypi", From: from, To: now, Cursor: "1"},
			[]storage.Release{{Name: "zope-interface", Version: "7.0.0rc1", Published: now.Add(-48 * time.Hour)}})
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		eco          domain.Ecosystem
		pkg, version string
		want         Existence
	}{
		{domain.EcosystemGo, "example.com/a", "v1.2.0", Existence{Presence: Present, AsOf: now.Add(-24 * time.Hour), Yanked: YankNotKnown, YankedReason: NotRecorded}},
		{domain.EcosystemGo, "example.com/a", "v1.1.0", Existence{Presence: NotKnown, Reason: OnlyRecent, Yanked: YankNotKnown, YankedReason: NotRecorded}},
		{domain.EcosystemGo, "example.com/a", "v0.0.0-20261230000000-abcdefabcdef", Existence{Presence: NotKnown, Reason: OutOfScope, Yanked: YankNotKnown, YankedReason: NotRecorded}},
		{domain.EcosystemPyPI, "Zope_Interface", "7.0.0RC1", Existence{Presence: Present, AsOf: now.Add(-48 * time.Hour), Yanked: YankNotKnown, YankedReason: NotRecorded}},
		{domain.EcosystemPyPI, "requests", "2.0.0", Existence{Presence: NotKnown, Reason: OnlyRecent, Yanked: YankNotKnown, YankedReason: NotRecorded}},
		{domain.EcosystemCratesIO, "syn_crate", "1.0.0", Existence{Presence: Present, AsOf: now.Add(-30 * time.Hour), Yanked: Yanked}},
		{domain.EcosystemCratesIO, "syn_crate", "1.10.0", Existence{Presence: Present, AsOf: now.Add(-30 * time.Hour), Yanked: NotYanked}},
		{domain.EcosystemCratesIO, "syn_crate", "1.1", Existence{Presence: Absent, AsOf: now.Add(-30 * time.Hour)}},
		{domain.EcosystemNPM, "left-pad", "1.0.0", NothingKnown(NoIndex)},
	} {
		got, err := Find(ctx, st, c.eco, c.pkg, c.version)
		if err != nil || got.Presence != c.want.Presence || got.Reason != c.want.Reason || got.Yanked != c.want.Yanked || got.YankedReason != c.want.YankedReason || !got.AsOf.Equal(c.want.AsOf) {
			t.Errorf("Find(%s %s %s) = %+v, %v; want %+v", c.eco, c.pkg, c.version, got, err, c.want)
		}
	}
	threeDays := now.Add(-72 * time.Hour)
	cases := []struct {
		name         string
		eco          domain.Ecosystem
		pkg, version string
		since        time.Time
		status       Status
		reason       Reason
		published    time.Time
	}{
		{"recent go", domain.EcosystemGo, "example.com/a", "v1.2.0", threeDays, Published, "", now.Add(-24 * time.Hour)},
		{"old go", domain.EcosystemGo, "example.com/a", "v1.1.0", threeDays, Older, "", time.Time{}},
		{"pseudo", domain.EcosystemGo, "example.com/a", "v0.0.0-20261230000000-abcdefabcdef", threeDays, Unknown, OutOfScope, time.Time{}},
		{"pypi spelled differently", domain.EcosystemPyPI, "Zope_Interface", "7.0.0RC1", threeDays, Published, "", now.Add(-48 * time.Hour)},
		{"window too short", domain.EcosystemPyPI, "requests", "2.0.0", now.Add(-60 * 24 * time.Hour), Unknown, WindowTooShort, time.Time{}},
		{"recent crate", domain.EcosystemCratesIO, "syn_crate", "1.10.0", threeDays, Published, "", now.Add(-40 * time.Hour)},
		{"old crate", domain.EcosystemCratesIO, "syn_crate", "1.0.0", threeDays, Older, "", time.Time{}},
		{"old crate, window too short", domain.EcosystemCratesIO, "syn_crate", "1.0.0", now.Add(-60 * 24 * time.Hour), Unknown, WindowTooShort, time.Time{}},
		{"crate version after the snapshot", domain.EcosystemCratesIO, "syn_crate", "1.1", threeDays, Unknown, NotListed, time.Time{}},
		{"crate after the snapshot", domain.EcosystemCratesIO, "syn-new", "1.0.0", threeDays, Unknown, NotListed, time.Time{}},
		{"no index", domain.EcosystemNPM, "left-pad", "1.0.0", threeDays, Unknown, NoIndex, time.Time{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Lookup(ctx, st, c.eco, c.pkg, c.version, c.since)
			if err != nil {
				t.Fatal(err)
			}
			if r.Status != c.status || r.Reason != c.reason || !r.Published.Equal(c.published) {
				t.Fatalf("got %+v, want %s %s %v", r, c.status, c.reason, c.published)
			}
			if c.reason != NoIndex && r.Coverage == nil {
				t.Error("coverage missing")
			}
		})
	}
}
