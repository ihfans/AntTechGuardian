// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// recordFrom returns a synthetic record that source published under id.
func recordFrom(source, id, fixed string, aliases ...domain.AdvisoryID) *domain.Advisory {
	return &domain.Advisory{
		ID: domain.AdvisoryID(id), Aliases: aliases, Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Affected: []domain.Affected{{
			Ecosystem: testEcosystem, Name: testPackage,
			Ranges: []domain.Range{{Type: domain.RangeEcosystem, Events: []domain.RangeEvent{{Introduced: "0"}, {Fixed: fixed}}}},
		}},
		Provenance: domain.Provenance{Source: source, URL: "https://example.invalid/" + source, FetchedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)},
	}
}

func put(t *testing.T, s *Store, a *domain.Advisory, raw string) {
	t.Helper()
	if err := s.Update(t.Context(), func(tx *Tx) error { return tx.PutAdvisory(t.Context(), a, []byte(raw)) }); err != nil {
		t.Fatal(err)
	}
}

// TestRecordsOfSeveralSources checks that two sources keep their own record
// of one advisory, whichever is updated.
func TestRecordsOfSeveralSources(t *testing.T) {
	const id = "GHSA-2222-2222-2222"
	s, _ := openTemp(t)
	ctx := t.Context()
	put(t, s, recordFrom("ghsa", id, "2.0.0"), "github")
	put(t, s, recordFrom("osv", id, "1.0.0"), "osv")

	check := func(osvFixed, ghsaFixed, osvRaw, ghsaRaw string) {
		t.Helper()
		recs, err := s.AdvisoryRecords(ctx, id)
		if err != nil || len(recs) != 2 {
			t.Fatalf("AdvisoryRecords = %d, %v", len(recs), err)
		}
		for i, want := range []struct{ source, fixed, raw string }{{"osv", osvFixed, osvRaw}, {"ghsa", ghsaFixed, ghsaRaw}} {
			r := recs[i]
			raw, err := s.RawAdvisory(ctx, want.source, id)
			if err != nil || r.ID != id || r.Provenance.Source != want.source || r.Provenance.URL != "https://example.invalid/"+want.source ||
				r.Affected[0].Ranges[0].Events[1].Fixed != want.fixed || string(raw) != want.raw {
				t.Errorf("record %d = %+v raw %q, %v", i, r, raw, err)
			}
		}
		byPackage, err := s.AdvisoriesByPackage(ctx, testEcosystem, testPackage)
		if err != nil || len(byPackage) != 2 {
			t.Errorf("AdvisoriesByPackage = %d, %v", len(byPackage), err)
		}
		if n, err := s.CountAdvisories(ctx); err != nil || n != 1 {
			t.Errorf("CountAdvisories = %d, %v: one advisory in two sources counts once", n, err)
		}
	}
	check("1.0.0", "2.0.0", "osv", "github")

	withdrawn := recordFrom("osv", id, "1.1.0")
	withdrawn.Withdrawn = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	put(t, s, withdrawn, "osv 2")
	check("1.1.0", "2.0.0", "osv 2", "github")
	put(t, s, recordFrom("ghsa", id, "2.2.0"), "github 2")
	check("1.1.0", "2.2.0", "osv 2", "github 2")
	recs, err := s.AdvisoryRecords(ctx, id)
	if err != nil || !recs[0].IsWithdrawn() || recs[1].IsWithdrawn() {
		t.Errorf("a withdrawal in one source changed the other: %v", err)
	}
	if err := s.Check(ctx); err != nil {
		t.Error(err)
	}
}

func TestCountLinkedRecords(t *testing.T) {
	s, _ := openTemp(t)
	put(t, s, recordFrom("osv", "GHSA-2222-2222-2222", "1"), "")
	put(t, s, recordFrom("osv", "MAL-0000-0001", "1"), "")
	put(t, s, recordFrom("osv", "PYSEC-0000-1", "1", "GHSA-2222-2222-2224"), "")
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2222", "1"), "")                  // same ID
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2223", "1", "MAL-0000-0001"), "") // names the OSV record
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2224", "1"), "")                  // named by the OSV record
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2225", "1"), "")                  // only here
	if n, err := s.CountLinkedRecords(t.Context(), "ghsa"); err != nil || n != 3 {
		t.Errorf("CountLinkedRecords = %d, %v, want 3", n, err)
	}
	ids, err := s.RecordIDs(t.Context(), "ghsa")
	if err != nil || len(ids) != 4 || !ids["GHSA-2222-2222-2225"] {
		t.Errorf("RecordIDs = %v, %v", ids, err)
	}
}

func TestMalwareRoundTrip(t *testing.T) {
	s, _ := openTemp(t)
	a := recordFrom("ghsa-malware", "GHSA-2222-2222-2222", "1")
	a.Malware = true
	put(t, s, a, "")
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2223", "1"), "")
	for id, want := range map[domain.AdvisoryID]bool{"GHSA-2222-2222-2222": true, "GHSA-2222-2222-2223": false} {
		if got, err := s.Advisory(t.Context(), id); err != nil || got.IsMalicious() != want {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
}

// TestRecordMigration checks that a database without records of several
// sources survives the migration, and that going back removes the other
// sources together with their freshness.
func TestRecordMigration(t *testing.T) {
	const before = 202612240300 - 1
	s, _ := openTemp(t)
	ctx := t.Context()
	put(t, s, recordFrom("osv", "GHSA-2222-2222-2222", "1"), "osv")
	put(t, s, recordFrom("ghsa", "GHSA-2222-2222-2222", "2"), "github")
	if err := s.Update(ctx, func(tx *Tx) error {
		for _, src := range []string{"osv-direct/npm", "ghsa", "ghsa-malware"} {
			if err := tx.SetSourceFreshness(ctx, SourceFreshness{Source: src, FetchedAt: time.Now(), Origin: "test"}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateDownTo(ctx, before); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	recs, err := s.AdvisoryRecords(ctx, "GHSA-2222-2222-2222")
	if err != nil || len(recs) != 1 || recs[0].Provenance.Source != "osv" {
		t.Errorf("records = %+v, %v", recs, err)
	}
	meta, err := s.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	for _, f := range meta.Sources {
		sources = append(sources, f.Source)
	}
	if !slices.Equal(sources, []string{"osv-direct/npm"}) {
		t.Errorf("sources = %v: a source without its data must not look current", sources)
	}
	if err := s.Check(ctx); err != nil {
		t.Error(err)
	}
}
