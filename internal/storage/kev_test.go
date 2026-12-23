// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// syntheticKEV returns catalog entries with fake CVE IDs.
func syntheticKEV() []KEVEntry {
	return []KEVEntry{
		{
			CVE: "CVE-0000-0001", VendorProject: "Example", Product: "Library", VulnerabilityName: "Synthetic one",
			DateAdded: day(2026, 1, 2), ShortDescription: "Synthetic.", RequiredAction: "Test only.", DueDate: day(2026, 1, 23),
			RansomwareUse: domain.RansomwareKnown, ForensicTriage: "Yes", Notes: "https://example.invalid/1", CWEs: []string{"CWE-79", "CWE-20"},
		},
		{
			CVE: "CVE-0000-0002", VendorProject: "Example", Product: "Appliance", VulnerabilityName: "Synthetic two",
			DateAdded: day(2025, 5, 6), ShortDescription: "Synthetic.", RequiredAction: "Test only.", DueDate: day(2025, 5, 27),
			RansomwareUse: domain.RansomwareUnknown,
		},
		{
			CVE: "CVE-0000-0003", VendorProject: "Example", Product: "Other", VulnerabilityName: "Synthetic three",
			DateAdded: day(2024, 7, 8), DueDate: day(2024, 7, 29), RansomwareUse: domain.RansomwareKnown,
		},
	}
}

func testCatalog(n int) KEVCatalog {
	return KEVCatalog{
		Version: "2026.01.02", Released: time.Date(2026, 1, 2, 3, 4, 5, 678_000_000, time.UTC), Count: int64(n),
		Title: "Synthetic", URL: "https://example.invalid/kev.json", FetchedAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC),
	}
}

func TestKEVRoundtrip(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	if _, ok, err := s.KEVCatalog(ctx); err != nil || ok {
		t.Fatalf("empty database: ok=%v err=%v", ok, err)
	}
	if _, err := s.KEVByCVE(ctx, "CVE-0000-0001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("KEVByCVE on empty database: %v", err)
	}
	entries := syntheticKEV()
	if err := s.Update(ctx, func(tx *Tx) error { return tx.ReplaceKEV(ctx, testCatalog(len(entries)), entries) }); err != nil {
		t.Fatal(err)
	}
	cat, ok, err := s.KEVCatalog(ctx)
	if err != nil || !ok || !reflect.DeepEqual(cat, testCatalog(3)) {
		t.Fatalf("catalog = %+v, %v, %v", cat, ok, err)
	}
	for _, want := range entries {
		got, err := s.KEVByCVE(ctx, want.CVE)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("KEVByCVE(%s) = %+v\nwant %+v", want.CVE, *got, want)
		}
	}
	got, _ := s.KEVByCVE(ctx, "CVE-0000-0001")
	if sig := got.Signal(); sig != (domain.KEV{DateAdded: day(2026, 1, 2), DueDate: day(2026, 1, 23), RansomwareUse: domain.RansomwareKnown}) {
		t.Errorf("signal = %+v", sig)
	}

	// Replacing drops entries that left the catalog and their CWEs.
	next := entries[1:]
	if err := s.Update(ctx, func(tx *Tx) error { return tx.ReplaceKEV(ctx, testCatalog(len(next)), next) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KEVByCVE(ctx, "CVE-0000-0001"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed entry still present: %v", err)
	}
	var cwes int
	if err := s.read.QueryRowContext(ctx, "SELECT count(*) FROM kev_cwes").Scan(&cwes); err != nil || cwes != 0 {
		t.Errorf("kev_cwes rows = %d, %v", cwes, err)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceKEVValidates(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	good := syntheticKEV()
	if err := s.Update(ctx, func(tx *Tx) error { return tx.ReplaceKEV(ctx, testCatalog(3), good) }); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(*KEVEntry)) []KEVEntry {
		es := syntheticKEV()
		f(&es[2])
		return es
	}
	tests := map[string]struct {
		cat     KEVCatalog
		entries []KEVEntry
	}{
		"count":      {testCatalog(2), good},
		"no version": {KEVCatalog{Released: time.Now(), FetchedAt: time.Now(), URL: "x", Count: 3}, good},
		"ransomware": {testCatalog(3), mutate(func(e *KEVEntry) { e.RansomwareUse = "" })},
		"no cve":     {testCatalog(3), mutate(func(e *KEVEntry) { e.CVE = "" })},
		"no date":    {testCatalog(3), mutate(func(e *KEVEntry) { e.DueDate = time.Time{} })},
		"forensic":   {testCatalog(3), mutate(func(e *KEVEntry) { e.ForensicTriage = "Maybe" })},
		"duplicate":  {testCatalog(3), mutate(func(e *KEVEntry) { e.CVE = "CVE-0000-0001" })},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if err := s.Update(ctx, func(tx *Tx) error { return tx.ReplaceKEV(ctx, tc.cat, tc.entries) }); err == nil {
				t.Fatal("accepted")
			}
			// The failed transaction left the previous catalog intact.
			for _, e := range good {
				if _, err := s.KEVByCVE(ctx, e.CVE); err != nil {
					t.Fatalf("after rollback: %v", err)
				}
			}
		})
	}
}

func TestKEVForAdvisoryAndCoverage(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)

	// TEST-0001 aliases CVE-0000-0001 (Known), TEST-0002 aliases
	// CVE-0000-0002 but is withdrawn, CVE-0000-0003 is itself an
	// advisory ID (Debian-style), TEST-0004 aliases a CVE not in KEV.
	a1 := syntheticAdvisory("TEST-0001")
	a1.Aliases = []domain.AdvisoryID{"CVE-0000-0001", "TEST-0001-ALIAS"}
	a2 := syntheticAdvisory("TEST-0002")
	a2.Aliases = []domain.AdvisoryID{"CVE-0000-0002"}
	a2.Withdrawn = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	a3 := syntheticAdvisory("CVE-0000-0003")
	a3.Aliases = nil
	a3.Affected = a3.Affected[1:]
	a4 := syntheticAdvisory("TEST-0004")
	a4.Aliases = []domain.AdvisoryID{"CVE-0000-0009"}
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{a1, a2, a3, a4}); err != nil {
		t.Fatal(err)
	}

	// No catalog yet: no entries, zero coverage.
	if got, err := s.KEVForAdvisory(ctx, "TEST-0001"); err != nil || len(got) != 0 {
		t.Fatalf("before KEV: %v, %v", got, err)
	}
	if c, err := s.KEVCoverage(ctx); err != nil || c.Entries != 0 || c.Mapped != 0 || len(c.ByEcosystem) != 0 {
		t.Fatalf("coverage before KEV: %+v, %v", c, err)
	}

	entries := syntheticKEV()
	if err := s.Update(ctx, func(tx *Tx) error { return tx.ReplaceKEV(ctx, testCatalog(3), entries) }); err != nil {
		t.Fatal(err)
	}
	ids := func(es []KEVEntry) []string {
		var out []string
		for _, e := range es {
			out = append(out, string(e.CVE))
		}
		return out
	}
	for id, want := range map[domain.AdvisoryID][]string{
		"TEST-0001":     {"CVE-0000-0001"},
		"TEST-0002":     {"CVE-0000-0002"}, // withdrawn advisories still link
		"CVE-0000-0003": {"CVE-0000-0003"},
		"TEST-0004":     nil,
		"CVE-0000-0002": {"CVE-0000-0002"}, // a CVE ID not stored as an advisory
		"TEST-MISSING":  nil,
	} {
		got, err := s.KEVForAdvisory(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ids(got), want) {
			t.Errorf("KEVForAdvisory(%s) = %v, want %v", id, ids(got), want)
		}
	}

	c, err := s.KEVCoverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := KEVCoverage{
		Entries: 3, Ransomware: 2, Mapped: 2, MappedRansomware: 2,
		ByEcosystem: []EcosystemCount{{Ecosystem: "Debian:12", Count: 2}, {Ecosystem: testEcosystem, Count: 1}},
	}
	if !reflect.DeepEqual(c, want) || c.Unmapped() != 1 {
		t.Errorf("coverage = %+v\nwant %+v", c, want)
	}
}
