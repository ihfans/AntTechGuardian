// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestPublisherRatingBackfill: a database written before ratings were stored
// gets the values the application stores, from the original records.
func TestPublisherRatingBackfill(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	specific := func(v string) string { return `{"database_specific":{"severity":` + v + `}}` }
	long := strings.Repeat("é", 33) // 66 bytes, 33 characters
	rows := []struct{ id, source, raw, want string }{
		{"GHSA-2222-2222-2222", primarySource, specific(`"MODERATE"`), "MODERATE"},
		{"GHSA-2222-2222-2222", "ghsa", specific(`"HIGH"`), "HIGH"},
		{"GHSA-2222-2222-2223", primarySource, specific(`"new word"`), "new word"},
		{"GHSA-2222-2222-2224", primarySource, specific(`7`), ""},
		{"GHSA-2222-2222-2225", primarySource, specific(`""`), ""},
		{"GHSA-2222-2222-2226", primarySource, specific(`"` + long + `"`), ""},
		{"GHSA-2222-2222-2227", primarySource, `{"database_specific":{"severity":"LOW"`, ""},
		{"GHSA-2222-2222-2228", primarySource, `{"severity":"LOW","database_specific":{}}`, ""},
		{"GHSA-2222-2222-2229", primarySource, "", ""},
		{"PYSEC-2026-1", primarySource, specific(`"LOW"`), ""},
	}
	for _, r := range rows {
		a := recordFrom(r.source, r.id, "1.0.0")
		a.PublisherRating = r.want
		put(t, s, a, r.raw)
	}
	check := func(when string) {
		t.Helper()
		for _, r := range rows {
			recs, err := s.AdvisoryRecords(ctx, domain.AdvisoryID(r.id))
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, a := range recs {
				if a.Provenance.Source == r.source {
					found = true
					if a.PublisherRating != r.want {
						t.Errorf("%s: %s of %s: %q, want %q", when, r.id, r.source, a.PublisherRating, r.want)
					}
				}
			}
			if !found {
				t.Errorf("%s: no record %s of %s", when, r.id, r.source)
			}
		}
	}
	check("stored")
	// Replacing a record also replaces its rating.
	a := recordFrom(primarySource, "GHSA-2222-2222-2222", "1.0.0")
	put(t, s, a, "{}")
	if got, err := s.Advisory(ctx, a.ID); err != nil || got.PublisherRating != "" {
		t.Errorf("after replacing: %+v, %v", got, err)
	}
	a.PublisherRating = rows[0].want
	put(t, s, a, rows[0].raw)

	if err := s.MigrateDownTo(ctx, 202612250200); err != nil {
		t.Fatalf("MigrateDownTo: %v", err)
	}
	if err := s.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	check("migrated")
	if err := s.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
}
