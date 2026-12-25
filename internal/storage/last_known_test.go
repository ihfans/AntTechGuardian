// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestLastKnownAffectedBackfill: a database written before the column existed
// gets the same values from the stored original records that the application
// stores, without any download.
func TestLastKnownAffectedBackfill(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	entry := func(name, bound string) string {
		return `{"package":{"ecosystem":"npm","name":"` + name + `"},"database_specific":{"last_known_affected_version_range":` + bound + `}}`
	}
	noPackage := `{"ranges":[],"database_specific":{"last_known_affected_version_range":"< 9"}}`
	npm := func(name, bound string) domain.Affected {
		return domain.Affected{Ecosystem: domain.EcosystemNPM, Name: name, LastKnownAffected: bound}
	}
	rows := []struct {
		id, source, raw string
		affected        []domain.Affected
	}{
		// The first entry has no package, so it is not stored.
		{"TEST-1", primarySource, `{"affected":[` + noPackage + `,` + entry("a", `"< 1.0.0"`) + `,` + entry("a", `"<= 3.0.0"`) + `,{"package":{"ecosystem":"npm","name":"b"}}]}`,
			[]domain.Affected{npm("a", "< 1.0.0"), npm("a", "<= 3.0.0"), npm("b", "")}},
		{"TEST-1", "ghsa", `{"affected":[` + entry("a", `"< 2.0.0"`) + `]}`, []domain.Affected{npm("a", "< 2.0.0")}},
		{"TEST-2", primarySource, `{"affected":[` + entry("a", `7`) + `]}`, []domain.Affected{npm("a", "")}},
		{"TEST-3", primarySource, `{"summary":"last_known_affected_version_range","affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`, []domain.Affected{npm("a", "")}},
		// Records that do not describe the stored entries change nothing.
		{"TEST-4", primarySource, `{"affected":[` + entry("other", `"< 1.0.0"`) + `]}`, []domain.Affected{npm("a", "")}},
		{"TEST-5", primarySource, `{"affected":[` + entry("a", `"< 1.0.0"`), []domain.Affected{npm("a", "")}},
		{"TEST-6", primarySource, "", []domain.Affected{npm("a", "")}},
	}
	err := s.Update(ctx, func(tx *Tx) error {
		for _, r := range rows {
			a := syntheticAdvisory(r.id)
			a.Provenance.Source, a.Affected = r.source, r.affected
			var raw []byte
			if r.raw != "" {
				raw = []byte(r.raw)
			}
			if err := tx.PutAdvisory(ctx, a, raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for _, r := range rows {
			recs, err := s.AdvisoryRecords(ctx, domain.AdvisoryID(r.id))
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range recs {
				if a.Provenance.Source != r.source {
					continue
				}
				var got, want []string
				for i := range a.Affected {
					got = append(got, a.Affected[i].LastKnownAffected)
					want = append(want, r.affected[i].LastKnownAffected)
				}
				if strings.Join(got, "|") != strings.Join(want, "|") {
					t.Errorf("%s: %s of %s: %q, want %q", when, r.id, r.source, got, want)
				}
			}
		}
	}
	check("stored")
	if err := s.MigrateDownTo(ctx, 202612250100); err != nil {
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
