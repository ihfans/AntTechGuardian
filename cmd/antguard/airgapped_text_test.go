// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestAirgappedMessagesNameImport: where "db update" is refused, no message
// tells the user to run it.
func TestAirgappedMessagesNameImport(t *testing.T) {
	now := time.Now()
	old := now.Add(-10 * 24 * time.Hour)
	adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	npm := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	python := temprepo.New(t, map[string]string{"requirements.txt": "demo==1.0\n"}, temprepo.Options{})

	missing := filepath.Join(t.TempDir(), "none.sqlite")
	empty := newTestDB(t, now, nil)
	incomplete := newTestDB(t, now, []domain.Ecosystem{domain.EcosystemGo})
	stale := newTestDB(t, old, testEcosystems, adv)
	fresh := newTestDB(t, now, testEcosystems, adv)
	staleIndex := newTestDB(t, now, testEcosystems)
	addTestReleases(t, staleIndex, domain.EcosystemPyPI, old, old)
	schema := newTestDB(t, now, testEcosystems)
	conn, err := sql.Open("sqlite", schema)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(t.Context(), "DELETE FROM goose_db_version WHERE version_id = (SELECT max(version_id) FROM goose_db_version)"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, dir, db string
		args          []string
		en, id        string
	}{
		{"scan, missing", npm, missing, []string{"scan"}, "); import a bundle: ", "); impor bundel: "},
		{"scan, incomplete", npm, incomplete, []string{"scan"}, "no data for npm; import a bundle that has it", "tidak ada data untuk npm; impor bundel"},
		{"scan, stale", npm, stale, []string{"scan"}, "STALE: osv-direct/npm (import a newer bundle", "BASI: osv-direct/npm (impor bundel"},
		{"scan, no KEV", npm, fresh, []string{"scan"}, "no KEV catalog in the database; import", "katalog KEV tidak ada di database; impor"},
		{"scan, stale index", python, staleIndex, []string{"scan"}, "STALE release index: release-index/pypi (import", "Indeks rilis BASI: release-index/pypi (impor"},
		{"scan, schema", npm, schema, []string{"scan"}, "older antguard wrote the database, import", "versi lama, impor"},
		{"explain, schema", npm, schema, []string{"explain", "CVE-2022-25883"}, "older antguard wrote the database, import", "versi lama, impor"},
		{"explain, missing", npm, missing, []string{"explain", "CVE-2022-25883"}, "database is missing. Import a bundle", "database kerentanan tidak ada. Impor bundel"},
		{"explain, stale", npm, stale, []string{"explain", "CVE-2022-25883"}, "Import a current bundle", "Impor bundel terbaru"},
		{"explain, no KEV", npm, fresh, []string{"explain", "CVE-2022-25883"}, "no catalog in the database; import", "tidak ada katalog di database; impor"},
		{"explain, rule", python, missing, []string{"explain", "AG-REL-001"}, "database that this rule needs is missing, incomplete or stale, so this answer may be incomplete. Import", "aturan ini tidak ada, tidak lengkap, atau basi, jadi jawaban ini mungkin tidak lengkap. Impor"},
		{"status, missing", npm, missing, []string{"db", "status"}, "Import a bundle with", "Impor bundel dengan"},
		{"status, empty", npm, empty, []string{"db", "status"}, "from any source. Import", "dari sumber mana pun. Impor"},
		{"status, no KEV", npm, fresh, []string{"db", "status"}, "not imported; import", "belum diimpor; impor"},
		{"status, stale", npm, stale, []string{"db", "status"}, "Import a newer bundle", "Impor bundel yang lebih baru"},
		{"export, missing", npm, missing, []string{"db", "export", "--offline-bundle", filepath.Join(t.TempDir(), "b")}, "Import a bundle with", "Impor bundel dengan"},
	} {
		for lang, want := range map[string]string{"en": tt.en, "id": tt.id} {
			t.Run(tt.name+"/"+lang, func(t *testing.T) {
				args := append(append([]string{}, tt.args...), "--db-path", tt.db, "--lang", lang)
				environ := []string{"ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}
				r := execIn(t, t.Context(), tt.dir, environ, args...)
				out := r.stdout + r.stderr
				if !strings.Contains(out, want) || !strings.Contains(out, "antguard db import <file>") || strings.Contains(out, "db update") {
					t.Errorf("exit %d, want %q and no \"db update\":\n%s", r.code, want, out)
				}
				// Online the command is still the update.
				if r = execIn(t, t.Context(), tt.dir, []string{"CI=true"}, args...); !strings.Contains(r.stdout+r.stderr, "antguard db update") {
					t.Errorf("online: exit %d, no \"db update\":\n%s%s", r.code, r.stdout, r.stderr)
				}
			})
		}
	}
}
