// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
)

// firstVersion is the version of the oldest migration.
const firstVersion = 202612220001

// databaseFile writes a database with one advisory and the changes that the
// statements make, as one file without a write-ahead log.
func databaseFile(t testing.TB, statements ...string) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "source.sqlite")
	st, err := Open(ctx, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(ctx, func(tx *Tx) error {
		if err := tx.PutAdvisory(ctx, syntheticAdvisory("TEST-0001"), []byte(`{"id":"TEST-0001"}`)); err != nil {
			return err
		}
		return tx.SetSourceFreshness(ctx, SourceFreshness{Source: "osv-direct/Go", FetchedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "copy.sqlite")
	if err := Snapshot(ctx, path, out); err != nil {
		t.Fatal(err)
	}
	change(t, out, statements...)
	return out
}

func change(t testing.TB, path string, statements ...string) {
	t.Helper()
	if len(statements) == 0 {
		return
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, s := range statements {
		if _, err := db.ExecContext(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestVerifyUntrusted(t *testing.T) {
	path := databaseFile(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyUntrusted(context.Background(), path); err != nil || v != LatestSchemaVersion() {
		t.Fatalf("version %d, error %v", v, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("the file was changed (%v)", err)
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 2 {
		t.Errorf("files left behind: %v", files)
	}

	// Every older version is accepted.
	old := filepath.Join(t.TempDir(), "old.sqlite")
	db, err := sql.Open("sqlite", old)
	if err != nil {
		t.Fatal(err)
	}
	p, err := newMigrator(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range p.ListSources() {
		if _, err := p.UpTo(context.Background(), m.Version); err != nil {
			t.Fatal(err)
		}
		if v, err := VerifyUntrusted(context.Background(), old); err != nil || v != m.Version {
			t.Errorf("version %d: got %d, error %v", m.Version, v, err)
		}
	}
	_ = db.Close()
}

func TestVerifyUntrustedRefuses(t *testing.T) {
	const writable = "PRAGMA writable_schema = ON"
	for name, tt := range map[string]struct {
		statements []string
		want       error
	}{
		"trigger": {[]string{"CREATE TRIGGER t AFTER INSERT ON advisories BEGIN DELETE FROM advisories; END"}, ErrForeignSchema},
		"view":    {[]string{"CREATE VIEW v AS SELECT * FROM advisories"}, ErrForeignSchema},
		"view instead of a table": {[]string{
			"DROP TABLE kev_cwes", "CREATE VIEW kev_cwes AS SELECT 'CVE-0000-0001' AS cve_id, 0 AS ord, 'x' AS cwe",
		}, ErrForeignSchema},
		"virtual table":    {[]string{"CREATE VIRTUAL TABLE v USING fts5(x)"}, ErrForeignSchema},
		"extra table":      {[]string{"CREATE TABLE extra (x)"}, ErrForeignSchema},
		"generated column": {[]string{"ALTER TABLE kev_entries ADD COLUMN x TEXT GENERATED ALWAYS AS (upper(notes)) VIRTUAL"}, ErrForeignSchema},
		"expression index": {[]string{"CREATE INDEX i ON advisories (lower(id))"}, ErrForeignSchema},
		"missing index":    {[]string{"DROP INDEX affected_package_key"}, ErrForeignSchema},
		"removed constraint": {[]string{writable,
			"UPDATE sqlite_schema SET sql = replace(sql, 'CHECK (malicious IN (0, 1))', '') WHERE name = 'advisories'"}, ErrForeignSchema},
		"version of an older schema": {[]string{"DELETE FROM goose_db_version WHERE version_id > 202612230100"}, ErrForeignSchema},
		"newer version":              {[]string{"INSERT INTO goose_db_version (version_id, is_applied) VALUES (209912310000, 1)"}, ErrSchemaVersion},
		"unknown version":            {[]string{"DELETE FROM goose_db_version", "INSERT INTO goose_db_version (version_id, is_applied) VALUES (5, 1)"}, ErrSchemaVersion},
		"no version":                 {[]string{"DROP TABLE goose_db_version"}, ErrSchemaVersion},
		"foreign key violation":      {[]string{"PRAGMA foreign_keys = OFF", "DELETE FROM advisories"}, ErrCorrupt},
		"value against a constraint": {[]string{"PRAGMA ignore_check_constraints = ON", "UPDATE advisories SET malicious = 7"}, ErrCorrupt},
		"tables share their pages": {[]string{writable,
			"UPDATE sqlite_schema SET rootpage = (SELECT rootpage FROM sqlite_schema WHERE name = 'kev_cwes') WHERE name = 'db_metadata'"}, ErrCorrupt},
		"unreadable schema": {[]string{writable, "UPDATE sqlite_schema SET sql = 'CREATE TABLE advisories (' WHERE name = 'advisories'"}, ErrCorrupt},
	} {
		path := databaseFile(t, tt.statements...)
		_, err := VerifyUntrusted(context.Background(), path)
		if reason, _ := exitcode.ReasonOf(err); !errors.Is(err, tt.want) || reason != domain.ReasonDBUnverified {
			t.Errorf("%s: error %v (reason %s), want %v", name, err, reason, tt.want)
		}
	}

	valid, err := os.ReadFile(databaseFile(t))
	if err != nil {
		t.Fatal(err)
	}
	// An index that disagrees with its table hides advisories. The alias is
	// in the table and in its index.
	alias := []byte(syntheticAdvisory("TEST-0001").Aliases[0])
	broken := bytes.Replace(valid, alias, bytes.Repeat([]byte("x"), len(alias)), 1)
	if bytes.Equal(broken, valid) || bytes.Count(valid, alias) < 2 {
		t.Fatal("the text to change is not in the file twice")
	}
	readOnly := bytes.Clone(valid)
	readOnly[18] = 3
	for name, data := range map[string][]byte{
		"read-only format": readOnly,
		"empty":            {}, "text": []byte("not a database"), "cut": valid[:len(valid)/2], "header only": valid[:100], "index differs": broken,
	} {
		path := filepath.Join(t.TempDir(), "x.sqlite")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := VerifyUntrusted(context.Background(), path)
		if reason, _ := exitcode.ReasonOf(err); err == nil || reason != domain.ReasonDBUnverified {
			t.Errorf("%s: error %v (reason %s)", name, err, reason)
		}
	}
	if _, err := VerifyUntrusted(context.Background(), filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing file is accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := VerifyUntrusted(canceled, databaseFile(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestSourcesOf(t *testing.T) {
	ctx := context.Background()
	if _, err := SourcesOf(ctx, filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrMissing) {
		t.Errorf("missing: %v", err)
	}
	// A database of the first version of the schema is read as it is.
	path := filepath.Join(t.TempDir(), "old.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := newMigrator(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, firstVersion); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	change(t, path, "INSERT INTO source_freshness (source, fetched_at) VALUES ('osv-direct/Go', '2026-01-02T03:04:05Z')")
	got, err := SourcesOf(ctx, path)
	if err != nil || len(got) != 1 || got[0].Source != "osv-direct/Go" || got[0].FetchedAt.Year() != 2026 {
		t.Errorf("sources %+v, error %v", got, err)
	}
	if v, err := VerifyUntrusted(ctx, path); err != nil || v != firstVersion {
		t.Errorf("version %d after reading, error %v", v, err)
	}
	change(t, path, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (209912310000, 1)")
	if _, err := SourcesOf(ctx, path); !errors.Is(err, ErrSchemaVersion) {
		t.Errorf("newer schema: %v", err)
	}
	if err := os.WriteFile(path, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SourcesOf(ctx, path); !errors.Is(err, ErrCorrupt) {
		t.Errorf("damaged: %v", err)
	}
}

// FuzzVerifyUntrusted changes bytes of a real database. Whatever is
// accepted can be opened, and the check itself neither panics nor hangs.
func FuzzVerifyUntrusted(f *testing.F) {
	valid, err := os.ReadFile(databaseFile(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint32(0), []byte{})
	f.Add(uint32(18), []byte{2, 2})
	f.Add(uint32(18), []byte{48}) // SQLite opens such a file read-only.
	f.Add(uint32(100), []byte{13})
	f.Add(uint32(len(valid)-4096), bytes.Repeat([]byte{0xff}, 64))
	path := filepath.Join(f.TempDir(), "fuzz.sqlite")
	f.Fuzz(func(t *testing.T, offset uint32, data []byte) {
		changed := bytes.Clone(valid)
		copy(changed[int(offset)%len(changed):], data)
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := VerifyUntrusted(ctx, path)
		if ctx.Err() != nil {
			t.Fatal("the check does not end")
		}
		if err != nil {
			if reason, _ := exitcode.ReasonOf(err); reason != domain.ReasonDBUnverified {
				t.Fatalf("reason %s: %v", reason, err)
			}
			return
		}
		st, err := Open(ctx, path, Options{})
		if err != nil {
			t.Fatalf("accepted, but cannot be opened: %v", err)
		}
		defer func() {
			_ = st.Close()
			for _, suffix := range []string{"-wal", "-shm", "-journal"} {
				_ = os.Remove(path + suffix)
			}
		}()
		if err := st.Check(ctx); err != nil {
			t.Fatalf("accepted, but damaged: %v", err)
		}
	})
}
