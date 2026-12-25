// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"strings"

	"github.com/pressly/goose/v3"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/storage/migrations"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// ErrForeignSchema means that a database does not have exactly the tables
// and indexes that antguard creates.
var ErrForeignSchema = errors.New("the database was not created by antguard or its structure was changed")

// maxUntrustedValue bounds a single value, the text of the schema included,
// while an untrusted database is checked. The largest value antguard stores
// is a source record of 16 MiB.
const maxUntrustedValue = 64 << 20

// VerifyUntrusted checks a database file that antguard did not write on
// this machine, and returns its schema version. Call it before [Open], which
// trusts the schema of the file.
//
// SQLite runs SQL that is stored in the file: triggers, views, defaults,
// generated columns and expressions of indexes. So the schema must be
// exactly the one that the migrations up to the version of the file create.
// An older version is accepted, since Open migrates it; a newer one yields
// [ErrSchemaVersion]. After that the integrity of the whole file is checked,
// constraints included. The content of the file is not changed. No other
// process may use the file.
//
// This proves that the file is safe to query, not that its content is
// genuine. Every failure except a cancelled ctx has the reason
// [domain.ReasonDBUnverified].
func VerifyUntrusted(ctx context.Context, path string) (version int64, err error) {
	defer func() {
		var withReason *exitcode.Error
		switch {
		case err == nil:
		case ctx.Err() != nil:
			err = ctx.Err()
		case !errors.As(err, &withReason):
			err = unverified(err)
		}
	}()
	if err := checkWritable(path); err != nil {
		return 0, err
	}
	// The settings SQLite recommends for untrusted files. query_only instead
	// of a read-only connection, because SQLite then leaves CHECK constraints
	// out of the integrity check.
	db, err := sql.Open("sqlite", fileURI(path, "mode=rw",
		"_pragma=trusted_schema(0)", "_pragma=cell_size_check(1)", "_pragma=mmap_size(0)", "_pragma=query_only(1)"))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return 0, classify(err)
	}
	defer conn.Close()
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, maxUntrustedValue); err != nil {
		return 0, err
	}

	version, err = schemaVersion(ctx, conn)
	if err != nil {
		return 0, err
	}
	if version > LatestSchemaVersion() {
		return 0, fmt.Errorf("%w: database has version %d, newer than %d supported by this antguard", ErrSchemaVersion, version, LatestSchemaVersion())
	}
	want, err := expectedSchema(ctx, version)
	if err != nil {
		return 0, err
	}
	got, err := readSchema(ctx, conn, len(want)+1)
	if err != nil {
		return 0, err
	}
	if !maps.Equal(got, want) {
		return 0, fmt.Errorf("%w (schema version %d)", ErrForeignSchema, version)
	}
	if err := checkIntegrity(ctx, conn); err != nil {
		return 0, err
	}
	return version, nil
}

// checkWritable refuses a file whose header asks SQLite to treat it as
// read-only, by a file format version (bytes 18 and 19) other than 1 and 2.
// The integrity check of such a file would be incomplete, see
// [VerifyUntrusted], and it could not be updated.
func checkWritable(path string) error {
	f, err := os.Open(path) // #nosec G304 -- the file to check
	if err != nil {
		return err
	}
	defer f.Close()
	var header [20]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return corruptf("read header: %w", err)
	}
	for _, v := range header[18:] {
		if v != 1 && v != 2 {
			return corruptf("unknown file format version %d", v)
		}
	}
	return nil
}

// schemaObject is a row of sqlite_schema.
type schemaObject struct{ typ, name, table, sql string }

// expectedSchema returns the schema that the migrations up to version
// create.
func expectedSchema(ctx context.Context, version int64) (map[schemaObject]bool, error) {
	known := false
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		v, err := goose.NumericComponent(name)
		if err != nil {
			return nil, err
		}
		known = known || v == version
	}
	if !known {
		return nil, fmt.Errorf("%w: unknown version %d", ErrSchemaVersion, version)
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // Every connection has a memory database of its own.
	p, err := newMigrator(db)
	if err != nil {
		return nil, err
	}
	if _, err := p.UpTo(ctx, version); err != nil {
		return nil, fmt.Errorf("create reference schema: %w", err)
	}
	return readSchema(ctx, db, -1)
}

// querier is what [sql.DB] and [sql.Conn] have in common.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// readSchema returns at most limit objects of the schema; -1 means all.
func readSchema(ctx context.Context, db querier, limit int) (_ map[schemaObject]bool, err error) {
	rows, err := db.QueryContext(ctx, "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema LIMIT ?", limit)
	if err != nil {
		return nil, classify(fmt.Errorf("read schema: %w", err))
	}
	defer rows.Close()
	out := map[schemaObject]bool{}
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.typ, &o.name, &o.table, &o.sql); err != nil {
			return nil, classify(fmt.Errorf("read schema: %w", err))
		}
		if out[o] {
			return nil, corruptf("schema has %s %q twice", o.typ, o.name)
		}
		out[o] = true
	}
	return out, classify(rows.Err())
}

// SourcesOf returns the sources recorded in the database at path, which may
// have an older schema than this build uses: the table of sources never
// changed. Nothing is migrated or written. A missing file yields an error
// matching [ErrMissing], a newer or unknown schema [ErrSchemaVersion].
func SourcesOf(ctx context.Context, path string) ([]SourceFreshness, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, exitcode.New(domain.ReasonDBMissing, fmt.Errorf("%w: %s", ErrMissing, path))
	} else if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", snapshotURI(path, defaultBusyTimeout.Milliseconds())+"&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	v, err := schemaVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	if v <= 0 || v > LatestSchemaVersion() {
		return nil, unverified(fmt.Errorf("%w: database has version %d, antguard uses %d", ErrSchemaVersion, v, LatestSchemaVersion()))
	}
	sources, err := listSources(ctx, queries.New(db))
	return sources, classify(err)
}

// checkIntegrity runs the integrity check of SQLite, which covers indexes
// and constraints, and checks the foreign keys.
func checkIntegrity(ctx context.Context, db querier) error {
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return classify(fmt.Errorf("integrity check: %w", err))
	}
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			_ = rows.Close()
			return classify(fmt.Errorf("integrity check: %w", err))
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return classify(fmt.Errorf("integrity check: %w", err))
	}
	if len(problems) > 0 {
		const maxShown = 5
		shown := problems[:min(len(problems), maxShown)]
		return unverified(fmt.Errorf("%w: %s", ErrCorrupt, strings.Join(shown, "; ")))
	}

	var fkViolations int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&fkViolations); err != nil {
		return classify(fmt.Errorf("foreign key check: %w", err))
	}
	if fkViolations > 0 {
		return unverified(fmt.Errorf("%w: %d foreign key violations", ErrCorrupt, fkViolations))
	}
	return nil
}
