// SPDX-License-Identifier: AGPL-3.0-or-later

// Package storage is the local vulnerability database of antguard: a single
// SQLite file (pure Go driver, no CGO) holding canonical advisories, their
// affected package ranges, provenance and database metadata.
//
// The schema is managed by embedded migrations and queried through
// generated code. A [Store] serves any number of concurrent readers and
// serializes writers: reads run on a pool of query-only connections in WAL
// mode, writes on a single connection with immediate transactions, so
// readers keep seeing the last committed state while a write is in
// progress. Other processes using the same file are coordinated by SQLite
// locking with a busy timeout.
//
// Problems that make the database untrustworthy (a missing or corrupt file,
// an unsupported schema version) fail closed: the returned errors match
// [ErrMissing], [ErrCorrupt] or [ErrSchemaVersion] with [errors.Is] and
// carry the exit code reason [domain.ReasonDBUnverified] ([domain.ReasonDBMissing]
// for a missing file), which maps to
// exit code 3.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/storage/migrations"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// Errors reported by the store. Use [errors.Is] to test for them.
var (
	// ErrMissing means the database file does not exist.
	ErrMissing = errors.New("vulnerability database does not exist")
	// ErrCorrupt means SQLite reported the file as damaged or not a
	// database.
	ErrCorrupt = errors.New("vulnerability database is corrupt")
	// ErrSchemaVersion means the schema version of the file is not the one
	// this build of antguard uses.
	ErrSchemaVersion = errors.New("vulnerability database schema version is not supported")
	// ErrReadOnly means a write was attempted on a store opened read-only.
	ErrReadOnly = errors.New("vulnerability database is open read-only")
	// ErrNotFound means a requested advisory is not in the database.
	ErrNotFound = errors.New("advisory not found")
)

const (
	// CacheDirName is the directory created under the user cache directory.
	CacheDirName = "antguard"
	// FileName is the file name of the database inside the cache directory.
	FileName = "vulndb.sqlite"

	defaultBusyTimeout = 15 * time.Second
	minReaders         = 4
	gooseTable         = "goose_db_version"
)

// CacheDir returns the antguard cache directory. A non-empty override is
// returned as an absolute path; otherwise the directory is CacheDirName
// under [os.UserCacheDir] (for example ~/.cache/antguard on Linux,
// ~/Library/Caches/antguard on macOS and %LocalAppData%\antguard on
// Windows).
func CacheDir(override string) (string, error) {
	if override != "" {
		return filepath.Abs(override)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locate user cache directory: %w", err)
	}
	return filepath.Join(base, CacheDirName), nil
}

// DefaultPath returns the database path inside [CacheDir].
func DefaultPath(cacheDirOverride string) (string, error) {
	dir, err := CacheDir(cacheDirOverride)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, FileName), nil
}

// Options configure [Open].
type Options struct {
	// ReadOnly opens an existing database without migrating it. The schema
	// version must match [LatestSchemaVersion] exactly. Writes return
	// [ErrReadOnly].
	ReadOnly bool
	// BusyTimeout is how long a connection waits for a lock held by another
	// connection or process. Zero means 15 seconds. SQLite does not
	// queue waiting writers fairly, so a writer competing with a busy writer
	// in another process may wait up to this long and then fail.
	BusyTimeout time.Duration
	// MaxReaders bounds the reader connection pool. Zero means the number
	// of CPUs, at least 4.
	MaxReaders int
}

// Store is an open vulnerability database. It is safe for concurrent use.
type Store struct {
	path   string
	read   *sql.DB
	write  *sql.DB          // nil when read-only
	writeQ *queries.Queries // prepared statements on write; nil when read-only
}

// Open opens the database at path. Unless opts.ReadOnly is set, the file
// and its parent directory are created if needed and pending migrations are
// applied. A schema newer than this build supports is rejected with
// [ErrSchemaVersion] in both modes.
func Open(ctx context.Context, path string, opts Options) (_ *Store, retErr error) {
	if path == "" {
		return nil, errors.New("database path is empty")
	}
	if strings.ContainsRune(path, '?') {
		return nil, fmt.Errorf("database path %q must not contain '?'", path)
	}
	if opts.BusyTimeout <= 0 {
		opts.BusyTimeout = defaultBusyTimeout
	}
	if opts.MaxReaders <= 0 {
		opts.MaxReaders = max(runtime.NumCPU(), minReaders)
	}

	s := &Store{path: path}
	defer func() {
		if retErr != nil {
			_ = s.Close()
		}
	}()

	if opts.ReadOnly {
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			return nil, exitcode.New(domain.ReasonDBMissing, fmt.Errorf("%w: %s", ErrMissing, path))
		} else if err != nil {
			return nil, err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
		w, err := sql.Open("sqlite", dsn(path, opts.BusyTimeout, true))
		if err != nil {
			return nil, err
		}
		w.SetMaxOpenConns(1)
		w.SetMaxIdleConns(1)
		w.SetConnMaxLifetime(0)
		s.write = w
		if err := s.checkNotNewer(ctx, w); err != nil {
			return nil, err
		}
		if err := s.MigrateUp(ctx); err != nil {
			return nil, err
		}
		q, err := queries.Prepare(ctx, w)
		if err != nil {
			return nil, classify(fmt.Errorf("prepare statements: %w", err))
		}
		s.writeQ = q
	}

	r, err := sql.Open("sqlite", dsn(path, opts.BusyTimeout, false))
	if err != nil {
		return nil, err
	}
	r.SetMaxOpenConns(opts.MaxReaders)
	r.SetMaxIdleConns(opts.MaxReaders)
	s.read = r

	v, err := schemaVersion(ctx, r)
	if err != nil {
		return nil, err
	}
	if v != LatestSchemaVersion() {
		return nil, unverified(fmt.Errorf("%w: database has version %d, antguard uses %d", ErrSchemaVersion, v, LatestSchemaVersion()))
	}
	return s, nil
}

// dsn builds a modernc.org/sqlite data source name. Writer connections take
// the write lock when a transaction begins so that a transaction never fails
// halfway with SQLITE_BUSY; reader connections are query-only.
func dsn(path string, busy time.Duration, writer bool) string {
	params := []string{
		fmt.Sprintf("_pragma=busy_timeout(%d)", busy.Milliseconds()),
		"_pragma=foreign_keys(1)",
	}
	if writer {
		params = append(params,
			"_pragma=journal_mode(WAL)",
			"_pragma=synchronous(NORMAL)",
			"_txlock=immediate",
		)
	} else {
		params = append(params, "_pragma=query_only(1)")
	}
	return path + "?" + strings.Join(params, "&")
}

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// ReadOnly reports whether the store was opened read-only.
func (s *Store) ReadOnly() bool { return s.write == nil }

// Close closes all connections.
func (s *Store) Close() error {
	var errs []error
	if s.writeQ != nil {
		errs = append(errs, s.writeQ.Close())
		s.writeQ = nil
	}
	if s.read != nil {
		errs = append(errs, s.read.Close())
		s.read = nil
	}
	if s.write != nil {
		errs = append(errs, s.write.Close())
		s.write = nil
	}
	return errors.Join(errs...)
}

// LatestSchemaVersion returns the schema version this build of antguard
// reads and writes: the version of the newest embedded migration.
func LatestSchemaVersion() int64 {
	return latestVersion
}

var latestVersion = func() int64 {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) == 0 {
		panic(fmt.Sprintf("storage: no embedded migrations: %v", err))
	}
	var latest int64
	for _, name := range names {
		v, err := goose.NumericComponent(name)
		if err != nil {
			panic(fmt.Sprintf("storage: invalid migration file name %q: %v", name, err))
		}
		latest = max(latest, v)
	}
	return latest
}()

func newMigrator(db *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectSQLite3, db, migrations.FS,
		goose.WithDisableGlobalRegistry(true),
		goose.WithTableName(gooseTable),
	)
}

// SchemaVersion returns the schema version recorded in the database.
func (s *Store) SchemaVersion(ctx context.Context) (int64, error) {
	return schemaVersion(ctx, s.read)
}

// MigrateUp applies all pending migrations.
func (s *Store) MigrateUp(ctx context.Context) error {
	if s.write == nil {
		return ErrReadOnly
	}
	p, err := newMigrator(s.write)
	if err != nil {
		return err
	}
	if _, err := p.Up(ctx); err != nil {
		return classify(fmt.Errorf("migrate database: %w", err))
	}
	return nil
}

// MigrateDownTo rolls migrations back until the schema version is version;
// 0 removes the whole schema. Statements prepared for writing are released
// first, so the store must not be used for anything but further migrations
// or [Store.Close] afterwards unless it is migrated up again.
func (s *Store) MigrateDownTo(ctx context.Context, version int64) error {
	if s.write == nil {
		return ErrReadOnly
	}
	if s.writeQ != nil {
		if err := s.writeQ.Close(); err != nil {
			return err
		}
		s.writeQ = nil
	}
	p, err := newMigrator(s.write)
	if err != nil {
		return err
	}
	if _, err := p.DownTo(ctx, version); err != nil {
		return classify(fmt.Errorf("roll back database: %w", err))
	}
	return nil
}

// checkNotNewer refuses to migrate a database written by a newer antguard.
func (s *Store) checkNotNewer(ctx context.Context, db *sql.DB) error {
	v, err := schemaVersion(ctx, db)
	if err != nil {
		return err
	}
	if v > LatestSchemaVersion() {
		return unverified(fmt.Errorf("%w: database has version %d, newer than %d supported by this antguard", ErrSchemaVersion, v, LatestSchemaVersion()))
	}
	return nil
}

// schemaVersion reads the migration version; a database without the
// version table has version 0.
func schemaVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var n int
	err := db.QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", gooseTable).Scan(&n)
	if err != nil {
		return 0, classify(fmt.Errorf("read schema version: %w", err))
	}
	if n == 0 {
		return 0, nil
	}
	var v sql.NullInt64
	// The table name is a constant, not user input.
	err = db.QueryRowContext(ctx, "SELECT max(version_id) FROM "+gooseTable).Scan(&v) // #nosec G202
	if err != nil {
		return 0, classify(fmt.Errorf("read schema version: %w", err))
	}
	return v.Int64, nil
}

// Check verifies the whole database: SQLite's integrity check, the foreign
// key constraints and the schema version. It reads every page and can take
// a while on a large database; run it after the database changed on disk
// (for example after a download), not before every query.
func (s *Store) Check(ctx context.Context) error {
	rows, err := s.read.QueryContext(ctx, "PRAGMA integrity_check")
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
	if err := s.read.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&fkViolations); err != nil {
		return classify(fmt.Errorf("foreign key check: %w", err))
	}
	if fkViolations > 0 {
		return unverified(fmt.Errorf("%w: %d foreign key violations", ErrCorrupt, fkViolations))
	}

	v, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if v != LatestSchemaVersion() {
		return unverified(fmt.Errorf("%w: database has version %d, antguard uses %d", ErrSchemaVersion, v, LatestSchemaVersion()))
	}
	return nil
}

// unverified marks err as a reason for an untrustworthy database.
func unverified(err error) error {
	return exitcode.New(domain.ReasonDBUnverified, err)
}

// classify turns SQLite corruption errors into [ErrCorrupt]; other errors
// are returned unchanged.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return unverified(fmt.Errorf("%w: %w", ErrCorrupt, err))
		}
	}
	return err
}

// corruptf reports damaged database content found while reading it.
func corruptf(format string, args ...any) error {
	return unverified(fmt.Errorf("%w: %w", ErrCorrupt, fmt.Errorf(format, args...)))
}
