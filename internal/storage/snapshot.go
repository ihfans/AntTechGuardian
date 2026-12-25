// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// Snapshot writes a transactionally consistent copy of the database at src
// to dst with VACUUM INTO. src is only read, never modified; dst must not
// exist. A missing src yields an error matching [ErrMissing].
//
// Together with [Replace] this lets an update work on a copy and swap it in
// only once it is complete, so a failed update never touches the database
// in use.
func Snapshot(ctx context.Context, src, dst string) error {
	if strings.ContainsRune(src, '?') {
		return fmt.Errorf("database path %q must not contain '?'", src)
	}
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		return exitcode.New(domain.ReasonDBMissing, fmt.Errorf("%w: %s", ErrMissing, src))
	} else if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", snapshotURI(src, defaultBusyTimeout.Milliseconds()))
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
		return classify(fmt.Errorf("copy database: %w", err))
	}
	return nil
}

// snapshotURI returns an SQLite URI that opens the existing file at path
// without creating it. The connection is not opened read-only on purpose:
// a read-only connection to a WAL database leaves its -wal and -shm files
// behind, while a read-write connection removes them when it closes, so
// the directory ends up as it was. query_only cannot be used either,
// because it also forbids VACUUM INTO; the connection runs nothing else.
func snapshotURI(path string, busyMillis int64) string {
	return fileURI(path, "mode=rw", fmt.Sprintf("_pragma=busy_timeout(%d)", busyMillis))
}

// fileURI returns an SQLite URI of the file at path with the parameters.
func fileURI(path string, params ...string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // Windows drive letter: file:///C:/...
	}
	p = strings.NewReplacer("%", "%25", "#", "%23", "?", "%3f").Replace(p)
	return "file://" + p + "?" + strings.Join(params, "&")
}

// Replace moves the database file src over dst, replacing it atomically on
// the same file system. Stale write-ahead log files of dst are removed first
// so SQLite never applies them to the new file. src must be closed and fully
// checkpointed (closing the last connection of a [Store] does that).
//
// Processes that have dst open keep reading the file they opened on Unix.
// Windows refuses to replace a file another process has open; the error
// then matches [ErrInUse] and dst is unchanged.
func Replace(src, dst string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(src + suffix); err == nil {
			return fmt.Errorf("database %s still has a %s file; close it first", src, suffix)
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dst + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove stale %s file: %w", suffix, err)
		}
	}
	if err := os.Rename(src, dst); err != nil {
		if isInUse(err) {
			return fmt.Errorf("replace database: %w: %w", ErrInUse, err)
		}
		return fmt.Errorf("replace database: %w", err)
	}
	return nil
}

// MetadataValue returns a value stored with [Tx.SetMetadata] and whether it
// exists.
func (s *Store) MetadataValue(ctx context.Context, key string) (string, bool, error) {
	var v string
	found := false
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		v, err = q.GetMetadata(ctx, key)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return v, found, err
}
