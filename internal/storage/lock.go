// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked means another process (or another update in this process)
// holds the update lock of the database.
var ErrLocked = errors.New("another update of this vulnerability database is in progress")

// ErrInUse means the database file could not be replaced because another
// process has it open. Only Windows refuses to rename over an open file;
// Unix systems let readers keep the file they opened.
var ErrInUse = errors.New("vulnerability database is in use by another process")

// LockPath returns the update lock file of the database at path.
func LockPath(path string) string { return path + ".lock" }

// Lock is an exclusive update lock on a database, held through an
// operating system file lock on [LockPath]. The operating system releases
// it when the process exits, so a crashed update never leaves the database
// locked. The lock file itself is never removed: removing it would let two
// processes lock two different files of the same name.
//
// Only writers take the lock. Readers do not need it: an update never
// modifies the file they have open, it replaces the file atomically.
type Lock struct {
	f    *os.File
	path string
}

// TryLock takes the update lock of the database at path without waiting.
// It returns an error matching [ErrLocked] when the lock is held.
func TryLock(path string) (*Lock, error) {
	lp := LockPath(path)
	f, err := os.OpenFile(lp, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 G703 -- next to the database the user chose
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	held, err := tryLockFile(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", lp, err)
	}
	if !held {
		_ = f.Close()
		return nil, fmt.Errorf("%w (lock file %s)", ErrLocked, lp)
	}
	return &Lock{f: f, path: path}, nil
}

// Path returns the database path the lock protects.
func (l *Lock) Path() string { return l.path }

// Unlock releases the lock. It is safe to call more than once.
func (l *Lock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := unlockFile(l.f)
	err = errors.Join(err, l.f.Close())
	l.f = nil
	return err
}
