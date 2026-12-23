// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Errors returned by the confined file system handed to adapters.
var (
	// ErrSymlink: the path or one of its parent directories is a symbolic
	// link. Symbolic links are never followed during a scan.
	ErrSymlink = errors.New("symbolic links are not followed")
	// ErrNotRegular: the path is neither a regular file nor a directory
	// (for example a named pipe or a device).
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooLarge: the file is larger than the configured size limit.
	ErrTooLarge = errors.New("file exceeds the size limit")
)

// safeFS is the read-only file system adapters receive. It is confined to
// the scan root with [os.Root], so ".." and absolute symbolic links cannot
// reach files outside the root. On top of that it refuses every symbolic
// link, even one that stays inside the root, refuses special files, and
// limits how many bytes can be read from one file.
type safeFS struct {
	root    *os.Root
	maxSize int64
}

var _ fs.StatFS = (*safeFS)(nil)

// check validates name and returns the Lstat information of the file it
// names after making sure that no element of the path is a symbolic link.
func (s *safeFS) check(op, name string) (fs.FileInfo, error) {
	// IsLocal also refuses what only some systems treat as absolute or
	// special, such as "C:/x" or "NUL" on Windows.
	if !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	// Walk every prefix so that a symlinked parent directory is refused
	// too; os.Root would follow it as long as it stays inside the root.
	var info fs.FileInfo
	prefix := ""
	for elem := range strings.SplitSeq(name, "/") {
		prefix = path.Join(prefix, elem)
		fi, err := s.root.Lstat(filepath.FromSlash(prefix))
		if err != nil {
			return nil, &fs.PathError{Op: op, Path: name, Err: unwrapPathError(err)}
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, &fs.PathError{Op: op, Path: name, Err: ErrSymlink}
		}
		info = fi
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, &fs.PathError{Op: op, Path: name, Err: ErrNotRegular}
	}
	return info, nil
}

func unwrapPathError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// Stat implements [fs.StatFS] without following symbolic links.
func (s *safeFS) Stat(name string) (fs.FileInfo, error) {
	return s.check("stat", name)
}

// Open implements [fs.FS].
func (s *safeFS) Open(name string) (fs.File, error) {
	info, err := s.check("open", name)
	if err != nil {
		return nil, err
	}
	if info.Mode().IsRegular() && info.Size() > s.maxSize {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fmt.Errorf("%w (%d bytes, limit %d)", ErrTooLarge, info.Size(), s.maxSize)}
	}
	f, err := s.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: unwrapPathError(err)}
	}
	// The file may have been replaced between the check and the open;
	// make sure the opened file is the one that was checked.
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = f.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("file changed during the scan")}
	}
	if opened.IsDir() {
		return f, nil
	}
	return &limitedFile{f: f, name: name, max: s.maxSize}, nil
}

// limitedFile fails reads past max bytes, in case a file grows after it
// was checked.
type limitedFile struct {
	f    *os.File
	name string
	max  int64
	read int64
}

func (l *limitedFile) Stat() (fs.FileInfo, error) { return l.f.Stat() }

func (l *limitedFile) Close() error { return l.f.Close() }

func (l *limitedFile) Read(p []byte) (int, error) {
	if l.read > l.max {
		return 0, &fs.PathError{Op: "read", Path: l.name, Err: ErrTooLarge}
	}
	// Read at most one byte past the limit to detect overflow.
	if room := l.max - l.read + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := l.f.Read(p)
	l.read += int64(n)
	if l.read > l.max {
		return n - int(l.read-l.max), &fs.PathError{Op: "read", Path: l.name, Err: ErrTooLarge}
	}
	return n, err
}
