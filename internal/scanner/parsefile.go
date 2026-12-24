// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// ErrNoAdapter means that no registered adapter handles the file.
var ErrNoAdapter = errors.New("no adapter supports this file")

// ParseFile parses one file of fsys with the adapter that [Scan] would use
// for it, under the same timeout and protection against panics. It is meant
// for files that are not on disk, such as an older revision of a lockfile.
// An adapter that ignores its timeout may still read from fsys after
// ParseFile returned.
func ParseFile(ctx context.Context, fsys fs.FS, path string) (*domain.ParseResult, error) {
	a, err := DefaultRegistry().Match(path)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, ErrNoAdapter
	}
	res, err := parse(ctx, fsys, candidate{path: path, adapter: a}, DefaultParseTimeout)
	if err == nil && (res == nil || res.Graph == nil) {
		err = errors.New("adapter returned no result")
	}
	return res, err
}

// NewFS returns the confined read-only file system that adapters receive:
// it refuses symbolic links, special files and files larger than maxSize.
func NewFS(root *os.Root, maxSize int64) fs.StatFS {
	return &safeFS{root: root, maxSize: maxSize}
}
