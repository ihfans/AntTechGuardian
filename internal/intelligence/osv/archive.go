// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Limits bound the resources an archive may consume. The zero value of a
// field selects its default.
type Limits struct {
	// MaxDownload is the largest archive accepted, in bytes. Default 2 GiB.
	MaxDownload int64
	// MaxEntry is the largest uncompressed record, in bytes. Default 16 MiB.
	MaxEntry int64
	// MaxTotal is the largest total uncompressed size of all records of
	// one archive, in bytes. Default 16 GiB.
	MaxTotal int64
	// MaxEntries is the largest number of entries. Default 2,000,000.
	MaxEntries int
	// MaxRatio is the largest accepted compression ratio of one entry
	// larger than 1 MiB. Default 200.
	MaxRatio int64
}

func (l Limits) withDefaults() Limits {
	if l.MaxDownload <= 0 {
		l.MaxDownload = 2 << 30
	}
	if l.MaxEntry <= 0 {
		l.MaxEntry = MaxRecordSize
	}
	if l.MaxTotal <= 0 {
		l.MaxTotal = 16 << 30
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = 2_000_000
	}
	if l.MaxRatio <= 0 {
		l.MaxRatio = 200
	}
	return l
}

// ErrArchive reports an archive that violates a limit or has an unexpected
// layout. It is never retried.
var ErrArchive = errors.New("invalid OSV archive")

// entryName accepts the flat "<ID>.json" layout of the OSV exports. Nothing
// is extracted to disk, but any other name (directories, "..", absolute or
// backslash paths, hidden files) means the archive is not what OSV
// publishes.
var entryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\.json$`)

// ratioFloor is the uncompressed size above which the compression ratio is
// checked; tiny records can legitimately compress very well.
const ratioFloor = 1 << 20

// walkArchive calls fn with the name and content of every record in the zip
// archive r of the given size, in archive order. It enforces lim and stops
// on ctx cancellation.
func walkArchive(ctx context.Context, r io.ReaderAt, size int64, lim Limits, fn func(name string, data []byte) error) error {
	lim = lim.withDefaults()
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrArchive, err)
	}
	if len(zr.File) > lim.MaxEntries {
		return fmt.Errorf("%w: %d entries, limit %d", ErrArchive, len(zr.File), lim.MaxEntries)
	}
	var total int64
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			return fmt.Errorf("%w: unexpected directory entry %q", ErrArchive, f.Name)
		}
		if !entryName.MatchString(f.Name) || strings.Contains(f.Name, "..") {
			return fmt.Errorf("%w: unexpected entry name %q", ErrArchive, f.Name)
		}
		if f.UncompressedSize64 > nonNegative(lim.MaxEntry) {
			return fmt.Errorf("%w: entry %q declares %d bytes, limit %d", ErrArchive, f.Name, f.UncompressedSize64, lim.MaxEntry)
		}
		if f.UncompressedSize64 > ratioFloor && f.UncompressedSize64/nonNegative(lim.MaxRatio) > f.CompressedSize64 {
			return fmt.Errorf("%w: entry %q has a compression ratio above %d", ErrArchive, f.Name, lim.MaxRatio)
		}
		data, err := readEntry(f, lim.MaxEntry)
		if err != nil {
			return err
		}
		total += int64(len(data))
		if total > lim.MaxTotal {
			return fmt.Errorf("%w: total uncompressed size exceeds %d bytes", ErrArchive, lim.MaxTotal)
		}
		if err := fn(f.Name, data); err != nil {
			return err
		}
	}
	return nil
}

// nonNegative converts a limit to uint64; limits are positive after
// [Limits.withDefaults].
func nonNegative(n int64) uint64 {
	if n <= 0 {
		return 1
	}
	return uint64(n)
}

// readEntry decompresses one entry, never reading more than max bytes even
// if the header understates the size.
func readEntry(f *zip.File, maxSize int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: entry %q: %w", ErrArchive, f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: entry %q: %w", ErrArchive, f.Name, err)
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("%w: entry %q is larger than %d bytes", ErrArchive, f.Name, maxSize)
	}
	return data, nil
}
