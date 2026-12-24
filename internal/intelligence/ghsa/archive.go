// SPDX-License-Identifier: AGPL-3.0-or-later

package ghsa

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
)

// Limits bound what a source may make antguard download and decompress. The
// zero value of a field selects its default.
type Limits struct {
	// MaxDownload is the largest archive accepted, in bytes. Default 1 GiB
	// (December 2026: 152 MiB).
	MaxDownload int64
	// MaxTotal is the largest decompressed size of the archive, in bytes.
	// Default 16 GiB (December 2026: about 1.5 GiB).
	MaxTotal int64
	// MaxEntry is the largest reviewed advisory, in bytes. Default 16 MiB.
	MaxEntry int64
	// MaxEntries is the largest number of archive entries. Default
	// 10,000,000 (December 2026: 864,130).
	MaxEntries int
	// MaxPage is the largest REST API response, in bytes. Default 64 MiB.
	MaxPage int64
	// MaxRequests is the largest number of REST API requests of one fetch.
	// Default 50, below the hourly quota of 60.
	MaxRequests int
}

func (l Limits) withDefaults() Limits {
	if l.MaxDownload <= 0 {
		l.MaxDownload = 1 << 30
	}
	if l.MaxTotal <= 0 {
		l.MaxTotal = 16 << 30
	}
	if l.MaxEntry <= 0 || l.MaxEntry > osv.MaxRecordSize {
		l.MaxEntry = osv.MaxRecordSize
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = 10_000_000
	}
	if l.MaxPage <= 0 {
		l.MaxPage = 64 << 20
	}
	if l.MaxRequests <= 0 {
		l.MaxRequests = 50
	}
	return l
}

type entryKind int

const (
	entryReviewed entryKind = iota
	entryUnreviewed
	entryUnknown
)

// archiveEntry is one advisory file. data is only set for reviewed ones.
type archiveEntry struct {
	kind entryKind
	// path is relative to the repository root.
	path string
	id   string
	data []byte
}

// archiveHead identifies the content of an archive.
type archiveHead struct {
	// commit is the commit "git archive" recorded, "" if absent.
	commit string
	// time is the modification time of the entries: the commit time.
	time time.Time
}

const (
	reviewedDir   = "advisories/github-reviewed/"
	unreviewedDir = "advisories/unreviewed/"
)

var (
	// reviewedPath is the layout of reviewed advisories below reviewedDir.
	reviewedPath = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})/(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\.json$`)
	commitID     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// boundedReader fails, instead of ending, when more than left bytes are
// read, so that a cut archive is never taken for a complete one.
type boundedReader struct {
	r    io.Reader
	left int64
}

var errTooLarge = errors.New("the decompressed archive is too large")

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// readArchive reads a gzip compressed tar archive of the repository in one
// pass and calls fn for every advisory file, after calling start once.
// Nothing is written to disk. Everything else in the archive is skipped,
// but an unsafe name anywhere, or a file among the reviewed advisories that
// does not follow the known layout, is an error: the archive is then not
// what GitHub publishes, or its layout changed and records would be missed.
func readArchive(ctx context.Context, r io.Reader, lim Limits, start func(archiveHead) error, fn func(archiveEntry) error) error {
	lim = lim.withDefaults()
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %w", ErrInvalid, fmt.Errorf(format, args...))
	}
	gz, err := gzip.NewReader(bufio.NewReaderSize(r, 1<<20))
	if err != nil {
		return bad("archive: %w", err)
	}
	body := &boundedReader{r: gz, left: lim.MaxTotal}
	tr := tar.NewReader(body)
	var head archiveHead
	started := false
	root := ""
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bad("archive: %w", err)
		}
		if n >= lim.MaxEntries {
			return bad("the archive has more than %d entries", lim.MaxEntries)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			if c := h.PAXRecords["comment"]; commitID.MatchString(c) {
				head.commit = c
			}
			continue
		}
		dir, rel, ok := splitName(h.Name)
		if !ok || root != "" && dir != root {
			return bad("unexpected entry name %q", h.Name)
		}
		root = dir
		if !started {
			started = true
			head.time = h.ModTime.UTC()
			if err := start(head); err != nil {
				return err
			}
		}
		if h.Typeflag == tar.TypeDir || !strings.HasPrefix(rel, "advisories/") {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return bad("entry %q is not a regular file", h.Name)
		}
		e := archiveEntry{path: rel}
		switch {
		case strings.HasPrefix(rel, unreviewedDir):
			e.kind = entryUnreviewed
		case !strings.HasPrefix(rel, reviewedDir):
			e.kind = entryUnknown
		default:
			m := reviewedPath.FindStringSubmatch(rel[len(reviewedDir):])
			if m == nil || m[1] != m[2] {
				return bad("unexpected file %q among the reviewed advisories", h.Name)
			}
			if h.Size > lim.MaxEntry {
				return bad("entry %q is %d bytes, limit %d", h.Name, h.Size, lim.MaxEntry)
			}
			e.id = m[1]
			if e.data, err = io.ReadAll(tr); err != nil {
				return bad("entry %q: %w", h.Name, err)
			}
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	// The tar reader stops at the end marker; reading on makes gzip verify
	// the checksum and the length of the whole archive.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return bad("archive: %w", err)
	}
	return nil
}

// splitName splits an entry name into the top directory and the path in the
// repository. ok is false for a name that is absolute, leaves the top
// directory or is not in its simplest form.
func splitName(name string) (root, rel string, ok bool) {
	name = strings.TrimSuffix(name, "/")
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") || path.Clean(name) != name {
		return "", "", false
	}
	root, rel, _ = strings.Cut(name, "/")
	return root, rel, root != "." && root != ".."
}
