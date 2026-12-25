// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

// crates.io feed facts.
const (
	// CratesDumpURL is the daily database dump of crates.io, documented at
	// https://crates.io/data-access.
	CratesDumpURL = "https://static.crates.io/db-dump.zip"
	// CratesSourceName names the crates.io release index in the database.
	CratesSourceName = "release-index/crates.io"
)

const (
	cratesMetadataFile = "metadata.json"
	cratesFile         = "data/crates.csv"
	versionsFile       = "data/versions.csv"

	maxCratesMetadata = 64 << 10
	// maxCrates, maxVersions and maxVersionText bound what is kept in
	// memory: names, and 12 bytes (see [versionRef]) plus the version text per version. The
	// dump of December 2026 has about 4 million versions.
	maxCrates      = 5_000_000
	maxVersions    = 30_000_000
	maxVersionText = 512 << 20
	maxCrateName   = 64

	// dumpDuration is how much later than the start of the dump its
	// snapshot may have been taken.
	dumpDuration = time.Hour
	// dumpOverlap is how far before the previous dump an update reads
	// again: a version is stamped when its transaction starts and visible
	// only once that is committed.
	dumpOverlap = time.Hour
	// maxDumpRestarts bounds how often a dump that is replaced during the
	// download is started over.
	maxDumpRestarts = 2

	// Cursor forms: a time to start from, or the dump that was read last.
	cursorSince = "since:"
	cursorDump  = "dump:"

	pgTimestamp = "2006-01-02 15:04:05.999999999-07"
)

// CratesOptions configure a [Crates] source.
type CratesOptions struct {
	// URL is the location of the dump; empty means [CratesDumpURL].
	URL string
	// Client performs the requests; nil means a default [inet.Client].
	Client *inet.Client
	// Progress, if set, is called during the download with the bytes
	// received so far and the bytes that will be needed in all.
	Progress func(received, total int64)
}

// Crates reads the daily crates.io database dump. It is a snapshot, not a
// feed: one page holds everything, and an update reads the next dump as a
// whole. Of the archive only three files are downloaded, with range
// requests. Yanked versions are included, because yanking does not unpublish,
// and named as such in the listing.
type Crates struct {
	url      string
	client   *inet.Client
	progress func(received, total int64)
	stall    time.Duration
}

// NewCrates returns a crates.io dump source.
func NewCrates(opts CratesOptions) (*Crates, error) {
	if opts.URL == "" {
		opts.URL = CratesDumpURL
	}
	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("crates.io dump url: %w", err)
	}
	if err := inet.CheckURL(u); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = inet.New(inet.Options{})
	}
	return &Crates{url: opts.URL, client: opts.Client, progress: opts.Progress, stall: stallTimeout}, nil
}

// Ecosystem implements [Source].
func (*Crates) Ecosystem() string { return string(domain.EcosystemCratesIO) }

// Name implements [Source].
func (*Crates) Name() string { return CratesSourceName }

// Scope implements [Source].
func (*Crates) Scope() string { return "" }

// Origin implements [Source].
func (c *Crates) Origin() string { return c.url }

// License implements [Source]. Neither the dump nor the data access policy
// states a license.
func (*Crates) License() (spdx, attribution, link string) {
	return "NOASSERTION", "crates.io database dump (static.crates.io)", "https://crates.io/data-access"
}

// Start implements [Source].
func (*Crates) Start(_ context.Context, from time.Time) (string, error) {
	return cursorSince + from.UTC().Format(time.RFC3339Nano), nil
}

// Next implements [Source]. When the dump is still the one the cursor
// names, only its metadata is downloaded.
func (c *Crates) Next(ctx context.Context, cursor string) (Page, error) {
	var since, previous time.Time
	var err error
	if s, ok := strings.CutPrefix(cursor, cursorDump); ok {
		previous, err = time.Parse(time.RFC3339Nano, s)
		since = previous.Add(-dumpOverlap)
	} else if s, ok := strings.CutPrefix(cursor, cursorSince); ok {
		since, err = time.Parse(time.RFC3339Nano, s)
	} else {
		err = errors.New("unknown form")
	}
	if err != nil {
		return Page{}, fmt.Errorf("crates.io cursor %q: %w", cursor, err)
	}
	for restarts := 0; ; restarts++ {
		page, err := c.read(ctx, since, previous)
		if errors.Is(err, errChanged) {
			if restarts < maxDumpRestarts {
				continue
			}
			err = fmt.Errorf("%w: %w", ErrNetwork, err)
		}
		if err != nil {
			return Page{}, fmt.Errorf("crates.io dump: %w", err)
		}
		if page.Next == "" {
			page.Next = cursor
		}
		return page, nil
	}
}

func (c *Crates) read(ctx context.Context, since, previous time.Time) (Page, error) {
	var received, total int64
	z, err := openRemoteZip(ctx, c.client, c.url, c.stall, func(n int) {
		received += int64(n)
		if c.progress != nil && total > 0 {
			c.progress(received, max(received, total))
		}
	})
	if err != nil {
		return Page{}, err
	}
	var made time.Time
	if err := z.read(cratesMetadataFile, maxCratesMetadata, func(r io.Reader) (err error) {
		made, err = parseDumpMetadata(r)
		return err
	}); err != nil {
		return Page{}, err
	}
	if !previous.IsZero() && !made.After(previous) {
		return Page{Done: true}, nil
	}
	total = received
	for _, name := range []string{versionsFile, cratesFile} {
		if f := z.files[name]; f != nil {
			total += int64(min(f.CompressedSize64, maxZipSize)) //nolint:gosec // bounded
		}
	}

	var vs *versionTable
	if err := z.read(versionsFile, maxZipFile, func(r io.Reader) (err error) {
		vs, err = readVersions(r, since, made.Add(dumpDuration))
		return err
	}); err != nil {
		return Page{}, err
	}
	var names map[uint32]string
	if err := z.read(cratesFile, maxZipFile, func(r io.Reader) (err error) {
		names, err = readCrates(r)
		return err
	}); err != nil {
		return Page{}, err
	}
	if err := vs.check(names); err != nil {
		return Page{}, err
	}
	page := Page{Next: cursorDump + made.Format(time.RFC3339Nano), Reached: made, Done: true, Listed: vs.listed(names)}
	page.Releases = make([]Release, len(vs.recent))
	for i, r := range vs.recent {
		page.Releases[i] = Release{Name: names[r.crate], Version: r.num, Published: r.created}
	}
	return page, nil
}

// parseDumpMetadata returns when the dump was started.
func parseDumpMetadata(r io.Reader) (time.Time, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return time.Time{}, err
	}
	var m struct {
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", ErrFeed, err)
	}
	t, err := time.Parse(time.RFC3339Nano, m.Timestamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: timestamp: %w", ErrFeed, err)
	}
	return t.UTC(), nil
}

// versionTable holds all versions of the dump, compactly: the texts in one
// buffer, and a reference per version.
type versionTable struct {
	text   []byte
	rows   []versionRef
	recent []recentVersion
}

type versionRef struct {
	crate uint32
	off   uint32
	len   uint8
	// yanked fits into the padding of the struct.
	yanked bool
}

type recentVersion struct {
	crate   uint32
	num     string
	created time.Time
}

func (t *versionTable) num(r versionRef) []byte { return t.text[r.off : r.off+uint32(r.len)] }

// readVersions reads versions.csv: all versions, and with their time those
// created at or after since. No version may be newer than latest.
func readVersions(r io.Reader, since, latest time.Time) (*versionTable, error) {
	c, err := newDumpCSV(r, "crate_id", "num", "created_at", "yanked")
	if err != nil {
		return nil, err
	}
	t := &versionTable{}
	for {
		v, err := c.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		crate, err := parseID(v[0])
		if err != nil {
			return nil, fmt.Errorf("%w: row %d: crate_id: %w", ErrFeed, c.row, err)
		}
		if !validText(v[1], 255, ".+-") {
			return nil, fmt.Errorf("%w: row %d: invalid version %q", ErrFeed, c.row, v[1])
		}
		created, err := time.Parse(pgTimestamp, string(v[2]))
		if err != nil {
			return nil, fmt.Errorf("%w: row %d: created_at: %w", ErrFeed, c.row, err)
		}
		if created.After(latest) {
			return nil, fmt.Errorf("%w: row %d: version created at %s, after the dump was made", ErrFeed, c.row, v[2])
		}
		yanked, err := parseBool(v[3])
		if err != nil {
			return nil, fmt.Errorf("%w: row %d: yanked: %w", ErrFeed, c.row, err)
		}
		if len(t.rows) == maxVersions || len(t.text)+len(v[1]) > maxVersionText {
			return nil, fmt.Errorf("%w: more than %d versions or %d bytes of version numbers", ErrFeed, maxVersions, maxVersionText)
		}
		t.rows = append(t.rows, versionRef{crate: crate, off: uint32(len(t.text)), len: uint8(len(v[1])), yanked: yanked}) //nolint:gosec // bounded above
		t.text = append(t.text, v[1]...)
		if !created.Before(since) {
			t.recent = append(t.recent, recentVersion{crate: crate, num: string(v[1]), created: created.UTC()})
		}
	}
	if len(t.rows) == 0 {
		return nil, fmt.Errorf("%w: no versions", ErrFeed)
	}
	slices.SortFunc(t.rows, func(a, b versionRef) int {
		return cmp.Or(cmp.Compare(a.crate, b.crate), slices.Compare(t.num(a), t.num(b)))
	})
	for i := 1; i < len(t.rows); i++ {
		if a, b := t.rows[i-1], t.rows[i]; a.crate == b.crate && slices.Equal(t.num(a), t.num(b)) {
			return nil, fmt.Errorf("%w: crate %d has version %q twice", ErrFeed, b.crate, t.num(b))
		}
	}
	return t, nil
}

// check makes sure every version belongs to a crate.
func (t *versionTable) check(names map[uint32]string) error {
	for _, r := range t.rows {
		if _, ok := names[r.crate]; !ok {
			return fmt.Errorf("%w: version %q belongs to crate %d, which is not in %s", ErrFeed, t.num(r), r.crate, cratesFile)
		}
	}
	return nil
}

// listed yields every crate that has versions, with all of them.
func (t *versionTable) listed(names map[uint32]string) iter.Seq[Listing] {
	return func(yield func(Listing) bool) {
		var versions, yanked []string
		for i, r := range t.rows {
			v := string(t.num(r))
			versions = append(versions, v)
			if r.yanked {
				yanked = append(yanked, v)
			}
			if i+1 < len(t.rows) && t.rows[i+1].crate == r.crate {
				continue
			}
			if !yield(Listing{Name: names[r.crate], Versions: versions, Yanked: yanked}) {
				return
			}
			versions, yanked = versions[:0], yanked[:0]
		}
	}
}

// readCrates reads crates.csv: the name of every crate, in the form of
// the index, by its ID.
func readCrates(r io.Reader) (map[uint32]string, error) {
	c, err := newDumpCSV(r, "id", "name")
	if err != nil {
		return nil, err
	}
	names := map[uint32]string{}
	seen := map[string]struct{}{}
	for {
		v, err := c.next()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		id, err := parseID(v[0])
		if err != nil {
			return nil, fmt.Errorf("%w: row %d: id: %w", ErrFeed, c.row, err)
		}
		if !validText(v[1], maxCrateName, "-_") {
			return nil, fmt.Errorf("%w: row %d: invalid crate name %q", ErrFeed, c.row, v[1])
		}
		name, _ := releaseindex.Key(domain.EcosystemCratesIO, string(v[1]), "")
		if _, dup := names[id]; dup {
			return nil, fmt.Errorf("%w: row %d: crate ID %d is used twice", ErrFeed, c.row, id)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: row %d: crate name %q is used twice", ErrFeed, c.row, v[1])
		}
		if len(names) == maxCrates {
			return nil, fmt.Errorf("%w: more than %d crates", ErrFeed, maxCrates)
		}
		names[id] = name
		seen[name] = struct{}{}
	}
}

// parseBool reads a boolean as PostgreSQL writes it.
func parseBool(b []byte) (bool, error) {
	switch string(b) {
	case "t":
		return true, nil
	case "f":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", b)
}

func parseID(b []byte) (uint32, error) {
	n, err := strconv.ParseUint(string(b), 10, 32)
	return uint32(n), err //nolint:gosec // 32 bits asked for
}

// validText accepts 1 to limit ASCII letters, digits and characters of
// extra.
func validText(b []byte, limit int, extra string) bool {
	if len(b) == 0 || len(b) > limit {
		return false
	}
	for _, c := range b {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && strings.IndexByte(extra, c) < 0 {
			return false
		}
	}
	return true
}
