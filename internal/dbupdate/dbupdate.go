// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dbupdate updates the local vulnerability database from the OSV
// exports ("osv-direct" mode, [Update]), the CISA KEV catalog ([UpdateKEV])
// and the GitHub Advisory Database ([UpdateGHSA], [UpdateGHSAMalware]). It
// also builds a new database ([Build]) and moves one to a machine without
// network access ([Export], [Import]).
//
// An update never modifies the database in use. It copies the current
// database to a temporary file next to it, imports into the copy, checks the
// copy's integrity and only then renames it over the original. If anything
// fails or the update is interrupted, the temporary file is removed and the
// previous database stays as it was.
//
// Updates of one database are serialized by an operating system lock on a
// file next to it ([storage.TryLock]); a second concurrent update fails at
// once with [storage.ErrLocked] instead of racing the first one to the
// final rename. Readers need no lock: on Unix they keep reading the file
// they opened; on Windows the rename fails while a reader has the file
// open, Update retries briefly and then reports [storage.ErrInUse].
package dbupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// SourcePrefix prefixes the source freshness entries written by this mode,
// one per ecosystem, for example "osv-direct/Go". The distinct name keeps
// data obtained without the signed database distribution recognizable.
const SourcePrefix = "osv-direct/"

// etagKey is the metadata key holding the ETag of an ecosystem export.
func etagKey(eco domain.Ecosystem) string { return "osv-direct.etag." + string(eco) }

// Options configure [Update].
type Options struct {
	// Path is the database file to update.
	Path string
	// Ecosystems are the OSV ecosystems to import.
	Ecosystems []domain.Ecosystem
	// Fresh builds a new database instead of copying the current one, and
	// ignores stored ETags.
	Fresh bool
	// Provider fetches the exports.
	Provider *osv.Provider
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// OnEcosystem, if set, is called when an ecosystem starts.
	OnEcosystem func(eco domain.Ecosystem, url string)
	// Lock is the update lock of Path, already held by the caller (for
	// example to cover network requests made before Update). When nil,
	// Update takes the lock itself and releases it before returning.
	Lock *storage.Lock
}

// Replacing the database is retried while another process has it open
// (Windows only); tests shorten the delay.
var (
	replaceFile     = storage.Replace
	replaceAttempts = 10
	replaceDelay    = 300 * time.Millisecond
)

// AcquireLock takes the update lock of the database at path. A held lock
// yields an error matching [storage.ErrLocked] with the reason
// [domain.ReasonDBUpdateFailed].
func AcquireLock(path string) (*storage.Lock, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	l, err := storage.TryLock(path)
	if errors.Is(err, storage.ErrLocked) {
		return nil, exitcode.New(domain.ReasonDBUpdateFailed, err)
	}
	return l, err
}

// Report describes a completed update.
type Report struct {
	Path     string
	Archives []*osv.ArchiveResult
	// Advisories is the number of advisories in the database afterwards.
	Advisories int64
	// SizeBytes is the size of the database file afterwards.
	SizeBytes int64
	Duration  time.Duration
}

// Update imports the requested ecosystems into the database at opts.Path,
// creating it if needed. On error the existing database is unchanged.
// Download and archive failures carry the reason [domain.ReasonDBUpdateFailed].
func Update(ctx context.Context, opts Options) (*Report, error) {
	if opts.Provider == nil {
		return nil, errors.New("no provider")
	}
	if len(opts.Ecosystems) == 0 {
		return nil, errors.New("no ecosystems to update")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	rep := &Report{}
	path, size, err := apply(ctx, copyOptions{
		Path: opts.Path, Fresh: opts.Fresh, Lock: opts.Lock, Logger: opts.Logger, Now: opts.Now,
	}, func(st *storage.Store, fresh bool) error {
		for _, eco := range opts.Ecosystems {
			res, err := importEcosystem(ctx, st, opts, eco, fresh)
			if err != nil {
				return err
			}
			rep.Archives = append(rep.Archives, res)
		}
		var err error
		rep.Advisories, err = st.CountAdvisories(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	rep.Path = path
	rep.SizeBytes = size
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// copyOptions configure [apply].
type copyOptions struct {
	Path   string
	Fresh  bool
	Lock   *storage.Lock
	Logger *slog.Logger
	Now    func() time.Time
}

// apply runs fn on a copy of the database at opts.Path (a new database if
// it does not exist or opts.Fresh is set; fn learns which), records the
// build time, checks the copy and renames it over the original. It
// returns the absolute path and the size of the new database. On error
// the original is unchanged and the copy is removed.
func apply(ctx context.Context, opts copyOptions, fn func(st *storage.Store, fresh bool) error) (_ string, _ int64, retErr error) {
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return "", 0, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, fmt.Errorf("create database directory: %w", err)
	}
	if opts.Lock == nil {
		l, err := AcquireLock(path)
		if err != nil {
			return "", 0, err
		}
		defer func() { _ = l.Unlock() }()
	} else if opts.Lock.Path() != path {
		return "", 0, fmt.Errorf("lock for %s does not cover %s", opts.Lock.Path(), path)
	}

	tmp, err := tempName(dir)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if retErr != nil {
			removeDB(tmp)
		}
	}()

	fresh := opts.Fresh
	if !fresh {
		err := storage.Snapshot(ctx, path, tmp)
		switch {
		case errors.Is(err, storage.ErrMissing):
			fresh = true
		case err != nil:
			return "", 0, fmt.Errorf("copy current database (use --fresh to rebuild it): %w", err)
		}
	}
	opts.Logger.Debug("updating database copy", "path", path, "temp", tmp, "fresh", fresh)

	st, err := storage.Open(ctx, tmp, storage.Options{})
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if st != nil {
			_ = st.Close()
		}
	}()

	if err := fn(st, fresh); err != nil {
		return "", 0, err
	}
	if err := st.Update(ctx, func(tx *storage.Tx) error {
		return tx.SetBuiltAt(ctx, opts.Now())
	}); err != nil {
		return "", 0, err
	}
	if err := st.Check(ctx); err != nil {
		return "", 0, err
	}
	err = st.Close()
	st = nil
	if err != nil {
		return "", 0, err
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if err := replace(ctx, tmp, path); err != nil {
		return "", 0, err
	}
	var size int64
	if fi, err := os.Stat(path); err == nil {
		size = fi.Size()
	}
	return path, size, nil
}

// importEcosystem imports one export in one transaction.
func importEcosystem(ctx context.Context, st *storage.Store, opts Options, eco domain.Ecosystem, fresh bool) (*osv.ArchiveResult, error) {
	req := osv.ArchiveRequest{Ecosystem: eco}
	var previousUpstream time.Time
	if !fresh {
		etag, _, err := st.MetadataValue(ctx, etagKey(eco))
		if err != nil {
			return nil, err
		}
		req.ETag = etag
		meta, err := st.Metadata(ctx)
		if err != nil {
			return nil, err
		}
		for _, f := range meta.Sources {
			if f.Source == SourcePrefix+string(eco) {
				previousUpstream = f.UpstreamModified
			}
		}
	}
	url := opts.Provider.ArchiveURL(eco)
	if opts.OnEcosystem != nil {
		opts.OnEcosystem(eco, url)
	}

	var res *osv.ArchiveResult
	licenses := map[storage.DataLicense]bool{}
	err := st.Update(ctx, func(tx *storage.Tx) error {
		var err error
		res, err = opts.Provider.FetchArchive(ctx, req,
			func(n *osv.Normalized) error {
				a := n.Advisory
				src := osv.SourceForID(a.ID)
				licenses[storage.DataLicense{
					Source:      "osv/" + src.Name,
					License:     a.DataLicense,
					Attribution: src.Title + ", via OSV.dev",
					URL:         osv.DataSourcesURL,
				}] = true
				return tx.PutAdvisory(ctx, a, n.Raw)
			},
			func(e *osv.RecordError) {
				opts.Logger.Info("skipped OSV record that could not be normalized",
					"ecosystem", eco, "entry", e.Entry, "error", e.Err)
			})
		if err != nil {
			return err
		}
		upstream := res.LastModified
		if upstream.IsZero() {
			upstream = res.Newest
		}
		if upstream.IsZero() && res.NotModified {
			// An unchanged export may be answered without validators;
			// the stored content is still as new as before.
			upstream = previousUpstream
		}
		if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{
			Source:           SourcePrefix + string(eco),
			FetchedAt:        res.FetchedAt,
			UpstreamModified: upstream,
			Origin:           res.URL,
		}); err != nil {
			return err
		}
		if res.ETag != "" {
			if err := tx.SetMetadata(ctx, etagKey(eco), res.ETag); err != nil {
				return err
			}
		}
		keys := make([]storage.DataLicense, 0, len(licenses))
		for l := range licenses {
			keys = append(keys, l)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].Source != keys[j].Source {
				return keys[i].Source < keys[j].Source
			}
			return keys[i].License < keys[j].License
		})
		for _, l := range keys {
			if err := tx.SetDataLicense(ctx, l); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, osv.ErrNetwork) || errors.Is(err, osv.ErrArchive) {
			return nil, exitcode.New(domain.ReasonDBUpdateFailed, fmt.Errorf("%s: %w", eco, err))
		}
		return nil, err
	}
	return res, nil
}

// replace swaps the new database in, retrying while another process has
// the old one open (Windows). The final failure carries the reason
// [domain.ReasonDBUpdateFailed]; the old database is unchanged then.
func replace(ctx context.Context, tmp, path string) error {
	var err error
	for attempt := 1; ; attempt++ {
		err = replaceFile(tmp, path)
		if err == nil || !errors.Is(err, storage.ErrInUse) {
			return err
		}
		if attempt >= replaceAttempts {
			return exitcode.New(domain.ReasonDBUpdateFailed, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(replaceDelay):
		}
	}
}

// tempName returns an unused file name in dir for the database copy. The
// file itself is not left behind: VACUUM INTO and SQLite want to create it.
func tempName(dir string) (string, error) {
	f, err := os.CreateTemp(dir, ".vulndb-update-*.sqlite")
	if err != nil {
		return "", fmt.Errorf("create temporary database: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}
