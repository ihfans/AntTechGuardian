// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Metadata keys of the KEV catalog download.
const (
	kevETagKey         = "cisa-kev.etag"
	kevLastModifiedKey = "cisa-kev.last_modified"
)

// ErrKEVRollback means the downloaded KEV catalog is older than the one
// already stored. It is refused, so that a stale or replayed copy of the
// feed cannot silently replace newer data.
var ErrKEVRollback = errors.New("downloaded KEV catalog is older than the stored one")

// KEVOptions configure [UpdateKEV].
type KEVOptions struct {
	// Path is the database file to update.
	Path string
	// Provider fetches the catalog.
	Provider *kev.Provider
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// Lock is the update lock of Path, already held by the caller; nil
	// makes UpdateKEV take it itself.
	Lock *storage.Lock
}

// KEVReport describes a completed KEV update.
type KEVReport struct {
	Path string
	// Fetch is the result of the download. Its Catalog is nil when the
	// feed was not modified.
	Fetch *kev.Result
	// Catalog is the stored catalog afterwards.
	Catalog storage.KEVCatalog
	// Coverage is computed on the updated database.
	Coverage storage.KEVCoverage
	// Advisories is the number of advisories in the database.
	Advisories int64
	SizeBytes  int64
	Duration   time.Duration
}

// UpdateKEV downloads the CISA KEV catalog and replaces the stored copy in
// the database at opts.Path, creating the database if needed. Like
// [Update] it works on a copy and leaves the database unchanged on error.
// Download failures, invalid catalogs and a catalog older than the stored
// one carry the reason [domain.ReasonDBUpdateFailed].
func UpdateKEV(ctx context.Context, opts KEVOptions) (*KEVReport, error) {
	if opts.Provider == nil {
		return nil, errors.New("no provider")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	rep := &KEVReport{}
	path, size, err := apply(ctx, copyOptions{
		Path: opts.Path, Lock: opts.Lock, Logger: opts.Logger, Now: opts.Now,
	}, func(st *storage.Store, _ bool) error {
		if err := importKEV(ctx, st, opts, rep); err != nil {
			return err
		}
		var err error
		if rep.Coverage, err = st.KEVCoverage(ctx); err != nil {
			return err
		}
		rep.Advisories, err = st.CountAdvisories(ctx)
		return err
	})
	if err != nil {
		if errors.Is(err, kev.ErrNetwork) || errors.Is(err, kev.ErrCatalog) || errors.Is(err, ErrKEVRollback) {
			return nil, exitcode.New(domain.ReasonDBUpdateFailed, fmt.Errorf("%s: %w", kev.SourceName, err))
		}
		return nil, err
	}
	rep.Path = path
	rep.SizeBytes = size
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// importKEV fetches the catalog and stores it in one transaction.
func importKEV(ctx context.Context, st *storage.Store, opts KEVOptions, rep *KEVReport) error {
	stored, haveCatalog, err := st.KEVCatalog(ctx)
	if err != nil {
		return err
	}
	var req kev.Request
	if haveCatalog {
		// Validators are only used when the catalog they belong to is
		// present, so a 304 never stands in for missing data.
		if req.ETag, _, err = st.MetadataValue(ctx, kevETagKey); err != nil {
			return err
		}
		lm, ok, err := st.MetadataValue(ctx, kevLastModifiedKey)
		if err != nil {
			return err
		}
		if ok {
			if t, err := time.Parse(time.RFC3339, lm); err == nil {
				req.LastModified = t
			}
		}
	}
	res, err := opts.Provider.Fetch(ctx, req)
	if err != nil {
		return err
	}
	rep.Fetch = res
	if res.NotModified && !haveCatalog {
		return fmt.Errorf("%w: the server reported the catalog unchanged, but none is stored", kev.ErrNetwork)
	}
	return st.Update(ctx, func(tx *storage.Tx) error {
		cat := stored
		if !res.NotModified {
			c := res.Catalog
			if haveCatalog && c.Released.Before(stored.Released) {
				return fmt.Errorf("%w: downloaded %s (released %s), stored %s (released %s)", ErrKEVRollback,
					c.Version, c.Released.Format(time.RFC3339), stored.Version, stored.Released.Format(time.RFC3339))
			}
			cat = storage.KEVCatalog{
				Version:   c.Version,
				Released:  c.Released,
				Count:     int64(c.Count),
				Title:     c.Title,
				URL:       res.URL,
				FetchedAt: res.FetchedAt,
			}
			entries := make([]storage.KEVEntry, 0, len(c.Entries))
			for _, e := range c.Entries {
				entries = append(entries, storage.KEVEntry{
					CVE:               e.CVE,
					VendorProject:     e.VendorProject,
					Product:           e.Product,
					VulnerabilityName: e.VulnerabilityName,
					DateAdded:         e.DateAdded,
					ShortDescription:  e.ShortDescription,
					RequiredAction:    e.RequiredAction,
					DueDate:           e.DueDate,
					RansomwareUse:     e.RansomwareUse,
					ForensicTriage:    e.ForensicTriage,
					Notes:             e.Notes,
					CWEs:              e.CWEs,
				})
			}
			if err := tx.ReplaceKEV(ctx, cat, entries); err != nil {
				return err
			}
		}
		rep.Catalog = cat
		if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{
			Source:           kev.SourceName,
			FetchedAt:        res.FetchedAt,
			UpstreamModified: cat.Released,
			Origin:           res.URL,
		}); err != nil {
			return err
		}
		if res.ETag != "" {
			if err := tx.SetMetadata(ctx, kevETagKey, res.ETag); err != nil {
				return err
			}
		}
		if !res.LastModified.IsZero() {
			if err := tx.SetMetadata(ctx, kevLastModifiedKey, res.LastModified.UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		return tx.SetDataLicense(ctx, storage.DataLicense{
			Source:      kev.SourceName,
			License:     kev.License,
			Attribution: kev.Attribution,
			URL:         kev.LicenseURL,
		})
	})
}
