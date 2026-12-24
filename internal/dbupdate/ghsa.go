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
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Metadata keys of the GitHub Advisory Database sources.
const (
	ghsaETagKey       = "ghsa.etag"
	ghsaCommitKey     = "ghsa.commit"
	ghsaCommitTimeKey = "ghsa.commit_time"
	// malwareSinceKey is the start of the period the stored malware
	// advisories cover, malwareReachedKey its end.
	malwareSinceKey   = "ghsa-malware.since"
	malwareReachedKey = "ghsa-malware.reached"
)

const (
	// MalwareWindow is how far back the first malware update reaches. The
	// OSV exports hold the history; reading all of it from the REST API
	// would take many hours under its quota.
	MalwareWindow = 14 * 24 * time.Hour
	// malwareOverlap is read again after a complete update, in case an
	// advisory became visible later than its change time says.
	malwareOverlap = time.Hour
)

// ErrGHSARollback means the downloaded repository is older than the one
// already imported.
var ErrGHSARollback = errors.New("downloaded advisory database is older than the stored one")

// GHSAOptions configure [UpdateGHSA] and [UpdateGHSAMalware].
type GHSAOptions struct {
	// Path is the database file to update.
	Path string
	// Provider fetches the advisories.
	Provider *ghsa.Provider
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// Lock is the update lock of Path, already held by the caller; nil
	// makes the update take it itself.
	Lock *storage.Lock
}

// GHSAReport describes a completed update from the GitHub Advisory
// Database. Reviewed or Malware is set, depending on the source.
type GHSAReport struct {
	Path     string
	Reviewed *ghsa.ReviewedResult
	Malware  *ghsa.MalwareResult
	// Since is the start of the period the stored malware advisories cover.
	Since time.Time
	// Stored is the number of records of the source in the database, and
	// Linked how many of them share an identifier with an OSV record.
	Stored, Linked int64
	// Missing are advisories stored earlier that the repository no longer
	// lists as reviewed. They are kept: the source did not withdraw them.
	Missing []domain.AdvisoryID
	// Advisories is the number of advisories in the database.
	Advisories int64
	SizeBytes  int64
	Duration   time.Duration
}

// UpdateGHSA imports the reviewed advisories of the GitHub Advisory
// Database into the database at opts.Path, creating it if needed. Records
// are stored next to those of other sources with the same ID and never
// replace them. Like [Update] it works on a copy and leaves the database
// unchanged on error.
func UpdateGHSA(ctx context.Context, opts GHSAOptions) (*GHSAReport, error) {
	return updateGHSA(ctx, opts, ghsa.SourceReviewed, importReviewed)
}

// UpdateGHSAMalware imports the malicious package advisories that changed
// since the last update, or within [MalwareWindow] the first time. When the
// quota of the API runs out, what was read is kept and the source is
// recorded as current only up to that point, so it goes stale unless a
// later update catches up.
func UpdateGHSAMalware(ctx context.Context, opts GHSAOptions) (*GHSAReport, error) {
	return updateGHSA(ctx, opts, ghsa.SourceMalware, importMalware)
}

func updateGHSA(ctx context.Context, opts GHSAOptions, source string,
	fn func(context.Context, *storage.Store, GHSAOptions, *GHSAReport) error) (*GHSAReport, error) {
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
	rep := &GHSAReport{}
	path, size, err := apply(ctx, copyOptions{
		Path: opts.Path, Lock: opts.Lock, Logger: opts.Logger, Now: opts.Now,
	}, func(st *storage.Store, _ bool) error {
		if err := fn(ctx, st, opts, rep); err != nil {
			return err
		}
		stored, err := st.RecordIDs(ctx, source)
		if err != nil {
			return err
		}
		rep.Stored = int64(len(stored))
		if rep.Linked, err = st.CountLinkedRecords(ctx, source); err != nil {
			return err
		}
		rep.Advisories, err = st.CountAdvisories(ctx)
		return err
	})
	if err != nil {
		for _, target := range []error{inet.ErrNetwork, ghsa.ErrInvalid, ghsa.ErrRateLimited, ErrGHSARollback} {
			if errors.Is(err, target) {
				return nil, exitcode.New(domain.ReasonDBUpdateFailed, fmt.Errorf("%s: %w", source, err))
			}
		}
		return nil, err
	}
	rep.Path, rep.SizeBytes = path, size
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// storedSource returns the freshness entry of a source and whether the
// database has one.
func storedSource(ctx context.Context, st *storage.Store, source string) (storage.SourceFreshness, bool, error) {
	meta, err := st.Metadata(ctx)
	if err != nil {
		return storage.SourceFreshness{}, false, err
	}
	for _, f := range meta.Sources {
		if f.Source == source {
			return f, true, nil
		}
	}
	return storage.SourceFreshness{}, false, nil
}

// timeValue reads a time stored as metadata; zero when absent.
func timeValue(ctx context.Context, st *storage.Store, key string) (time.Time, error) {
	v, ok, err := st.MetadataValue(ctx, key)
	if err != nil || !ok {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("metadata %s: %w", key, err)
	}
	return t, nil
}

func setGHSALicense(ctx context.Context, tx *storage.Tx, source string) error {
	return tx.SetDataLicense(ctx, storage.DataLicense{
		Source: source, License: ghsa.License, Attribution: ghsa.Attribution, URL: ghsa.LicenseURL,
	})
}

func importReviewed(ctx context.Context, st *storage.Store, opts GHSAOptions, rep *GHSAReport) error {
	previous, have, err := storedSource(ctx, st, ghsa.SourceReviewed)
	if err != nil {
		return err
	}
	etag := ""
	var commitTime time.Time
	if have {
		// The validator is only used when its data is present, so that
		// "not modified" never stands in for missing data.
		if etag, _, err = st.MetadataValue(ctx, ghsaETagKey); err != nil {
			return err
		}
		if commitTime, err = timeValue(ctx, st, ghsaCommitTimeKey); err != nil {
			return err
		}
	}
	missing, err := st.RecordIDs(ctx, ghsa.SourceReviewed)
	if err != nil {
		return err
	}
	return st.Update(ctx, func(tx *storage.Tx) error {
		res, err := opts.Provider.FetchReviewed(ctx, etag,
			func(r *ghsa.ReviewedResult) error {
				if r.CommitTime.Before(commitTime) {
					return fmt.Errorf("%w: downloaded %s, stored %s", ErrGHSARollback,
						r.CommitTime.Format(time.RFC3339), commitTime.Format(time.RFC3339))
				}
				return nil
			},
			func(n *osv.Normalized) error {
				delete(missing, n.Advisory.ID)
				return tx.PutAdvisory(ctx, n.Advisory, n.Raw)
			},
			func(id string, err error) {
				// The record is still published; an earlier version of it
				// stays in the database.
				delete(missing, domain.AdvisoryID(id))
				opts.Logger.Warn("skipped GitHub advisory that could not be normalized", "id", id, "error", err)
			})
		if err != nil {
			return err
		}
		rep.Reviewed = res
		upstream := previous.UpstreamModified
		if !res.NotModified {
			upstream = res.CommitTime
			for id := range missing {
				rep.Missing = append(rep.Missing, id)
			}
			rep.Missing = domain.SortAdvisoryIDs(rep.Missing)
			if len(rep.Missing) > 0 {
				opts.Logger.Warn("advisories are no longer in the GitHub Advisory Database; the stored records are kept", "ids", rep.Missing)
			}
			for k, v := range map[string]string{
				ghsaETagKey: res.ETag, ghsaCommitKey: res.Commit, ghsaCommitTimeKey: res.CommitTime.Format(time.RFC3339),
			} {
				if err := tx.SetMetadata(ctx, k, v); err != nil {
					return err
				}
			}
		}
		if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{
			Source: ghsa.SourceReviewed, FetchedAt: res.FetchedAt, UpstreamModified: upstream, Origin: res.URL,
		}); err != nil {
			return err
		}
		return setGHSALicense(ctx, tx, ghsa.SourceReviewed)
	})
}

func importMalware(ctx context.Context, st *storage.Store, opts GHSAOptions, rep *GHSAReport) error {
	previous, have, err := storedSource(ctx, st, ghsa.SourceMalware)
	if err != nil {
		return err
	}
	var from time.Time
	if have {
		if rep.Since, err = timeValue(ctx, st, malwareSinceKey); err != nil {
			return err
		}
		if from, err = timeValue(ctx, st, malwareReachedKey); err != nil {
			return err
		}
	}
	now := opts.Now()
	if rep.Since.IsZero() || from.IsZero() || from.After(now) {
		from = now.Add(-MalwareWindow).UTC().Truncate(time.Second)
		rep.Since = from
	}
	return st.Update(ctx, func(tx *storage.Tx) error {
		res, err := opts.Provider.FetchMalware(ctx, from,
			func(n *osv.Normalized) error {
				for _, note := range n.Notes {
					opts.Logger.Info("GitHub malware advisory", "id", n.Advisory.ID, "note", note.String())
				}
				return tx.PutAdvisory(ctx, n.Advisory, n.Raw)
			},
			func(id string, err error) {
				opts.Logger.Warn("skipped GitHub advisory that could not be normalized", "id", id, "error", err)
			})
		if err != nil {
			return err
		}
		rep.Malware = res
		next := res.Reached
		if res.Complete {
			next = next.Add(-malwareOverlap)
		}
		if next.Before(from) {
			next = from
		}
		for k, v := range map[string]time.Time{malwareSinceKey: rep.Since, malwareReachedKey: next} {
			if err := tx.SetMetadata(ctx, k, v.UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		upstream := res.Newest
		if upstream.IsZero() {
			upstream = previous.UpstreamModified
		}
		// The age of the source counts from the moment up to which it is
		// complete, so an update cut short by the quota does not make it
		// look current.
		if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{
			Source: ghsa.SourceMalware, FetchedAt: res.Reached, UpstreamModified: upstream,
			Origin: fmt.Sprintf("%s (changes since %s)", res.URL, rep.Since.Format(time.DateOnly)),
		}); err != nil {
			return err
		}
		return setGHSALicense(ctx, tx, ghsa.SourceMalware)
	})
}
