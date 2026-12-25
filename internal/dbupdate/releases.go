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
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// ReleaseSourcePrefix starts the name of every release index source in the
// database ("release-index/go"). These sources feed the release cooldown
// only; they are not advisory sources.
const ReleaseSourcePrefix = "release-index/"

// How far back the release index reaches by default.
const (
	DefaultReleaseWindow = 30 * 24 * time.Hour
	// DefaultGoReleaseWindow is shorter because every client reads the Go
	// index itself, page by page: 30 days take about 7,000 requests.
	DefaultGoReleaseWindow = 7 * 24 * time.Hour
)

// ReleaseWindow returns how far back the release index of an ecosystem
// reaches when no window is asked for.
func ReleaseWindow(ecosystem string) time.Duration {
	if ecosystem == string(domain.EcosystemGo) {
		return DefaultGoReleaseWindow
	}
	return DefaultReleaseWindow
}

// cutTolerance is how much longer than the window of this run the stored
// index may reach without a report that it is cut. How far it reached is
// measured at the end of the update that wrote it, so it includes the time
// that update took: hours for a long Go window.
const cutTolerance = 12 * time.Hour

// cutsIndex reports whether an update with the given window removes a part of
// an index that reached back stored. The same window moves on with every
// update; that is not a cut.
func cutsIndex(stored, window time.Duration) bool {
	return stored-window >= min(cutTolerance, window/2)
}

// maxFutureSkew is how far ahead of the local clock a publication time
// may lie before the feed is rejected: coverage must never reach into the
// future.
const maxFutureSkew = 10 * time.Minute

// ReleasesOptions configure [UpdateReleases].
type ReleasesOptions struct {
	// Path is the database file to update.
	Path string
	// Sources are the release feeds to read, one per ecosystem.
	Sources []releases.Source
	// Window is how far back the index of every source reaches; zero means
	// the [ReleaseWindow] of its ecosystem.
	Window time.Duration
	// Fresh rebuilds the whole database instead of updating it.
	Fresh bool
	// Planned, if set, is called once before the first feed is read, with
	// Ecosystem, Source, Window, StoredWindow and Cut of every source. The
	// database is unchanged until UpdateReleases returns without an error.
	Planned func([]ReleaseEcosystemReport)
	// Progress, if set, is called after every page with the ecosystem, the
	// instant the feed has been read up to and the number of releases
	// stored so far in this run.
	Progress func(ecosystem string, reached time.Time, stored int64)
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// Lock is the update lock of Path, already held by the caller; nil
	// makes UpdateReleases take it itself.
	Lock *storage.Lock
}

// ReleaseEcosystemReport describes the index of one ecosystem after an
// update.
type ReleaseEcosystemReport struct {
	Ecosystem string
	Source    string
	// Window is how far back this run made the index reach.
	Window time.Duration
	// StoredWindow is how far back the index reached at the end of the
	// previous update; zero when there was none.
	StoredWindow time.Duration
	// Cut is set when the previous index reached back further than Window,
	// so that this run removes the rest.
	Cut bool
	// Coverage is the stored coverage afterwards.
	Coverage storage.ReleaseCoverage
	// Releases is the number of releases in the index.
	Releases int64
	// Added is the number of releases read in this run.
	Added int64
	Pages int
	// Resumed is set when the run continued from the stored position
	// instead of reading the whole window again.
	Resumed bool
}

// ReleasesReport describes a completed release index update.
type ReleasesReport struct {
	Path       string
	Ecosystems []ReleaseEcosystemReport
	SizeBytes  int64
	Duration   time.Duration
}

// UpdateReleases brings the release index of the database at opts.Path up
// to date from the given feeds, creating the database if needed. Like
// [Update] it works on a copy and leaves the database unchanged on error.
// Feed failures carry the reason [domain.ReasonDBUpdateFailed].
//
// An ecosystem whose stored index already reaches back far enough and
// ends inside the window is continued from its stored position; any other
// is read again from the start of the window. A stored index that reaches
// further back than the window is cut to it, and so is its coverage.
func UpdateReleases(ctx context.Context, opts ReleasesOptions) (*ReleasesReport, error) {
	if len(opts.Sources) == 0 {
		return nil, errors.New("no release sources")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	rep := &ReleasesReport{}
	path, size, err := apply(ctx, copyOptions{
		Path: opts.Path, Fresh: opts.Fresh, Lock: opts.Lock, Logger: opts.Logger, Now: opts.Now,
	}, func(st *storage.Store, _ bool) error {
		plan, err := planReleases(ctx, st, opts)
		if err != nil {
			return err
		}
		if opts.Planned != nil {
			opts.Planned(plan)
		}
		for i, src := range opts.Sources {
			er, err := importReleases(ctx, st, opts, src, plan[i])
			if err != nil {
				return fmt.Errorf("%s: %w", src.Name(), err)
			}
			rep.Ecosystems = append(rep.Ecosystems, er)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, releases.ErrNetwork) || errors.Is(err, releases.ErrFeed) {
			return nil, exitcode.New(domain.ReasonDBUpdateFailed, err)
		}
		return nil, err
	}
	rep.Path = path
	rep.SizeBytes = size
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// planReleases compares the window of every source with the stored index.
func planReleases(ctx context.Context, st *storage.Store, opts ReleasesOptions) ([]ReleaseEcosystemReport, error) {
	meta, err := st.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	updated := map[string]time.Time{}
	for _, s := range meta.Sources {
		updated[s.Source] = s.FetchedAt
	}
	plan := make([]ReleaseEcosystemReport, len(opts.Sources))
	for i, src := range opts.Sources {
		er := ReleaseEcosystemReport{Ecosystem: src.Ecosystem(), Source: src.Name(), Window: opts.Window}
		if er.Window <= 0 {
			er.Window = ReleaseWindow(er.Ecosystem)
		}
		cov, have, err := st.ReleaseCoverage(ctx, er.Ecosystem)
		if err != nil {
			return nil, err
		}
		if have {
			// A snapshot can end long before the update that read it.
			end := cov.To
			if at := updated[cov.Source]; at.After(end) {
				end = at
			}
			er.StoredWindow = end.Sub(cov.From)
			er.Cut = cutsIndex(er.StoredWindow, er.Window)
		}
		plan[i] = er
	}
	return plan, nil
}

// importReleases updates the index of one source. er is its plan.
func importReleases(ctx context.Context, st *storage.Store, opts ReleasesOptions, src releases.Source, er ReleaseEcosystemReport) (ReleaseEcosystemReport, error) {
	eco := er.Ecosystem
	now := opts.Now().UTC().Truncate(time.Second)
	from := now.Add(-er.Window)
	scope := storage.ReleaseScope(src.Scope())

	cov, have, err := st.ReleaseCoverage(ctx, eco)
	if err != nil {
		return er, err
	}
	// Resuming is only sound when nothing is missing: the stored window
	// must reach back to the one asked for, and end inside it.
	er.Resumed = have && cov.Source == src.Name() && cov.Scope == scope &&
		!cov.From.After(from) && cov.To.After(from) && cov.Cursor != ""
	cursor := cov.Cursor
	cover := storage.ReleaseCoverage{Ecosystem: eco, Source: src.Name(), From: from, To: from, Scope: scope}
	if er.Resumed {
		cover.To = cov.To
		cover.Listed = cov.Listed
	} else {
		if cursor, err = src.Start(ctx, from); err != nil {
			return er, err
		}
		if err := st.Update(ctx, func(tx *storage.Tx) error { return tx.ClearReleases(ctx, eco) }); err != nil {
			return er, err
		}
	}
	cover.Cursor = cursor

	for {
		if err := ctx.Err(); err != nil {
			return er, err
		}
		page, err := src.Next(ctx, cursor)
		if err != nil {
			return er, err
		}
		if page.Reached.After(opts.Now().Add(maxFutureSkew)) {
			return er, fmt.Errorf("%w: the feed reports a release at %s, in the future", releases.ErrFeed, page.Reached.Format(time.RFC3339))
		}
		if !page.Done && page.Next == cursor {
			return er, fmt.Errorf("%w: the feed made no progress at %q", releases.ErrFeed, cursor)
		}
		if page.Listed != nil && page.Reached.Before(from) {
			return er, fmt.Errorf("%w: the newest snapshot was made at %s, before the start of the requested window; use a longer window",
				releases.ErrFeed, page.Reached.Format(time.RFC3339))
		}
		batch := make([]storage.Release, len(page.Releases))
		for i, r := range page.Releases {
			batch[i] = storage.Release{Name: r.Name, Version: r.Version, Published: r.Published}
		}
		if page.Reached.After(cover.To) {
			cover.To = page.Reached.UTC()
		}
		cover.Cursor = page.Next
		if page.Listed != nil {
			cover.Listed = true
		}
		if err := st.Update(ctx, func(tx *storage.Tx) error {
			if page.Listed != nil {
				if err := tx.ReplaceReleaseListings(ctx, eco, page.Listed); err != nil {
					return err
				}
			}
			return tx.ApplyReleases(ctx, cover, batch)
		}); err != nil {
			return er, err
		}
		er.Pages++
		er.Added += int64(len(batch))
		if opts.Progress != nil {
			opts.Progress(eco, cover.To, er.Added)
		}
		cursor = page.Next
		if page.Done {
			break
		}
	}

	spdx, attribution, link := src.License()
	if err := st.Update(ctx, func(tx *storage.Tx) error {
		if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{
			Source: src.Name(), FetchedAt: opts.Now().UTC(), UpstreamModified: cover.To, Origin: src.Origin(),
		}); err != nil {
			return err
		}
		return tx.SetDataLicense(ctx, storage.DataLicense{Source: src.Name(), License: spdx, Attribution: attribution, URL: link})
	}); err != nil {
		return er, err
	}
	if er.Coverage, _, err = st.ReleaseCoverage(ctx, eco); err != nil {
		return er, err
	}
	er.Releases, err = st.CountReleases(ctx, eco)
	return er, err
}
