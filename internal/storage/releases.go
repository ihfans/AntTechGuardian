// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// ReleaseScope says which releases of an ecosystem a [ReleaseCoverage]
// leaves out.
type ReleaseScope string

// Release scopes.
const (
	// ScopeAll means every release of the ecosystem is indexed.
	ScopeAll ReleaseScope = ""
	// ScopeTagged means only tagged releases are indexed: Go
	// pseudo-versions (one per commit, millions a month) are not.
	ScopeTagged ReleaseScope = "tagged"
)

// ReleaseCoverage is the publication window of one ecosystem that the
// stored releases cover. Every release published in [From, To] is stored,
// except the kinds Scope excludes; nothing is known outside the window.
type ReleaseCoverage struct {
	Ecosystem string
	// Source names the provider in the source freshness table.
	Source string
	From   time.Time
	To     time.Time
	// Cursor is the position the provider resumes from.
	Cursor string
	Scope  ReleaseScope
	// Listed is set when every version that existed at To is listed (see
	// [Store.ReleaseListed]), so that a version published after To can be
	// told from one published before From.
	Listed bool
	// Window is how far back the last completed update made the index
	// reach, in whole seconds. Zero means that it is not known: the index
	// was written before this was recorded, or an update is in progress.
	Window time.Duration
}

func (c *ReleaseCoverage) validate() error {
	switch {
	case c.Ecosystem == "" || c.Source == "":
		return errors.New("release coverage needs an ecosystem and a source")
	case c.From.IsZero() || c.To.IsZero() || c.To.Before(c.From):
		return fmt.Errorf("release coverage %s: invalid window %s to %s", c.Ecosystem, c.From, c.To)
	case c.Scope != ScopeAll && c.Scope != ScopeTagged:
		return fmt.Errorf("release coverage %s: unknown scope %q", c.Ecosystem, c.Scope)
	case c.Window < 0:
		return fmt.Errorf("release coverage %s: negative window %s", c.Ecosystem, c.Window)
	}
	return nil
}

// Release is the first time a package version was seen published.
type Release struct {
	Name      string
	Version   string
	Published time.Time
}

// formatReleaseTime formats an instant for the release tables: UTC and
// whole seconds, so that text order is time order.
func formatReleaseTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ApplyReleases stores releases of an ecosystem, drops the ecosystem's
// releases published before cov.From, and records cov as the new
// coverage, in one step. A release keeps the earliest publication time it
// was ever stored with. Releases published before cov.From are ignored.
func (tx *Tx) ApplyReleases(ctx context.Context, cov ReleaseCoverage, releases []Release) error {
	if err := cov.validate(); err != nil {
		return err
	}
	from := formatReleaseTime(cov.From)
	for i := range releases {
		r := &releases[i]
		if r.Name == "" || r.Version == "" || r.Published.IsZero() {
			return fmt.Errorf("release of %s without name, version or time", cov.Ecosystem)
		}
		if formatReleaseTime(r.Published) < from {
			continue
		}
		if err := tx.q.UpsertRelease(ctx, queries.UpsertReleaseParams{
			Ecosystem: cov.Ecosystem, Name: r.Name, Version: r.Version,
			PublishedAt: formatReleaseTime(r.Published),
		}); err != nil {
			return fmt.Errorf("store release %s %s@%s: %w", cov.Ecosystem, r.Name, r.Version, err)
		}
	}
	if _, err := tx.q.DeleteReleasesBefore(ctx, queries.DeleteReleasesBeforeParams{Ecosystem: cov.Ecosystem, PublishedAt: from}); err != nil {
		return fmt.Errorf("prune releases of %s: %w", cov.Ecosystem, err)
	}
	var listed int64
	if cov.Listed {
		listed = 1
	}
	window := int64(cov.Window / time.Second)
	return tx.q.UpsertReleaseCoverage(ctx, queries.UpsertReleaseCoverageParams{
		Ecosystem: cov.Ecosystem, Source: cov.Source,
		CoveredFrom: from, CoveredTo: formatReleaseTime(cov.To),
		Cursor: cov.Cursor, Scope: string(cov.Scope), Listed: listed,
		WindowSeconds: sql.NullInt64{Int64: window, Valid: window > 0},
	})
}

// ReplaceReleaseListings replaces the listed versions of an ecosystem with
// those that listed yields: each package once, with all of its versions.
func (tx *Tx) ReplaceReleaseListings(ctx context.Context, ecosystem string, listed iter.Seq2[string, []string]) error {
	if err := tx.q.DeleteReleaseListingsOf(ctx, ecosystem); err != nil {
		return fmt.Errorf("clear release listings of %s: %w", ecosystem, err)
	}
	for name, versions := range listed {
		if name == "" || len(versions) == 0 {
			return fmt.Errorf("release listing of %s without name or versions", ecosystem)
		}
		for _, v := range versions {
			if v == "" || strings.Contains(v, " ") {
				return fmt.Errorf("release listing of %s %s: invalid version %q", ecosystem, name, v)
			}
		}
		if err := tx.q.InsertReleaseListing(ctx, queries.InsertReleaseListingParams{
			Ecosystem: ecosystem, Name: name, Versions: strings.Join(versions, " "),
		}); err != nil {
			return fmt.Errorf("store release listing %s %s: %w", ecosystem, name, err)
		}
	}
	return nil
}

// ReleaseListed reports whether a version is among the listed versions of
// its ecosystem. The answer means something only when the coverage of the
// ecosystem has Listed set.
func (s *Store) ReleaseListed(ctx context.Context, ecosystem, name, version string) (listed bool, err error) {
	err = s.view(ctx, func(q *queries.Queries) error {
		versions, err := q.GetReleaseListing(ctx, queries.GetReleaseListingParams{Ecosystem: ecosystem, Name: name})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		for v := range strings.SplitSeq(versions, " ") {
			if v == version {
				listed = true
				break
			}
		}
		return nil
	})
	return listed, err
}

// ClearReleases removes the releases, the listed versions and the coverage
// of an ecosystem.
func (tx *Tx) ClearReleases(ctx context.Context, ecosystem string) error {
	if err := tx.q.DeleteReleasesOf(ctx, ecosystem); err != nil {
		return fmt.Errorf("clear releases of %s: %w", ecosystem, err)
	}
	if err := tx.q.DeleteReleaseListingsOf(ctx, ecosystem); err != nil {
		return fmt.Errorf("clear release listings of %s: %w", ecosystem, err)
	}
	return tx.q.DeleteReleaseCoverage(ctx, ecosystem)
}

// ReleaseCoverage returns the coverage of an ecosystem; ok is false when
// the database holds no release index for it.
func (tx *Tx) ReleaseCoverage(ctx context.Context, ecosystem string) (ReleaseCoverage, bool, error) {
	return releaseCoverage(ctx, tx.q, ecosystem)
}

// ReleaseCoverage is [Tx.ReleaseCoverage] for reading.
func (s *Store) ReleaseCoverage(ctx context.Context, ecosystem string) (cov ReleaseCoverage, ok bool, err error) {
	err = s.view(ctx, func(q *queries.Queries) error {
		var err error
		cov, ok, err = releaseCoverage(ctx, q, ecosystem)
		return err
	})
	return cov, ok, err
}

// ReleaseCoverages returns the coverage of every indexed ecosystem,
// ordered by ecosystem.
func (s *Store) ReleaseCoverages(ctx context.Context) ([]ReleaseCoverage, error) {
	out := []ReleaseCoverage{}
	err := s.view(ctx, func(q *queries.Queries) error {
		rows, err := q.ListReleaseCoverage(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			c, err := coverageFromRow(&r)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

func releaseCoverage(ctx context.Context, q *queries.Queries, ecosystem string) (ReleaseCoverage, bool, error) {
	r, err := q.GetReleaseCoverage(ctx, ecosystem)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseCoverage{}, false, nil
	}
	if err != nil {
		return ReleaseCoverage{}, false, err
	}
	c, err := coverageFromRow(&r)
	return c, err == nil, err
}

func coverageFromRow(r *queries.ReleaseCoverage) (ReleaseCoverage, error) {
	c := ReleaseCoverage{
		Ecosystem: r.Ecosystem, Source: r.Source, Cursor: r.Cursor, Scope: ReleaseScope(r.Scope), Listed: r.Listed != 0,
		Window: time.Duration(r.WindowSeconds.Int64) * time.Second,
	}
	var err error
	if c.From, err = parseTime(r.CoveredFrom); err != nil {
		return ReleaseCoverage{}, corruptf("release coverage %s covered_from: %w", r.Ecosystem, err)
	}
	if c.To, err = parseTime(r.CoveredTo); err != nil {
		return ReleaseCoverage{}, corruptf("release coverage %s covered_to: %w", r.Ecosystem, err)
	}
	return c, nil
}

// Release returns the publication time of a version; ok is false when the
// version is not in the index (see [ReleaseCoverage] for what that means).
func (s *Store) Release(ctx context.Context, ecosystem, name, version string) (published time.Time, ok bool, err error) {
	err = s.view(ctx, func(q *queries.Queries) error {
		v, err := q.GetRelease(ctx, queries.GetReleaseParams{Ecosystem: ecosystem, Name: name, Version: version})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if published, err = parseTime(v); err != nil {
			return corruptf("release %s %s@%s published_at: %w", ecosystem, name, version, err)
		}
		ok = true
		return nil
	})
	return published, ok, err
}

// CountReleases returns the number of stored releases of an ecosystem.
func (s *Store) CountReleases(ctx context.Context, ecosystem string) (n int64, err error) {
	err = s.view(ctx, func(q *queries.Queries) error {
		var err error
		n, err = q.CountReleases(ctx, ecosystem)
		return err
	})
	return n, err
}
