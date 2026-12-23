// SPDX-License-Identifier: AGPL-3.0-or-later

// Package freshness decides whether the local vulnerability database is
// current enough to be trusted, and what happens when it is not.
//
// Every source recorded in the database (one per OSV ecosystem export in
// osv-direct mode) is judged on its own: its age is the time since antguard
// last fetched it successfully, including a conditional request that the
// source answered with "not modified". A source is stale once its age
// exceeds the limit of the most time-critical feed it carries:
//
//   - advisories (the main database): 3 days ([DefaultMaxAge])
//   - malicious packages (MAL-*), the CISA KEV catalog and the index of
//     recent releases: 24 hours ([DefaultFastMaxAge]), because worms
//     spread in hours and a version is "new" for only a few days
//
// A database that does not exist or records no source at all is missing.
//
// Whether a problem fails the run depends on the [Policy]: in CI and in
// air-gapped mode a stale or missing database is an error (exit code 3,
// reason DB_STALE or DB_MISSING); in an interactive run a stale database is
// a warning. A missing database is always an error, because a scan without
// data would look clean. Limits can be relaxed only explicitly (db.max_age),
// and the report records that they were.
//
// The package performs no I/O beyond reading the database it is given, and
// never touches the network.
package freshness

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Feed is a kind of data a source delivers. Feeds differ in how quickly
// they must reach the user.
type Feed string

// Feeds.
const (
	// FeedAdvisories are ordinary vulnerability advisories.
	FeedAdvisories Feed = "advisories"
	// FeedMalware are malicious package reports (OSV MAL-* entries).
	FeedMalware Feed = "malware"
	// FeedKEV is the CISA Known Exploited Vulnerabilities catalog.
	FeedKEV Feed = "kev"
	// FeedReleases is the index of recent package releases that the
	// release cooldown reads.
	FeedReleases Feed = "releases"
)

// Built-in limits.
const (
	// DefaultMaxAge is the limit for the main advisory database.
	DefaultMaxAge = 72 * time.Hour
	// DefaultFastMaxAge is the limit for the malware and KEV feeds.
	DefaultFastMaxAge = 24 * time.Hour
	// ClockSkew is how far in the future a fetch time may lie before the
	// source counts as stale: its age cannot be known.
	ClockSkew = 5 * time.Minute
)

// DefaultLimit returns the built-in limit of a feed.
func DefaultLimit(f Feed) time.Duration {
	if f == FeedAdvisories {
		return DefaultMaxAge
	}
	return DefaultFastMaxAge
}

// allFeeds is the conservative classification of an unknown source.
var allFeeds = []Feed{FeedAdvisories, FeedMalware, FeedKEV}

// sourceFeeds maps source name prefixes to the feeds they carry.
var sourceFeeds = []struct {
	prefix string
	feeds  []Feed
}{
	// The OSV ecosystem exports contain the malicious package reports of
	// that ecosystem next to its advisories, so the 24 hour limit applies.
	{"osv-direct/", []Feed{FeedAdvisories, FeedMalware}},
	{"osv/", []Feed{FeedAdvisories, FeedMalware}},
	{"ghsa", []Feed{FeedAdvisories, FeedMalware}},
	// Written by the KEV provider (internal/intelligence/kev SourceName).
	{"cisa-kev", []Feed{FeedKEV}},
	// Written by the release index update (internal/dbupdate
	// ReleaseSourcePrefix).
	{"release-index/", []Feed{FeedReleases}},
}

// FeedsOf returns the feeds a source carries. A source antguard does not
// know is assumed to carry every feed, so it gets the strictest limit.
func FeedsOf(source string) []Feed {
	for _, s := range sourceFeeds {
		if strings.HasPrefix(source, s.prefix) {
			return slices.Clone(s.feeds)
		}
	}
	return slices.Clone(allFeeds)
}

// Policy says which limits apply and whether exceeding them fails the run.
type Policy struct {
	// CI is set for non-interactive runs (CI=true or --ci).
	CI bool
	// Airgapped is set in air-gapped mode. MaxAge must be set then.
	Airgapped bool
	// MaxAge, when positive, replaces the limit of every feed. It comes
	// from db.max_age and is reported in the output.
	MaxAge time.Duration
}

// Limit returns the maximum age of a feed under the policy.
func (p Policy) Limit(f Feed) time.Duration {
	if p.MaxAge > 0 {
		return p.MaxAge
	}
	return DefaultLimit(f)
}

// Enforced reports whether problems fail the run instead of warning.
func (p Policy) Enforced() bool { return p.CI || p.Airgapped }

// Relaxed reports whether the policy allows some feed to be older than its
// built-in limit.
func (p Policy) Relaxed() bool {
	return p.MaxAge > DefaultFastMaxAge
}

// SourceStatus is the verdict on one source.
type SourceStatus struct {
	Source    string
	FetchedAt time.Time
	// Age is the time since FetchedAt; zero if FetchedAt lies in the
	// future.
	Age time.Duration
	// Feeds are the feeds the source carries.
	Feeds []Feed
	// MaxAge is the limit that applies: the smallest limit of Feeds.
	MaxAge time.Duration
	// LimitFeed is the feed that sets MaxAge.
	LimitFeed Feed
	// Future is set when FetchedAt is more than [ClockSkew] ahead of the
	// current time.
	Future bool
	// Stale is set when the source is older than MaxAge or Future is set.
	Stale bool
}

// Report is the verdict on a database.
type Report struct {
	Now    time.Time
	Policy Policy
	// Sources are sorted by name.
	Sources []SourceStatus
	// Missing is set when the database does not exist or records no
	// source.
	Missing bool
}

// Stale reports whether any source is stale.
func (r Report) Stale() bool {
	for _, s := range r.Sources {
		if s.Stale {
			return true
		}
	}
	return false
}

// OK reports whether the database is present and fresh.
func (r Report) OK() bool { return !r.Missing && !r.Stale() }

// Evaluate judges the sources recorded in a database at time now.
func Evaluate(sources []storage.SourceFreshness, p Policy, now time.Time) Report {
	r := Report{Now: now, Policy: p, Missing: len(sources) == 0}
	for _, src := range sources {
		s := SourceStatus{Source: src.Source, FetchedAt: src.FetchedAt, Feeds: FeedsOf(src.Source)}
		for _, f := range s.Feeds {
			if l := p.Limit(f); s.MaxAge == 0 || l < s.MaxAge {
				s.MaxAge, s.LimitFeed = l, f
			}
		}
		age := now.Sub(src.FetchedAt)
		switch {
		case src.FetchedAt.IsZero():
			s.Stale = true
		case age < -ClockSkew:
			s.Future, s.Stale = true, true
		case age < 0:
		default:
			s.Age = age
			s.Stale = age > s.MaxAge
		}
		r.Sources = append(r.Sources, s)
	}
	slices.SortFunc(r.Sources, func(a, b SourceStatus) int { return strings.Compare(a.Source, b.Source) })
	return r
}

// Missing returns the report for a database file that does not exist.
func Missing(p Policy, now time.Time) Report {
	return Report{Now: now, Policy: p, Missing: true}
}

// Reasons returns the exit reasons the report implies, whatever the
// policy: DB_MISSING for a missing database, one DB_STALE per stale source.
func (r Report) Reasons() []domain.ExitReason {
	var out []domain.ExitReason
	if r.Missing {
		out = append(out, domain.ExitReason{Code: domain.ReasonDBMissing})
	}
	for _, s := range r.Sources {
		if s.Stale {
			out = append(out, domain.ExitReason{Code: domain.ReasonDBStale, Subject: s.Source})
		}
	}
	return domain.SortExitReasons(out)
}

// Failing returns the reasons that fail the run under the report's
// policy: all of them when the policy is enforced, otherwise only
// DB_MISSING. The remaining reasons are warnings.
func (r Report) Failing() []domain.ExitReason {
	if r.Policy.Enforced() {
		return r.Reasons()
	}
	if r.Missing {
		return []domain.ExitReason{{Code: domain.ReasonDBMissing}}
	}
	return nil
}

// ErrStale is matched by the error of [Report.Err] for a stale database.
var ErrStale = errors.New("vulnerability database is older than allowed")

// Err returns nil when the run may continue, and otherwise an error
// carrying the highest-priority failing reason.
func (r Report) Err() error {
	failing := r.Failing()
	if len(failing) == 0 {
		return nil
	}
	if r.Missing {
		return exitcode.New(domain.ReasonDBMissing, storage.ErrMissing)
	}
	var names []string
	for _, f := range failing {
		names = append(names, f.Subject)
	}
	return exitcode.New(domain.ReasonDBStale, fmt.Errorf("%w: %s", ErrStale, strings.Join(names, ", ")))
}

// Check evaluates the database at path. A missing file yields a report
// with Missing set and no error; other failures to open or read the
// database (corruption, an unsupported schema) are returned as errors.
func Check(ctx context.Context, path string, p Policy, now time.Time) (Report, error) {
	st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if errors.Is(err, storage.ErrMissing) {
		return Missing(p, now), nil
	}
	if err != nil {
		return Report{}, err
	}
	defer st.Close()
	return CheckStore(ctx, st, p, now)
}

// CheckStore evaluates an open database.
func CheckStore(ctx context.Context, st *storage.Store, p Policy, now time.Time) (Report, error) {
	meta, err := st.Metadata(ctx)
	if err != nil {
		return Report{}, err
	}
	return Evaluate(meta.Sources, p, now), nil
}
