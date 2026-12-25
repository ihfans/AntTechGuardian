// SPDX-License-Identifier: AGPL-3.0-or-later

// Package releases collects when package versions were published, from the
// bulk feeds the registries themselves provide, so that the release
// cooldown can be evaluated offline.
//
// A [Source] reads one ecosystem's feed in pages, from a position (its
// cursor) to the present. The feeds used are:
//
//   - Go: the module index, https://index.golang.org/index, one JSON line
//     per module version in the order the module proxy first served it.
//   - PyPI: the changelog of the XML-RPC API, https://pypi.org/pypi
//     (changelog_since_serial), whose "new release" events carry the time a
//     version was first published.
//   - crates.io: the daily database dump,
//     https://static.crates.io/db-dump.zip, whose versions table carries
//     the time of every version. Only the needed files of the archive are
//     downloaded, with HTTP range requests.
//
// No request names a package: the feeds are read from a point in time
// forward, and requests carry only a User-Agent of the form
// "antguard/<version>". Everything read is validated and bounded; a feed
// that breaks its own rules is an error, never partial data.
//
// What a feed contains is data about other people's packages: names and
// versions are stored as published and must be escaped by whatever shows
// them.
package releases

import (
	"context"
	"errors"
	"iter"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// Errors. Use [errors.Is] to test for them.
var (
	// ErrNetwork means a feed could not be reached or answered with an
	// error after all retries.
	ErrNetwork = inet.ErrNetwork
	// ErrFeed means a feed answered with something that is not what its
	// specification says.
	ErrFeed = errors.New("invalid release feed")
)

// Release is the time a version was first published.
type Release struct {
	// Name and Version are in the form the index stores them (see
	// releaseindex.Key): for PyPI the normalized name and the canonical
	// version, for crates.io the name in lower case with "-" for "_", for
	// Go the module path and version as published.
	Name      string
	Version   string
	Published time.Time
}

// Page is one step through a feed.
type Page struct {
	// Releases are the new releases the page carried that the source
	// indexes (see [Source.Scope]), in feed order.
	Releases []Release
	// Next is the cursor to continue from.
	Next string
	// Reached is the publication time of the last event of the page, the
	// instant up to which the feed has now been read. It is zero when the
	// page carried no event.
	Reached time.Time
	// Done is set when the feed has no more events at this time.
	Done bool
	// Listed, when not nil, yields every package with all of its versions
	// that existed at Reached, whatever their age, each package once. Only a
	// source that reads complete snapshots can provide it.
	Listed iter.Seq[Listing]
}

// Listing names all versions of a package, with the name and the versions in
// the form of [Release]. The slices are only valid until the next listing.
type Listing struct {
	Name     string
	Versions []string
	// Yanked are all of Versions that were yanked at Page.Reached.
	Yanked []string
}

// Source is one ecosystem's release feed.
type Source interface {
	// Ecosystem is the ecosystem name as the rest of antguard spells it
	// ("Go", "PyPI", "crates.io").
	Ecosystem() string
	// Name is the source name in the database, "release-index/<eco>".
	Name() string
	// Scope is "tagged" when the source leaves out untagged versions and
	// empty when it indexes every release.
	Scope() string
	// Origin is the URL of the feed, recorded as where the data came from.
	Origin() string
	// License returns the SPDX identifier ("NOASSERTION" when the feed
	// publisher states none), the attribution text and the terms URL.
	License() (spdx, attribution, url string)
	// Start returns the cursor of the first event published at or after
	// from.
	Start(ctx context.Context, from time.Time) (string, error)
	// Next reads the page that follows cursor.
	Next(ctx context.Context, cursor string) (Page, error)
}
