// SPDX-License-Identifier: AGPL-3.0-or-later

// Package npm implements npm's version and range semantics, following
// node-semver (https://github.com/npm/node-semver), the library npm uses.
//
// Versions are SemVer 2.0.0 with node-semver's extensions: an optional
// leading "v", surrounding whitespace, and in loose mode "=" prefixes,
// leading zeros and pre-releases without a hyphen ("1.2.3beta").
// Ranges support the full node-semver grammar: primitive comparators
// (<, <=, >, >=, =), hyphen ranges, x-ranges, tilde and caret ranges,
// whitespace-separated intersections and "||" unions, with node-semver's
// default pre-release rule: a pre-release version only satisfies a
// comparator set if one of its comparators carries a pre-release on the
// same MAJOR.MINOR.PATCH, unless IncludePrerelease is set.
//
// The range parser is a transcription of node-semver's string rewriting
// pipeline, tested against node-semver's own fixtures and a differential
// corpus generated from node-semver (see testdata/README.md). One
// intentional difference: numeric pre-release identifiers above 2^53 are
// compared exactly, where JavaScript loses precision.
package npm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// ErrInvalidVersion is wrapped by version parse errors.
var ErrInvalidVersion = errors.New("invalid npm version")

// ErrInvalidRange is wrapped by range parse errors.
var ErrInvalidRange = errors.New("invalid npm version range")

// Options mirror node-semver's options object.
type Options struct {
	// Loose accepts the lenient syntax node-semver's loose mode accepts.
	Loose bool
	// IncludePrerelease lets pre-release versions satisfy ranges without
	// a pre-release comparator on the same MAJOR.MINOR.PATCH.
	IncludePrerelease bool
}

// ParseVersion parses an npm version as node-semver's SemVer constructor
// does. Numeric pre-release identifiers are normalised the way
// node-semver prints them (leading zeros, possible in loose mode, are
// dropped for values below 2^53-1).
func ParseVersion(s string, loose bool) (semver.Version, error) {
	if jsLen(s) > maxLength {
		return semver.Version{}, fmt.Errorf("%w: longer than %d characters", ErrInvalidVersion, maxLength)
	}
	r := re.full
	if loose {
		r = re.loose
	}
	m, ok := submatches(r, jsTrim(s))
	if !ok {
		return semver.Version{}, fmt.Errorf("%w: %q", ErrInvalidVersion, s)
	}
	var v semver.Version
	for i, dst := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil || n > maxSafeInteger {
			return semver.Version{}, fmt.Errorf("%w: %q: component %q is larger than %d", ErrInvalidVersion, s, m[i+1], uint64(maxSafeInteger))
		}
		*dst = n
	}
	if m[4] != "" {
		v.Prerelease = strings.Split(m[4], ".")
		for i, id := range v.Prerelease {
			v.Prerelease[i] = normalizeIdentifier(id)
		}
	}
	if m[5] != "" {
		v.Build = strings.Split(m[5], ".")
	}
	return v, nil
}

// normalizeIdentifier mirrors node-semver, which stores numeric
// pre-release identifiers below MAX_SAFE_INTEGER as numbers.
func normalizeIdentifier(id string) string {
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return id
		}
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n >= maxSafeInteger {
		return id
	}
	return strconv.FormatUint(n, 10)
}

// format returns node-semver's SemVer.version: the version without build
// metadata.
func format(v semver.Version) string {
	v.Build = nil
	return v.String()
}

// Compare parses a and b as strict (non-loose) npm versions and compares
// their precedence.
func Compare(a, b string) (int, error) {
	va, err := ParseVersion(a, false)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b, false)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// Comparator orders npm versions. It implements domain.VersionComparator.
type Comparator struct{}

var _ domain.VersionComparator = Comparator{}

// Ecosystem returns domain.EcosystemNPM.
func (Comparator) Ecosystem() domain.Ecosystem { return domain.EcosystemNPM }

// Compare compares two npm versions; see [Compare].
func (Comparator) Compare(a, b string) (int, error) { return Compare(a, b) }
