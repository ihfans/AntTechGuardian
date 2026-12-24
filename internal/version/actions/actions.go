// SPDX-License-Identifier: AGPL-3.0-or-later

// Package actions compares the versions of GitHub Actions: the release tags
// that workflows use and the versions that advisories publish.
//
// Neither GitHub nor the OSV schema defines an order for them. Actions are
// released with semantic version tags, and advisories write the same
// numbers without the "v" and often shortened ("41", "6.0"). Accepted are
// therefore one or more numeric components, optionally after "refs/tags/"
// and "v", with the pre-release and build metadata of Semantic Versioning.
// Missing components count as zero, so "41" is the release 41.0.0, and
// precedence is that of Semantic Versioning. Everything else, such as a
// branch name or a commit, is an error and never a guess.
//
// A short version is also the usual name of a tag that moves with every
// release of a series ("v1"). [Comparator.Ambiguous] tells callers when
// that second reading would change an answer.
package actions

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// ErrInvalid is wrapped by every parse error.
var ErrInvalid = errors.New("invalid GitHub Actions version")

// maxLength bounds the versions taken from untrusted input.
const maxLength = 256

// completeComponents is the number of components of a full version.
const completeComponents = 3

type parsed struct {
	nums []string // decimal digits, at least one component
	pre  []string
}

func parse(s string) (parsed, error) {
	bad := func(why string) (parsed, error) {
		return parsed{}, fmt.Errorf("%w %q: %s", ErrInvalid, s, why)
	}
	if len(s) > maxLength {
		return parsed{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalid, maxLength)
	}
	rest := strings.TrimPrefix(s, "refs/tags/")
	if len(rest) > 0 && (rest[0] == 'v' || rest[0] == 'V') {
		rest = rest[1:]
	}
	rest, build, hasBuild := strings.Cut(rest, "+")
	if hasBuild && !identifiers(build) {
		return bad("malformed build metadata")
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	if hasPre && !identifiers(pre) {
		return bad("malformed pre-release")
	}
	p := parsed{nums: strings.Split(core, ".")}
	for _, n := range p.nums {
		if n == "" || strings.Trim(n, "0123456789") != "" {
			return bad("want numbers separated by dots")
		}
	}
	if hasPre {
		p.pre = strings.Split(pre, ".")
	}
	return p, nil
}

func identifiers(s string) bool {
	for id := range strings.SplitSeq(s, ".") {
		if id == "" {
			return false
		}
		for i := 0; i < len(id); i++ {
			if !semver.IsIdentifierChar(id[i]) {
				return false
			}
		}
	}
	return true
}

func (p parsed) num(i int) string {
	if i < len(p.nums) {
		return p.nums[i]
	}
	return "0"
}

func (p parsed) compare(q parsed) int {
	for i := range max(len(p.nums), len(q.nums)) {
		// Both are digits, so this is a numeric comparison of any length.
		if c := semver.CompareIdentifier(p.num(i), q.num(i)); c != 0 {
			return c
		}
	}
	return semver.ComparePrerelease(p.pre, q.pre)
}

// Compare returns -1, 0 or +1 depending on whether a is lower than, equal
// to or higher than b.
func Compare(a, b string) (int, error) {
	pa, err := parse(a)
	if err != nil {
		return 0, err
	}
	pb, err := parse(b)
	if err != nil {
		return 0, err
	}
	return pa.compare(pb), nil
}

// Comparator implements the version comparison of the GitHub Actions
// ecosystem. The zero value is ready to use.
type Comparator struct{}

var _ domain.VersionComparator = Comparator{}

// Ecosystem implements [domain.VersionComparator].
func (Comparator) Ecosystem() domain.Ecosystem { return domain.EcosystemGitHubActions }

// Compare is [Compare].
func (Comparator) Compare(a, b string) (int, error) { return Compare(a, b) }

// Ambiguous reports whether bound, a version published by an advisory, can
// also mean the series that v belongs to. "1" is the release 1.0.0, but
// also the tag v1 that points to the newest 1.x.y: an advisory that calls
// "1" affected leaves open whether 1.3.0 is. It is false for versions that
// are equal and for those that do not parse.
func (Comparator) Ambiguous(bound, v string) bool {
	pb, err := parse(bound)
	if err != nil || len(pb.nums) >= completeComponents || len(pb.pre) > 0 {
		return false
	}
	pv, err := parse(v)
	if err != nil || pv.compare(pb) == 0 {
		return false
	}
	for i := range pb.nums {
		if semver.CompareIdentifier(pb.nums[i], pv.num(i)) != 0 {
			return false
		}
	}
	return true
}
