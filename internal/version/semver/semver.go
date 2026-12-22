// SPDX-License-Identifier: AGPL-3.0-or-later

// Package semver implements Semantic Versioning 2.0.0 (https://semver.org/):
// strict parsing and precedence.
//
// Parsing follows the specification's grammar exactly: three numeric
// components without leading zeros, an optional pre-release of dot-separated
// identifiers ([0-9A-Za-z-], numeric identifiers without leading zeros) and
// optional build metadata. No "v" prefix and no surrounding whitespace are
// accepted. Numeric components must fit in a uint64. These rules are the
// same as those of the Rust semver crate used by Cargo.
//
// Precedence ignores build metadata (specification item 11), so
// Compare("1.0.0+a", "1.0.0+b") is 0 even though the strings differ.
// Ecosystems with looser syntax (npm, Go modules) parse with their own rules
// and reuse [ComparePrerelease] for the shared ordering.
package semver

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrInvalid is wrapped by every parse error.
var ErrInvalid = errors.New("invalid semantic version")

// Version is a parsed SemVer 2.0.0 version.
type Version struct {
	Major, Minor, Patch uint64
	// Prerelease holds the dot-separated pre-release identifiers, or nil.
	Prerelease []string
	// Build holds the dot-separated build metadata identifiers, or nil.
	Build []string
}

// Parse parses s as a strict SemVer 2.0.0 version.
func Parse(s string) (Version, error) {
	var v Version
	if s == "" {
		return v, fmt.Errorf("%w: empty string", ErrInvalid)
	}
	rest := s
	var err error
	for i, dst := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		var num string
		if i < 2 {
			var ok bool
			num, rest, ok = strings.Cut(rest, ".")
			if !ok {
				return Version{}, fmt.Errorf("%w %q: want MAJOR.MINOR.PATCH", ErrInvalid, s)
			}
		} else {
			end := strings.IndexAny(rest, "-+")
			if end < 0 {
				end = len(rest)
			}
			num, rest = rest[:end], rest[end:]
		}
		if *dst, err = ParseNumeric(num); err != nil {
			return Version{}, fmt.Errorf("%w %q: %w", ErrInvalid, s, err)
		}
	}
	if pre, ok := strings.CutPrefix(rest, "-"); ok {
		pre, rest, _ = cutBuild(pre)
		if v.Prerelease, err = splitIdentifiers(pre, true); err != nil {
			return Version{}, fmt.Errorf("%w %q: pre-release: %w", ErrInvalid, s, err)
		}
	}
	if build, ok := strings.CutPrefix(rest, "+"); ok {
		if v.Build, err = splitIdentifiers(build, false); err != nil {
			return Version{}, fmt.Errorf("%w %q: build metadata: %w", ErrInvalid, s, err)
		}
		rest = ""
	}
	if rest != "" {
		return Version{}, fmt.Errorf("%w %q: unexpected %q", ErrInvalid, s, rest)
	}
	return v, nil
}

// MustParse is like [Parse] but panics on error. It is meant for constants
// in tests and package initialisation.
func MustParse(s string) Version {
	v, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return v
}

func cutBuild(s string) (before, after string, found bool) {
	if i := strings.IndexByte(s, '+'); i >= 0 {
		return s[:i], s[i:], true
	}
	return s, "", false
}

// ParseNumeric parses a SemVer numeric component: "0" or a non-zero digit
// followed by digits, fitting in a uint64.
func ParseNumeric(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty numeric component")
	}
	if !isDigits(s) {
		return 0, fmt.Errorf("numeric component %q is not a number", s)
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("numeric component %q has a leading zero", s)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("numeric component %q overflows uint64", s)
	}
	return n, nil
}

func splitIdentifiers(s string, pre bool) ([]string, error) {
	ids := strings.Split(s, ".")
	for _, id := range ids {
		if id == "" {
			return nil, errors.New("empty identifier")
		}
		for i := 0; i < len(id); i++ {
			if !IsIdentifierChar(id[i]) {
				return nil, fmt.Errorf("identifier %q contains %q", id, id[i])
			}
		}
		if pre && len(id) > 1 && id[0] == '0' && isDigits(id) {
			return nil, fmt.Errorf("numeric identifier %q has a leading zero", id)
		}
	}
	return ids, nil
}

// IsIdentifierChar reports whether c may appear in a pre-release or build
// identifier: ASCII letters, digits and hyphen.
func IsIdentifierChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-'
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// String returns the canonical text of v, including build metadata.
func (v Version) String() string {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(v.Major, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.Minor, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.Patch, 10))
	if len(v.Prerelease) > 0 {
		b.WriteByte('-')
		b.WriteString(strings.Join(v.Prerelease, "."))
	}
	if len(v.Build) > 0 {
		b.WriteByte('+')
		b.WriteString(strings.Join(v.Build, "."))
	}
	return b.String()
}

// IsPrerelease reports whether v has pre-release identifiers.
func (v Version) IsPrerelease() bool { return len(v.Prerelease) > 0 }

// Compare returns -1, 0 or +1 depending on whether v has lower, equal or
// higher precedence than w. Build metadata is ignored.
func (v Version) Compare(w Version) int {
	if c := CompareCore(v, w); c != 0 {
		return c
	}
	return ComparePrerelease(v.Prerelease, w.Prerelease)
}

// CompareCore compares only MAJOR.MINOR.PATCH.
func CompareCore(v, w Version) int {
	switch {
	case v.Major != w.Major:
		return cmpUint(v.Major, w.Major)
	case v.Minor != w.Minor:
		return cmpUint(v.Minor, w.Minor)
	default:
		return cmpUint(v.Patch, w.Patch)
	}
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ComparePrerelease compares two pre-release identifier lists by SemVer
// precedence (specification item 11.4): an empty list ranks above any
// non-empty one; identifiers consisting only of digits compare numerically
// (exactly, at any length) and rank below alphanumeric identifiers, which
// compare in ASCII order; a shorter list ranks below a longer one whose
// leading identifiers are equal.
func ComparePrerelease(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := CompareIdentifier(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmpUint(uint64(len(a)), uint64(len(b)))
}

// CompareIdentifier compares one pre-release identifier pair.
func CompareIdentifier(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		return compareDecimal(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// compareDecimal compares two non-empty digit strings by numeric value.
// Leading zeros (possible in loose dialects) are ignored.
func compareDecimal(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpUint(uint64(len(a)), uint64(len(b)))
	}
	return strings.Compare(a, b)
}

// Compare parses a and b strictly and compares their precedence.
func Compare(a, b string) (int, error) {
	va, err := Parse(a)
	if err != nil {
		return 0, err
	}
	vb, err := Parse(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
