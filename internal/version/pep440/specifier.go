// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidSpecifier is wrapped by every error returned for a string that
// is not a valid version specifier.
var ErrInvalidSpecifier = errors.New("invalid PEP 440 version specifier")

// Operator is a version specifier comparison operator.
type Operator string

// Operators in the order packaging tries them. OpArbitrary ("===") is last
// because the regular expression alternation lists it after "==".
const (
	OpCompatible   Operator = "~="
	OpEqual        Operator = "=="
	OpNotEqual     Operator = "!="
	OpLessEqual    Operator = "<="
	OpGreaterEqual Operator = ">="
	OpLess         Operator = "<"
	OpGreater      Operator = ">"
	OpArbitrary    Operator = "==="
)

// Specifier is one version specifier clause such as ">=1.0" or "==1.2.*".
// The zero value is not valid; obtain one with [ParseSpecifier].
type Specifier struct {
	op      Operator
	version string // as written, without surrounding whitespace
	// prereleases is the explicit pre-release override; nil means
	// "detect from the specifier".
	prereleases *bool
}

// MatchOptions controls [Specifier.Contains] and [SpecifierSet.Contains].
type MatchOptions struct {
	// Prereleases overrides whether pre-releases may match. nil uses the
	// specifier's own setting (explicit, or detected from its versions).
	Prereleases *bool
	// Installed treats a pre-release candidate as its base version, as
	// packaging does for already installed distributions. It only affects
	// [SpecifierSet.Contains].
	Installed bool
}

// Bool returns a pointer to b, for [MatchOptions.Prereleases] and the
// prereleases arguments of this package.
func Bool(b bool) *bool { return &b }

// ParseSpecifier parses a single specifier clause such as "~= 1.4.5" or
// "===foobar". It returns an error wrapping [ErrInvalidSpecifier] for
// syntax that packaging.specifiers.Specifier rejects.
func ParseSpecifier(s string) (Specifier, error) {
	sp, ok := parseSpecifier(trimSpace(s))
	if !ok {
		return Specifier{}, fmt.Errorf("%w: %q", ErrInvalidSpecifier, s)
	}
	return sp, nil
}

// MustParseSpecifier is like [ParseSpecifier] but panics on error.
func MustParseSpecifier(s string) Specifier {
	sp, err := ParseSpecifier(s)
	if err != nil {
		panic(err)
	}
	return sp
}

func parseSpecifier(s string) (Specifier, bool) {
	var op Operator
	for _, o := range []Operator{OpArbitrary, OpCompatible, OpEqual, OpNotEqual, OpLessEqual, OpGreaterEqual, OpLess, OpGreater} {
		if strings.HasPrefix(s, string(o)) {
			op = o
			break
		}
	}
	if op == "" {
		return Specifier{}, false
	}
	ver := strings.TrimLeftFunc(s[len(op):], isPySpace)
	if !validSpecVersion(op, ver) {
		return Specifier{}, false
	}
	return Specifier{op: op, version: ver}, true
}

// validSpecVersion checks the version part of a specifier against the
// grammar packaging allows for op.
func validSpecVersion(op Operator, ver string) bool {
	switch op {
	case OpArbitrary:
		// [^\s;)]* : anything without whitespace, ';' or ')', even empty.
		return !strings.ContainsFunc(ver, func(r rune) bool {
			return isPySpace(r) || r == ';' || r == ')'
		})
	case OpEqual, OpNotEqual:
		if prefix, ok := strings.CutSuffix(ver, ".*"); ok {
			_, _, ok := scanParts(prefix, false)
			return ok
		}
		_, _, ok := scanParts(ver, true)
		return ok
	case OpCompatible:
		v, c, ok := scanParts(ver, true)
		return ok && !c.local && len(v.release) >= 2
	default:
		_, c, ok := scanParts(ver, true)
		return ok && !c.local
	}
}

// Operator returns the specifier's operator.
func (s Specifier) Operator() Operator { return s.op }

// Version returns the version part as written (surrounding whitespace
// removed, not normalized), for example "2.1.*" or "lolwat" for "===lolwat".
func (s Specifier) Version() string { return s.version }

// String returns the specifier without whitespace, for example "<2".
func (s Specifier) String() string { return string(s.op) + s.version }

// WithPrereleases returns a copy of s with an explicit pre-release override;
// nil restores detection from the specifier.
func (s Specifier) WithPrereleases(p *bool) Specifier {
	s.prereleases = copyBool(p)
	return s
}

func copyBool(p *bool) *bool {
	if p == nil {
		return nil
	}
	return Bool(*p)
}

// Prereleases reports whether the specifier admits pre-releases: the
// explicit override if set, otherwise whether an inclusive operator
// (everything but "!=") names a pre-release or dev release. It fails only
// for an "===" specifier whose version is not a valid version, as packaging
// does.
func (s Specifier) Prereleases() (bool, error) {
	if s.prereleases != nil {
		return *s.prereleases, nil
	}
	if s.op == OpNotEqual {
		return false, nil
	}
	ver := s.version
	if s.op == OpEqual {
		ver = strings.TrimSuffix(ver, ".*")
	}
	v, err := Parse(ver)
	if err != nil {
		return false, fmt.Errorf("specifier %q: %w", s.String(), err)
	}
	return v.IsPrerelease(), nil
}

// Equal reports whether s and t are the same specifier after
// normalization (for example "==2.8.0" and "==2.8"); pre-release overrides
// are ignored.
func (s Specifier) Equal(t Specifier) bool { return s.canonical() == t.canonical() }

// canonical returns the identity packaging uses for hashing and equality:
// the operator and the canonicalized version, with trailing zeros stripped
// except for "~=".
func (s Specifier) canonical() string {
	return string(s.op) + canonicalizeVersion(s.version, s.op != OpCompatible)
}

// canonicalizeVersion mirrors packaging.utils.canonicalize_version: invalid
// versions are returned unaltered.
func canonicalizeVersion(ver string, stripTrailingZero bool) string {
	v, err := Parse(ver)
	if err != nil {
		return ver
	}
	if stripTrailingZero {
		v.release = trimZeros(v.release)
		if len(v.release) == 0 {
			v.release = []string{"0"}
		}
	}
	return v.String()
}

// Contains reports whether v satisfies the specifier. Unless pre-releases
// are allowed (see [MatchOptions.Prereleases] and [Specifier.Prereleases]),
// pre-release and dev versions never match. opts.Installed is ignored.
func (s Specifier) Contains(v Version, opts MatchOptions) (bool, error) {
	allow := opts.Prereleases
	if allow == nil {
		p, err := s.Prereleases()
		if err != nil {
			return false, err
		}
		allow = &p
	}
	if v.IsPrerelease() && !*allow {
		return false, nil
	}
	return s.match(v), nil
}

// match applies the operator without the pre-release filter.
func (s Specifier) match(v Version) bool {
	switch s.op {
	case OpCompatible:
		return compareCompatible(v, s.version)
	case OpEqual:
		return compareEqual(v, s.version)
	case OpNotEqual:
		return !compareEqual(v, s.version)
	case OpLessEqual:
		return v.publicVersion().Compare(MustParse(s.version)) <= 0
	case OpGreaterEqual:
		return v.publicVersion().Compare(MustParse(s.version)) >= 0
	case OpLess:
		return compareLess(v, MustParse(s.version))
	case OpGreater:
		return compareGreater(v, MustParse(s.version))
	case OpArbitrary:
		return arbitraryEqual(v.String(), s.version)
	}
	return false
}

// compareCompatible implements "~=": ">= spec" and "== prefix.*" where the
// prefix drops the last release segment and any suffixes. Like packaging,
// the prefix is derived from the specifier text as written.
func compareCompatible(v Version, spec string) bool {
	parts := versionSplit(spec)
	n := 0
	for n < len(parts) && isNotSuffix(parts[n]) {
		n++
	}
	if n > 0 {
		n--
	}
	prefix := versionJoin(parts[:n]) + ".*"
	return v.publicVersion().Compare(MustParse(spec)) >= 0 && compareEqual(v, prefix)
}

// compareEqual implements "==", including the ".*" prefix match.
func compareEqual(v Version, spec string) bool {
	if prefix, ok := strings.CutSuffix(spec, ".*"); ok {
		splitSpec := versionSplit(canonicalizeVersion(prefix, false))
		splitProspective := versionSplit(v.Public())
		padded := padVersion(splitProspective, splitSpec)
		if len(padded) > len(splitSpec) {
			padded = padded[:len(splitSpec)]
		}
		if len(padded) != len(splitSpec) {
			return false
		}
		for i := range padded {
			if padded[i] != splitSpec[i] {
				return false
			}
		}
		return true
	}
	sv := MustParse(spec)
	if !sv.HasLocal() {
		v = v.publicVersion()
	}
	return v.Compare(sv) == 0
}

// compareLess implements the exclusive "<": a pre-release of the
// specified release never matches unless the specifier is itself a
// pre-release.
func compareLess(v, spec Version) bool {
	if v.Compare(spec) >= 0 {
		return false
	}
	if !spec.IsPrerelease() && v.IsPrerelease() &&
		v.baseVersion().Compare(spec.baseVersion()) == 0 {
		return false
	}
	return true
}

// compareGreater implements the exclusive ">": post-releases and local
// versions of the specified release never match unless the specifier is
// itself a post-release.
func compareGreater(v, spec Version) bool {
	if v.Compare(spec) <= 0 {
		return false
	}
	if !spec.IsPostrelease() && v.IsPostrelease() &&
		v.baseVersion().Compare(spec.baseVersion()) == 0 {
		return false
	}
	if v.HasLocal() && v.baseVersion().Compare(spec.baseVersion()) == 0 {
		return false
	}
	return true
}

// arbitraryEqual compares a normalized version with the "===" operand the
// way Python's str.lower() comparison does. The normalized version is
// ASCII, so only operand characters that lower-case to ASCII can match:
// ASCII letters and U+212A KELVIN SIGN (lower-cases to "k").
func arbitraryEqual(normalized, operand string) bool {
	var b strings.Builder
	for _, r := range operand {
		switch {
		case r == '\u212a':
			b.WriteByte('k')
		case r >= 0x80:
			return false
		case 'A' <= r && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteRune(r)
		}
	}
	return b.String() == normalized
}

// versionSplit mirrors packaging.specifiers._version_split: the epoch
// ("0" if absent), then the dot-separated parts, with a trailing
// pre-release such as "0a1" split into "0" and "a1".
func versionSplit(ver string) []string {
	epoch, rest := "", ver
	if i := strings.LastIndexByte(ver, '!'); i >= 0 {
		epoch, rest = ver[:i], ver[i+1:]
	}
	if epoch == "" {
		epoch = "0"
	}
	out := []string{epoch}
	for _, item := range strings.Split(rest, ".") {
		if num, pre, ok := splitPrefix(item); ok {
			out = append(out, num, pre)
		} else {
			out = append(out, item)
		}
	}
	return out
}

// splitPrefix matches "^([0-9]+)((?:a|b|c|rc)[0-9]+)$" (case-sensitive).
func splitPrefix(item string) (string, string, bool) {
	i := 0
	for i < len(item) && isDigit(item[i]) {
		i++
	}
	if i == 0 {
		return "", "", false
	}
	rest := item[i:]
	var lbl string
	switch {
	case strings.HasPrefix(rest, "rc"):
		lbl = "rc"
	case strings.HasPrefix(rest, "a"), strings.HasPrefix(rest, "b"), strings.HasPrefix(rest, "c"):
		lbl = rest[:1]
	default:
		return "", "", false
	}
	if !isDigits(rest[len(lbl):]) {
		return "", "", false
	}
	return item[:i], rest, true
}

func versionJoin(parts []string) string {
	if len(parts) == 0 {
		return "!"
	}
	return parts[0] + "!" + strings.Join(parts[1:], ".")
}

func isNotSuffix(seg string) bool {
	for _, p := range []string{"dev", "a", "b", "rc", "post"} {
		if strings.HasPrefix(seg, p) {
			return false
		}
	}
	return true
}

// padVersion mirrors the left half of packaging.specifiers._pad_version:
// the leading numeric parts of left are padded with "0" to the length of
// the leading numeric parts of right.
func padVersion(left, right []string) []string {
	ln := leadingDigits(left)
	rn := leadingDigits(right)
	out := append([]string(nil), left[:ln]...)
	for i := ln; i < rn; i++ {
		out = append(out, "0")
	}
	return append(out, left[ln:]...)
}

func leadingDigits(parts []string) int {
	n := 0
	for n < len(parts) && isDigits(parts[n]) {
		n++
	}
	return n
}

// Filter returns the versions that satisfy s, in their original order.
// With prereleases nil, pre-releases are returned only when the specifier
// allows them or when no final release matches (PEP 440: pre-releases
// should be accepted if they are the only match).
func (s Specifier) Filter(versions []Version, prereleases *bool) ([]Version, error) {
	allow := true
	if prereleases != nil {
		allow = *prereleases
	}
	var out, pre []Version
	for _, v := range versions {
		ok, err := s.Contains(v, MatchOptions{Prereleases: &allow})
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if v.IsPrerelease() && (prereleases == nil || !*prereleases) {
			own, err := s.Prereleases()
			if err != nil {
				return nil, err
			}
			if !own {
				pre = append(pre, v)
				continue
			}
		}
		out = append(out, v)
	}
	if len(out) == 0 && len(pre) > 0 {
		return pre, nil
	}
	return out, nil
}
