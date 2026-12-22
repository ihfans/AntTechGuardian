// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cargo implements Cargo (crates.io) versions and version
// requirements, following the Rust semver crate that Cargo uses
// (https://docs.rs/semver, https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html).
//
// Versions are strict SemVer 2.0.0 (see package semver). A requirement is
// a comma-separated intersection of comparators: caret (the default when
// no operator is given), tilde, wildcard (1.*, 1.2.x, a lone *), =, >, >=,
// <, <=, with partial versions such as "1" or "1.2". There is no "||" and
// no hyphen range. A pre-release version only matches a requirement if
// some comparator names a pre-release on the same MAJOR.MINOR.PATCH.
package cargo

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// ErrInvalidReq is wrapped by requirement parse errors.
var ErrInvalidReq = errors.New("invalid Cargo version requirement")

// maxComparators is the semver crate's limit on comparators in one
// requirement.
const maxComparators = 32

// Op is a comparator operator.
type Op int

// Operators, named as in the semver crate.
const (
	OpCaret Op = iota
	OpExact
	OpGreater
	OpGreaterEq
	OpLess
	OpLessEq
	OpTilde
	OpWildcard
)

var opText = map[Op]string{
	OpCaret: "^", OpExact: "=", OpGreater: ">", OpGreaterEq: ">=",
	OpLess: "<", OpLessEq: "<=", OpTilde: "~", OpWildcard: "",
}

// Term is one comparator of a requirement. Minor and Patch are absent in
// partial forms such as "^1" or "1.*".
type Term struct {
	Op                 Op
	Major              uint64
	Minor, Patch       uint64
	HasMinor, HasPatch bool
	Prerelease         []string
}

// Req is a parsed version requirement. A Req without terms is "*".
type Req struct {
	Terms []Term
}

// ParseVersion parses a crates.io version (strict SemVer 2.0.0).
func ParseVersion(s string) (semver.Version, error) { return semver.Parse(s) }

// ParseReq parses a Cargo version requirement.
func ParseReq(s string) (Req, error) {
	text := strings.TrimLeft(s, " ")
	if rest, ok := cutWildcard(text); ok {
		rest = strings.TrimLeft(rest, " ")
		switch {
		case rest == "":
			return Req{}, nil
		case strings.HasPrefix(rest, ","):
			return Req{}, fmt.Errorf("%w %q: wildcard must be the only comparator", ErrInvalidReq, s)
		default:
			return Req{}, fmt.Errorf("%w %q: unexpected character after wildcard", ErrInvalidReq, s)
		}
	}
	var req Req
	for {
		t, rest, err := parseTerm(text)
		if err != nil {
			return Req{}, fmt.Errorf("%w %q: %w", ErrInvalidReq, s, err)
		}
		req.Terms = append(req.Terms, t)
		if rest == "" {
			return req, nil
		}
		after, ok := strings.CutPrefix(rest, ",")
		if !ok {
			return Req{}, fmt.Errorf("%w %q: expected comma, found %q", ErrInvalidReq, s, rest[:1])
		}
		if len(req.Terms) == maxComparators {
			return Req{}, fmt.Errorf("%w %q: more than %d comparators", ErrInvalidReq, s, maxComparators)
		}
		text = strings.TrimLeft(after, " ")
	}
}

func cutWildcard(s string) (string, bool) {
	if s != "" && (s[0] == '*' || s[0] == 'x' || s[0] == 'X') {
		return s[1:], true
	}
	return s, false
}

func parseOp(s string) (Op, string, bool) {
	switch {
	case strings.HasPrefix(s, ">="):
		return OpGreaterEq, s[2:], true
	case strings.HasPrefix(s, "<="):
		return OpLessEq, s[2:], true
	case strings.HasPrefix(s, "="):
		return OpExact, s[1:], true
	case strings.HasPrefix(s, ">"):
		return OpGreater, s[1:], true
	case strings.HasPrefix(s, "<"):
		return OpLess, s[1:], true
	case strings.HasPrefix(s, "~"):
		return OpTilde, s[1:], true
	case strings.HasPrefix(s, "^"):
		return OpCaret, s[1:], true
	}
	return OpCaret, s, false
}

// numeric reads a leading numeric component as the semver crate does:
// digits up to the first non-digit, no leading zero, no overflow.
func numeric(s string) (uint64, string, error) {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n == 0 {
		if s == "" {
			return 0, s, errors.New("unexpected end of input, expected a number")
		}
		return 0, s, fmt.Errorf("unexpected character %q, expected a number", s[:1])
	}
	v, err := semver.ParseNumeric(s[:n])
	if err != nil {
		return 0, s, err
	}
	return v, s[n:], nil
}

// identifiers reads dot-separated identifiers up to the first character
// that cannot be part of one, mirroring the semver crate's identifier().
func identifiers(s string, pre bool) ([]string, string, error) {
	end := 0
	for end < len(s) && (semver.IsIdentifierChar(s[end]) || s[end] == '.') {
		end++
	}
	ids := strings.Split(s[:end], ".")
	for _, id := range ids {
		if id == "" {
			return nil, s, errors.New("empty identifier segment")
		}
		if pre && len(id) > 1 && id[0] == '0' && strings.Trim(id, "0123456789") == "" {
			return nil, s, fmt.Errorf("leading zero in pre-release identifier %q", id)
		}
	}
	return ids, s[end:], nil
}

func parseTerm(input string) (Term, string, error) {
	var t Term
	op, text, explicit := parseOp(input)
	t.Op = op
	text = strings.TrimLeft(text, " ")
	var err error
	if t.Major, text, err = numeric(text); err != nil {
		return Term{}, "", err
	}
	wildcard := false
	if rest, ok := strings.CutPrefix(text, "."); ok {
		if after, ok := cutWildcard(rest); ok {
			wildcard = true
			if !explicit {
				t.Op = OpWildcard
			}
			text = after
		} else {
			if t.Minor, text, err = numeric(rest); err != nil {
				return Term{}, "", err
			}
			t.HasMinor = true
		}
	}
	if rest, ok := strings.CutPrefix(text, "."); ok {
		switch after, ok := cutWildcard(rest); {
		case ok:
			if !explicit {
				t.Op = OpWildcard
			}
			text = after
		case wildcard:
			return Term{}, "", errors.New("unexpected character after wildcard")
		default:
			if t.Patch, text, err = numeric(rest); err != nil {
				return Term{}, "", err
			}
			t.HasPatch = true
		}
	}
	if t.HasPatch {
		if rest, ok := strings.CutPrefix(text, "-"); ok {
			if t.Prerelease, text, err = identifiers(rest, true); err != nil {
				return Term{}, "", err
			}
		}
		if rest, ok := strings.CutPrefix(text, "+"); ok {
			if _, text, err = identifiers(rest, false); err != nil {
				return Term{}, "", err
			}
		}
	}
	return t, strings.TrimLeft(text, " "), nil
}

// String formats the requirement as the semver crate displays it.
func (r Req) String() string {
	if len(r.Terms) == 0 {
		return "*"
	}
	parts := make([]string, len(r.Terms))
	for i, t := range r.Terms {
		parts[i] = t.String()
	}
	return strings.Join(parts, ", ")
}

// String formats the term as the semver crate displays it.
func (t Term) String() string {
	var b strings.Builder
	b.WriteString(opText[t.Op])
	b.WriteString(strconv.FormatUint(t.Major, 10))
	switch {
	case t.HasMinor:
		b.WriteString("." + strconv.FormatUint(t.Minor, 10))
		switch {
		case t.HasPatch:
			b.WriteString("." + strconv.FormatUint(t.Patch, 10))
			if len(t.Prerelease) > 0 {
				b.WriteString("-" + strings.Join(t.Prerelease, "."))
			}
		case t.Op == OpWildcard:
			b.WriteString(".*")
		}
	case t.Op == OpWildcard:
		b.WriteString(".*")
	}
	return b.String()
}

// Matches reports whether v satisfies the requirement.
func (r Req) Matches(v semver.Version) bool {
	for _, t := range r.Terms {
		if !t.matches(v) {
			return false
		}
	}
	if len(v.Prerelease) == 0 {
		return true
	}
	for _, t := range r.Terms {
		if t.HasMinor && t.HasPatch && len(t.Prerelease) > 0 &&
			t.Major == v.Major && t.Minor == v.Minor && t.Patch == v.Patch {
			return true
		}
	}
	return false
}

// Satisfies parses version and requirement and reports whether the
// version matches. Invalid input is an error.
func Satisfies(version, req string) (bool, error) {
	v, err := ParseVersion(version)
	if err != nil {
		return false, err
	}
	r, err := ParseReq(req)
	if err != nil {
		return false, err
	}
	return r.Matches(v), nil
}

func (t Term) matches(v semver.Version) bool {
	switch t.Op {
	case OpExact, OpWildcard:
		return t.exact(v)
	case OpGreater:
		return t.greater(v)
	case OpGreaterEq:
		return t.exact(v) || t.greater(v)
	case OpLess:
		return t.less(v)
	case OpLessEq:
		return t.exact(v) || t.less(v)
	case OpTilde:
		return t.tilde(v)
	case OpCaret:
		return t.caret(v)
	}
	return false
}

func (t Term) pre(v semver.Version) int { return semver.ComparePrerelease(v.Prerelease, t.Prerelease) }

func (t Term) exact(v semver.Version) bool {
	return v.Major == t.Major &&
		(!t.HasMinor || v.Minor == t.Minor) &&
		(!t.HasPatch || v.Patch == t.Patch) &&
		t.pre(v) == 0
}

func (t Term) greater(v semver.Version) bool {
	switch {
	case v.Major != t.Major:
		return v.Major > t.Major
	case !t.HasMinor:
		return false
	case v.Minor != t.Minor:
		return v.Minor > t.Minor
	case !t.HasPatch:
		return false
	case v.Patch != t.Patch:
		return v.Patch > t.Patch
	}
	return t.pre(v) > 0
}

func (t Term) less(v semver.Version) bool {
	switch {
	case v.Major != t.Major:
		return v.Major < t.Major
	case !t.HasMinor:
		return false
	case v.Minor != t.Minor:
		return v.Minor < t.Minor
	case !t.HasPatch:
		return false
	case v.Patch != t.Patch:
		return v.Patch < t.Patch
	}
	return t.pre(v) < 0
}

func (t Term) tilde(v semver.Version) bool {
	switch {
	case v.Major != t.Major:
		return false
	case t.HasMinor && v.Minor != t.Minor:
		return false
	case t.HasPatch && v.Patch != t.Patch:
		return v.Patch > t.Patch
	}
	return t.pre(v) >= 0
}

func (t Term) caret(v semver.Version) bool {
	if v.Major != t.Major {
		return false
	}
	if !t.HasMinor {
		return true
	}
	if !t.HasPatch {
		if t.Major > 0 {
			return v.Minor >= t.Minor
		}
		return v.Minor == t.Minor
	}
	switch {
	case t.Major > 0:
		if v.Minor != t.Minor {
			return v.Minor > t.Minor
		}
		if v.Patch != t.Patch {
			return v.Patch > t.Patch
		}
	case t.Minor > 0:
		if v.Minor != t.Minor {
			return false
		}
		if v.Patch != t.Patch {
			return v.Patch > t.Patch
		}
	case v.Minor != t.Minor || v.Patch != t.Patch:
		return false
	}
	return t.pre(v) >= 0
}

// Comparator orders crates.io versions by SemVer precedence. It implements
// domain.VersionComparator.
type Comparator struct{}

var _ domain.VersionComparator = Comparator{}

// Ecosystem returns domain.EcosystemCratesIO.
func (Comparator) Ecosystem() domain.Ecosystem { return domain.EcosystemCratesIO }

// Compare compares two crates.io versions by precedence (build metadata
// is ignored); invalid versions are an error.
func (Comparator) Compare(a, b string) (int, error) { return semver.Compare(a, b) }
