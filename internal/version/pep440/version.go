// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// ErrInvalidVersion is wrapped by every error returned for a string that is
// not a valid PEP 440 version.
var ErrInvalidVersion = errors.New("invalid PEP 440 version")

// Pre-release labels in their normalized spelling.
const (
	PreAlpha = "a"
	PreBeta  = "b"
	PreRC    = "rc"
)

// Version is a parsed PEP 440 version. The zero value is not a valid
// version; obtain one with [Parse] or [MustParse]. Version values are
// immutable and safe for concurrent use.
type Version struct {
	epoch   string   // normalized decimal
	release []string // normalized decimals, at least one
	preL    string   // "", "a", "b" or "rc"
	preN    string
	post    string
	hasPost bool
	dev     string
	hasDev  bool
	local   []string // lower case; numeric segments normalized
}

// Parse parses s as a PEP 440 version. Leading and trailing whitespace is
// ignored and the input is case-insensitive. It returns an error wrapping
// [ErrInvalidVersion] if s is not a valid version.
func Parse(s string) (Version, error) {
	body := trimSpace(s)
	v, ok := scan(body)
	if !ok {
		return Version{}, fmt.Errorf("%w: %q", ErrInvalidVersion, s)
	}
	return v, nil
}

// MustParse is like [Parse] but panics if s is invalid. It is intended for
// constants in tests and tables.
func MustParse(s string) Version {
	v, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return v
}

// Normalize returns the normalized form of the version s.
func Normalize(s string) (string, error) {
	v, err := Parse(s)
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

// Compare parses a and b and compares them as [Version.Compare] does.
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

// IsValid reports whether s is a valid PEP 440 version.
func IsValid(s string) bool {
	_, err := Parse(s)
	return err == nil
}

// String returns the normalized form of v, for example "1!2.0rc1.post2.dev3+ubuntu.1".
// Release segments keep their trailing zeros.
func (v Version) String() string {
	var b strings.Builder
	b.WriteString(v.Public())
	if v.local != nil {
		b.WriteByte('+')
		b.WriteString(v.Local())
	}
	return b.String()
}

// Public returns the normalized version without its local label.
func (v Version) Public() string {
	var b strings.Builder
	b.WriteString(v.BaseVersion())
	if v.preL != "" {
		b.WriteString(v.preL)
		b.WriteString(v.preN)
	}
	if v.hasPost {
		b.WriteString(".post")
		b.WriteString(v.post)
	}
	if v.hasDev {
		b.WriteString(".dev")
		b.WriteString(v.dev)
	}
	return b.String()
}

// BaseVersion returns the normalized epoch and release segment only, for
// example "1!1.2.3" for "1!1.2.3rc1.post2+abc".
func (v Version) BaseVersion() string {
	var b strings.Builder
	if v.epoch != "0" {
		b.WriteString(v.epoch)
		b.WriteByte('!')
	}
	b.WriteString(strings.Join(v.release, "."))
	return b.String()
}

// Epoch returns the epoch as a normalized decimal string ("0" if absent).
func (v Version) Epoch() string { return v.epoch }

// Release returns the release segments as normalized decimal strings,
// including trailing zeros.
func (v Version) Release() []string { return append([]string(nil), v.release...) }

// Pre returns the normalized pre-release label ([PreAlpha], [PreBeta] or
// [PreRC]) and number, and whether v has a pre-release segment.
func (v Version) Pre() (label, number string, ok bool) {
	return v.preL, v.preN, v.preL != ""
}

// Post returns the post-release number and whether v is a post-release.
func (v Version) Post() (string, bool) { return v.post, v.hasPost }

// Dev returns the development release number and whether v is a
// development release.
func (v Version) Dev() (string, bool) { return v.dev, v.hasDev }

// Local returns the normalized local version label (without "+"), or ""
// if v has none.
func (v Version) Local() string { return strings.Join(v.local, ".") }

// HasLocal reports whether v has a local version label.
func (v Version) HasLocal() bool { return v.local != nil }

// IsPrerelease reports whether v is a pre-release or a development release.
func (v Version) IsPrerelease() bool { return v.preL != "" || v.hasDev }

// IsPostrelease reports whether v is a post-release.
func (v Version) IsPostrelease() bool { return v.hasPost }

// IsDevrelease reports whether v is a development release.
func (v Version) IsDevrelease() bool { return v.hasDev }

// publicVersion returns v without its local label.
func (v Version) publicVersion() Version {
	v.local = nil
	return v
}

// baseVersion returns v with only its epoch and release segment.
func (v Version) baseVersion() Version {
	return Version{epoch: v.epoch, release: v.release}
}

// Equal reports whether v and w compare equal (for example 1.0 and 1.0.0).
func (v Version) Equal(w Version) bool { return v.Compare(w) == 0 }

// Compare returns -1, 0 or +1 depending on whether v sorts before, equal to
// or after w, using the PEP 440 ordering as implemented by
// packaging.version.Version.
func (v Version) Compare(w Version) int {
	if c := compareNum(v.epoch, w.epoch); c != 0 {
		return c
	}
	if c := compareRelease(v.release, w.release); c != 0 {
		return c
	}
	if c := compareInt(v.preRank(), w.preRank()); c != 0 {
		return c
	}
	if v.preRank() == 0 {
		if c := strings.Compare(v.preL, w.preL); c != 0 {
			return c
		}
		if c := compareNum(v.preN, w.preN); c != 0 {
			return c
		}
	}
	// No post segment sorts before any post segment.
	if c := compareInt(boolRank(v.hasPost), boolRank(w.hasPost)); c != 0 {
		return c
	}
	if v.hasPost {
		if c := compareNum(v.post, w.post); c != 0 {
			return c
		}
	}
	// No dev segment sorts after any dev segment.
	if c := compareInt(boolRank(!v.hasDev), boolRank(!w.hasDev)); c != 0 {
		return c
	}
	if v.hasDev {
		if c := compareNum(v.dev, w.dev); c != 0 {
			return c
		}
	}
	return compareLocal(v.local, w.local)
}

// preRank places a version without pre-release relative to pre-releases:
// -1 for a plain dev release (1.0.dev0 sorts before 1.0a0), +1 for no
// pre-release, 0 when the pre-release segment itself must be compared.
func (v Version) preRank() int {
	switch {
	case v.preL == "" && !v.hasPost && v.hasDev:
		return -1
	case v.preL == "":
		return 1
	default:
		return 0
	}
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// compareNum compares two normalized decimal strings numerically.
func compareNum(a, b string) int {
	if c := compareInt(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// compareRelease compares release segments with trailing zeros ignored.
func compareRelease(a, b []string) int {
	a, b = trimZeros(a), trimZeros(b)
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := compareNum(a[i], b[i]); c != 0 {
			return c
		}
	}
	return compareInt(len(a), len(b))
}

func trimZeros(r []string) []string {
	n := len(r)
	for n > 0 && r[n-1] == "0" {
		n--
	}
	return r[:n]
}

// compareLocal implements the local label ordering: no label sorts first,
// alphanumeric segments sort before numeric ones, numeric segments compare
// numerically, alphanumeric ones lexicographically, and a label that is a
// prefix of another sorts first.
func compareLocal(a, b []string) int {
	if a == nil || b == nil {
		return compareInt(boolRank(a != nil), boolRank(b != nil))
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		an, bn := isDigits(a[i]), isDigits(b[i])
		switch {
		case an && bn:
			if c := compareNum(a[i], b[i]); c != 0 {
				return c
			}
		case an != bn:
			return compareInt(boolRank(an), boolRank(bn))
		default:
			if c := strings.Compare(a[i], b[i]); c != 0 {
				return c
			}
		}
	}
	return compareInt(len(a), len(b))
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// normNum strips leading zeros from a non-empty decimal string.
func normNum(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// isPySpace reports whether r is whitespace for Python's str.isspace and the
// regular expression class \s, which add U+001C..U+001F to the Unicode
// White_Space characters that unicode.IsSpace reports.
func isPySpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// trimSpace removes Python whitespace from both ends of s.
func trimSpace(s string) string { return strings.TrimFunc(s, isPySpace) }
