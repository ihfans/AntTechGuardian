// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// pep508 is a parsed dependency specification as defined by PEP 508
// (https://packaging.python.org/en/latest/specifications/dependency-specifiers/).
// The environment marker is kept verbatim and never evaluated.
type pep508 struct {
	Name      string
	Extras    []string
	Specifier string // version specifier as written, empty for none
	Set       pep440.SpecifierSet
	URL       string // direct reference after "@", empty for none
	Marker    string
}

// maxSpecLength bounds a single dependency specification.
const maxSpecLength = 8 << 10

// parsePEP508 parses a dependency specification such as
// "requests[socks]>=2.8.1,==2.8.*; python_version < '2.7'" or
// "pip @ https://example.org/pip.zip".
func parsePEP508(s string) (pep508, error) {
	var r pep508
	if len(s) > maxSpecLength {
		return r, fmt.Errorf("dependency specification is longer than %d bytes", maxSpecLength)
	}
	rest := strings.TrimSpace(s)
	i := 0
	for i < len(rest) && isNameByte(rest[i]) {
		i++
	}
	r.Name, rest = rest[:i], strings.TrimLeft(rest[i:], " \t")
	if !validName(r.Name) {
		return r, fmt.Errorf("invalid distribution name in %q", s)
	}
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return r, fmt.Errorf("unterminated extras in %q", s)
		}
		for e := range strings.SplitSeq(rest[1:end], ",") {
			e = strings.TrimSpace(e)
			if e == "" {
				continue
			}
			if !validName(e) {
				return r, fmt.Errorf("invalid extra %q in %q", e, s)
			}
			r.Extras = append(r.Extras, e)
		}
		rest = strings.TrimLeft(rest[end+1:], " \t")
	}
	if strings.HasPrefix(rest, "@") {
		rest = strings.TrimLeft(rest[1:], " \t")
		end := strings.IndexAny(rest, " \t")
		if end < 0 {
			end = len(rest)
		}
		r.URL, rest = rest[:end], strings.TrimLeft(rest[end:], " \t")
		if r.URL == "" {
			return r, fmt.Errorf("empty URL in %q", s)
		}
		if rest != "" && !strings.HasPrefix(rest, ";") {
			return r, fmt.Errorf("unexpected text after the URL in %q", s)
		}
	} else {
		spec := rest
		if j := strings.IndexByte(rest, ';'); j >= 0 {
			spec, rest = rest[:j], rest[j:]
		} else {
			rest = ""
		}
		spec = strings.TrimSpace(spec)
		if strings.HasPrefix(spec, "(") {
			if !strings.HasSuffix(spec, ")") {
				return r, fmt.Errorf("unbalanced parentheses in %q", s)
			}
			spec = strings.TrimSpace(spec[1 : len(spec)-1])
		}
		if spec != "" {
			set, err := pep440.ParseSpecifierSet(spec)
			if err != nil {
				return r, fmt.Errorf("invalid version specifier in %q: %w", s, err)
			}
			if set.Len() == 0 {
				return r, fmt.Errorf("invalid version specifier in %q", s)
			}
			r.Set = set
			r.Specifier = spec
		}
	}
	if strings.HasPrefix(rest, ";") {
		r.Marker = strings.TrimSpace(rest[1:])
		if r.Marker == "" {
			return r, fmt.Errorf("empty environment marker in %q", s)
		}
	} else if rest != "" {
		return r, fmt.Errorf("unexpected text %q in %q", rest, s)
	}
	return r, nil
}

func isNameByte(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
		c == '.' || c == '_' || c == '-'
}

// errNotPinned is returned by pinnedVersion when a specifier set does not
// determine exactly one version.
var errNotPinned = errors.New("specifier does not pin one version")

// pinnedVersion returns the single version a specifier set allows when it
// pins one with "==" (without a wildcard) or "===". The version is
// normalized for "==" and kept verbatim for "===".
func pinnedVersion(set pep440.SpecifierSet) (string, error) {
	pinned := ""
	for _, sp := range set.Specifiers() {
		var v string
		switch sp.Operator() {
		case pep440.OpEqual:
			if strings.HasSuffix(sp.Version(), ".*") {
				continue
			}
			v = normalizeVersion(sp.Version())
		case pep440.OpArbitrary:
			v = strings.TrimSpace(sp.Version())
		default:
			continue
		}
		if pinned != "" && pinned != v {
			return "", errNotPinned
		}
		pinned = v
	}
	if pinned == "" {
		return "", errNotPinned
	}
	// Every other clause must allow the pinned version, otherwise nothing
	// can be installed and the set pins nothing.
	if pv, err := pep440.Parse(pinned); err == nil {
		ok, err := set.Contains(pv, pep440.MatchOptions{Prereleases: pep440.Bool(true)})
		if err != nil || !ok {
			return "", errNotPinned
		}
	}
	return pinned, nil
}

// satisfies reports whether version v is allowed by set. Invalid versions
// and errors count as allowed, so callers over-approximate edges instead
// of dropping them.
func satisfies(set pep440.SpecifierSet, v string) bool {
	if set.Len() == 0 {
		return true
	}
	pv, err := pep440.Parse(v)
	if err != nil {
		return true
	}
	ok, err := set.Contains(pv, pep440.MatchOptions{Prereleases: pep440.Bool(true)})
	return err != nil || ok
}
