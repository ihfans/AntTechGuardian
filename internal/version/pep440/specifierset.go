// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import (
	"errors"
	"slices"
	"strings"
)

// ErrConflictingPrereleases is returned by [SpecifierSet.Intersect] when the
// two sets have opposite explicit pre-release overrides.
var ErrConflictingPrereleases = errors.New("cannot combine specifier sets with true and false pre-release overrides")

// SpecifierSet is a comma-separated list of specifiers that must all match,
// such as ">=1.0,!=1.3.4.*,<2.0". The zero value is the empty set, which
// matches every final release.
type SpecifierSet struct {
	specs       []Specifier // deduplicated by canonical form, first kept
	prereleases *bool
}

// ParseSpecifierSet parses a comma-separated list of specifiers. Empty
// items and surrounding whitespace are ignored, so "" yields the empty set.
func ParseSpecifierSet(s string) (SpecifierSet, error) {
	var set SpecifierSet
	for _, item := range strings.Split(s, ",") {
		item = trimSpace(item)
		if item == "" {
			continue
		}
		sp, err := ParseSpecifier(item)
		if err != nil {
			return SpecifierSet{}, err
		}
		set.add(sp)
	}
	return set, nil
}

// MustParseSpecifierSet is like [ParseSpecifierSet] but panics on error.
func MustParseSpecifierSet(s string) SpecifierSet {
	set, err := ParseSpecifierSet(s)
	if err != nil {
		panic(err)
	}
	return set
}

// NewSpecifierSet builds a set from already parsed specifiers.
func NewSpecifierSet(specs ...Specifier) SpecifierSet {
	var set SpecifierSet
	for _, sp := range specs {
		set.add(sp)
	}
	return set
}

func (s *SpecifierSet) add(sp Specifier) {
	key := sp.canonical()
	for _, have := range s.specs {
		if have.canonical() == key {
			return
		}
	}
	s.specs = append(s.specs, sp)
}

// Len returns the number of distinct specifiers in the set.
func (s SpecifierSet) Len() int { return len(s.specs) }

// Specifiers returns the specifiers of the set in the order they were first
// given.
func (s SpecifierSet) Specifiers() []Specifier { return slices.Clone(s.specs) }

// String returns the specifiers sorted and joined with ",", for example
// "!=2.0,>1.0".
func (s SpecifierSet) String() string {
	strs := make([]string, len(s.specs))
	for i, sp := range s.specs {
		strs[i] = sp.String()
	}
	slices.Sort(strs)
	return strings.Join(strs, ",")
}

// WithPrereleases returns a copy of s with an explicit pre-release override;
// nil restores detection from the specifiers.
func (s SpecifierSet) WithPrereleases(p *bool) SpecifierSet {
	s.specs = slices.Clone(s.specs)
	s.prereleases = copyBool(p)
	return s
}

// Prereleases returns the explicit override if set, nil for an empty set
// without override, and otherwise whether any specifier admits
// pre-releases (see [Specifier.Prereleases]).
func (s SpecifierSet) Prereleases() (*bool, error) {
	if s.prereleases != nil {
		return copyBool(s.prereleases), nil
	}
	if len(s.specs) == 0 {
		return nil, nil
	}
	var firstErr error
	for _, sp := range s.specs {
		p, err := sp.Prereleases()
		switch {
		case err != nil:
			if firstErr == nil {
				firstErr = err
			}
		case p:
			return Bool(true), nil
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return Bool(false), nil
}

// Equal reports whether s and t contain the same specifiers after
// normalization, ignoring pre-release overrides.
func (s SpecifierSet) Equal(t SpecifierSet) bool {
	if len(s.specs) != len(t.specs) {
		return false
	}
	for _, a := range s.specs {
		if !slices.ContainsFunc(t.specs, a.Equal) {
			return false
		}
	}
	return true
}

// Intersect returns the set of specifiers of both s and t (the "&" operator
// of packaging). Explicit pre-release overrides are carried over; opposite
// overrides are an error.
func (s SpecifierSet) Intersect(t SpecifierSet) (SpecifierSet, error) {
	out := NewSpecifierSet(append(slices.Clone(s.specs), t.specs...)...)
	switch {
	case s.prereleases == nil:
		out.prereleases = copyBool(t.prereleases)
	case t.prereleases == nil || *s.prereleases == *t.prereleases:
		out.prereleases = copyBool(s.prereleases)
	default:
		return SpecifierSet{}, ErrConflictingPrereleases
	}
	return out, nil
}

// Contains reports whether v satisfies every specifier of the set.
// Pre-releases match only if allowed by opts.Prereleases or, when that is
// nil, by [SpecifierSet.Prereleases]. With opts.Installed a pre-release is
// compared as its base version.
func (s SpecifierSet) Contains(v Version, opts MatchOptions) (bool, error) {
	allow := opts.Prereleases
	if allow == nil {
		p, err := s.Prereleases()
		if err != nil {
			return false, err
		}
		allow = p
	}
	if (allow == nil || !*allow) && v.IsPrerelease() {
		return false, nil
	}
	if opts.Installed && v.IsPrerelease() {
		v = v.baseVersion()
	}
	for _, sp := range s.specs {
		ok, err := sp.Contains(v, MatchOptions{Prereleases: allow})
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// Filter returns the versions that satisfy the set, in their original
// order. With prereleases nil the set's own setting applies; an empty set
// without override returns pre-releases only when nothing else matches.
func (s SpecifierSet) Filter(versions []Version, prereleases *bool) ([]Version, error) {
	if prereleases == nil {
		p, err := s.Prereleases()
		if err != nil {
			return nil, err
		}
		prereleases = p
	}
	if len(s.specs) > 0 {
		allow := Bool(prereleases != nil && *prereleases)
		out := slices.Clone(versions)
		for _, sp := range s.specs {
			var err error
			if out, err = sp.Filter(out, allow); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	var filtered, pre []Version
	for _, v := range versions {
		if v.IsPrerelease() && (prereleases == nil || !*prereleases) {
			if len(filtered) == 0 {
				pre = append(pre, v)
			}
			continue
		}
		filtered = append(filtered, v)
	}
	if len(filtered) == 0 && len(pre) > 0 && prereleases == nil {
		return pre, nil
	}
	return filtered, nil
}
