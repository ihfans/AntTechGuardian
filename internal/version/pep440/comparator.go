// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import "github.com/ihfans/AntTechGuardian/internal/domain"

// Comparator implements [domain.VersionComparator] for the PyPI ecosystem.
// The zero value is ready to use.
type Comparator struct{}

var _ domain.VersionComparator = Comparator{}

// Ecosystem returns [domain.EcosystemPyPI].
func (Comparator) Ecosystem() domain.Ecosystem { return domain.EcosystemPyPI }

// Compare compares two PEP 440 versions. It returns an error wrapping
// [ErrInvalidVersion] if either is invalid.
func (Comparator) Compare(a, b string) (int, error) { return Compare(a, b) }

// Release returns the release that v is a local build of, such as "2.6.0" for
// "2.6.0+cu124", and false when v has no local version label or is invalid.
func (Comparator) Release(v string) (string, bool) {
	p, err := Parse(v)
	if err != nil || !p.HasLocal() {
		return "", false
	}
	return p.Public(), true
}
