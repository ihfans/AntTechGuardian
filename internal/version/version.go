// SPDX-License-Identifier: AGPL-3.0-or-later

// Package version selects the version comparator for an ecosystem. Each
// ecosystem has its own implementation in a subpackage (semantic versions,
// npm, Cargo, Go modules, GitHub Actions); there is no generic fallback, so an ecosystem
// without a comparator is an explicit error rather than a guess.
package version

import (
	"errors"
	"fmt"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/actions"
	"github.com/ihfans/AntTechGuardian/internal/version/cargo"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/npm"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// ErrUnsupportedEcosystem is returned for an ecosystem without a
// comparator.
var ErrUnsupportedEcosystem = errors.New("no version comparator for ecosystem")

var comparators = map[domain.Ecosystem]domain.VersionComparator{
	domain.EcosystemGo:       golang.Comparator{},
	domain.EcosystemNPM:      npm.Comparator{},
	domain.EcosystemCratesIO: cargo.Comparator{},
	domain.EcosystemPyPI:     pep440.Comparator{},

	domain.EcosystemGitHubActions: actions.Comparator{},
}

// ForEcosystem returns the comparator for e.
func ForEcosystem(e domain.Ecosystem) (domain.VersionComparator, error) {
	if c, ok := comparators[e]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("%w %q", ErrUnsupportedEcosystem, e)
}
