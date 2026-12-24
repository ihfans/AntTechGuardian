// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Comparable reports whether p has a version that can be compared with the
// ranges of advisories. A package without an exact version has none, and
// neither has a GitHub action pinned to a commit: the commit is exact, but
// which release it is only the repository knows. The version comment next
// to it is an unverified claim and is never used.
func Comparable(p *domain.Package) bool {
	return !p.Unresolved && !pinnedToCommit(p)
}

func pinnedToCommit(p *domain.Package) bool {
	if p.Ecosystem != domain.EcosystemGitHubActions {
		return false
	}
	switch domain.ClassifyGitRef(p.Version) {
	case domain.GitRefCommit, domain.GitRefPossibleShortCommit:
		return true
	}
	return false
}

// Applies reports whether the affected entry af is about p: same ecosystem
// and same name. An entry about one action of a repository
// ("owner/repo/path") applies only when the project uses that action; an
// entry about the repository applies to all of its actions.
func Applies(af *domain.Affected, p *domain.Package) bool {
	if af.Ecosystem != p.Ecosystem || domain.PackageNameKey(af.Ecosystem, af.Name) != domain.PackageNameKey(p.Ecosystem, p.Name) {
		return false
	}
	// Without origins it is not known which action is used.
	return len(p.Origins) == 0 || slices.ContainsFunc(p.Origins, func(o domain.Origin) bool { return appliesTo(af, p, &o) })
}

// appliesTo reports whether af, an entry with the name of p, is about the
// use of p that o records.
func appliesTo(af *domain.Affected, p *domain.Package, o *domain.Origin) bool {
	if p.Ecosystem != domain.EcosystemGitHubActions {
		return true
	}
	path := domain.ActionPath(af.Name)
	if path == "" {
		return true
	}
	used, _, _ := strings.Cut(o.Resolved, "@")
	return strings.EqualFold(path, domain.ActionPath(used))
}

// affectedOrigins returns the origins of p that one of the entries is
// about, sorted by location, or nil when p records none.
func affectedOrigins(p *domain.Package, afs []domain.Affected) []domain.Origin {
	var out []domain.Origin
	for _, o := range p.Origins {
		if slices.ContainsFunc(afs, func(af domain.Affected) bool { return appliesTo(&af, p, &o) }) {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, domain.CompareOrigins)
	return out
}

// affectedLocations returns the locations of p that one of the affected
// entries is about.
func affectedLocations(p *domain.Package, affected []record) []domain.Location {
	if p.Ecosystem != domain.EcosystemGitHubActions || len(p.Origins) == 0 {
		return p.Locations
	}
	var afs []domain.Affected
	for _, r := range affected {
		for _, h := range r.hits {
			afs = append(afs, h.af)
		}
	}
	var out []domain.Location
	for _, o := range affectedOrigins(p, afs) {
		out = append(out, o.Location)
	}
	return out
}
