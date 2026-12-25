// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
)

// ForeignSource is a file that obtains a package from somewhere else than
// the public registry that advisories are about.
type ForeignSource struct {
	Location domain.Location
	lockintegrity.Source
}

// ForeignSources returns the files that obtain p only from somewhere else,
// one entry per file, sorted by location. A file that also obtains it from
// the public registry is left out: it has the package that advisories mean.
func ForeignSources(sources *lockintegrity.Sources, p *domain.Package) []ForeignSource {
	origins := slices.Clone(p.Origins)
	slices.SortFunc(origins, domain.CompareOrigins)
	var out []ForeignSource
	public := map[string]bool{}
	for i := range origins {
		o := &origins[i]
		s := sources.Of(p, o)
		if s.Kind == lockintegrity.SourcePublic {
			public[o.Location.Path] = true
			continue
		}
		if !slices.ContainsFunc(out, func(f ForeignSource) bool { return f.Location.Path == o.Location.Path }) {
			out = append(out, ForeignSource{Location: o.Location, Source: s})
		}
	}
	return slices.DeleteFunc(out, func(f ForeignSource) bool { return public[f.Location.Path] })
}

// mirrorOf returns the declared mirror from which the file at path obtains p,
// or "".
func mirrorOf(sources *lockintegrity.Sources, p *domain.Package, path string) string {
	for i := range p.Origins {
		if o := &p.Origins[i]; o.Location.Path == path {
			if m := sources.Of(p, o).Mirror; m != "" {
				return m
			}
		}
	}
	return ""
}

// confidence is how sure it is that a package from this source is the
// published package, and that its version number is that of the release.
func (f *ForeignSource) confidence() (identity, version domain.ConfidenceLevel) {
	if f.Kind == lockintegrity.SourceOtherHost {
		// Often a proxy of the public registry, which keeps the numbers.
		return domain.ConfidenceMedium, domain.ConfidenceHigh
	}
	// The number is what the source code or the file says of itself.
	return domain.ConfidenceLow, domain.ConfidenceLow
}
