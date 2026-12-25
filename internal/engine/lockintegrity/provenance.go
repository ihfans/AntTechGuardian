// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"cmp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// SourceKind says where a file obtains a package from, seen from the public
// registry of the ecosystem. Values are stable identifiers.
type SourceKind string

// Source kinds.
const (
	// SourcePublic: the public registry, a well-known mirror of it, or a
	// file that records no source, which package managers take to mean the
	// public registry.
	SourcePublic SourceKind = ""
	// SourceVCS: a version control checkout.
	SourceVCS SourceKind = "vcs"
	// SourceOtherHost: a registry or a URL on a host that is not known to
	// serve the public packages. It can be a proxy of the public registry.
	SourceOtherHost SourceKind = "other_host"
	// SourceLocal: a file or directory on the machine.
	SourceLocal SourceKind = "local"
	// SourceUnreadable: a source that cannot be read with certainty.
	SourceUnreadable SourceKind = "unreadable"
)

// Source is where one record obtains a package from.
type Source struct {
	Kind SourceKind
	// Shown is the source without credentials, query and fragment; empty
	// for [SourcePublic].
	Shown string
}

// separateRegistries are public but hold other packages than the main
// registry, so they are no mirrors of it.
var separateRegistries = map[domain.Ecosystem][]registryurl.URL{
	domain.EcosystemPyPI: {{Host: "test.pypi.org"}, {Host: "test-files.pythonhosted.org"}},
}

// SourceOf returns where the record o of package p obtains it from. Only
// lockfiles and Python requirements files record that per package.
func SourceOf(p *domain.Package, o *domain.Origin) Source {
	s := sourceOfRecord(p, o)
	if s.Kind != SourcePublic && s.Shown == "" {
		s.Shown = "..." // Nothing is left without the query and fragment.
	}
	return s
}

func sourceOfRecord(p *domain.Package, o *domain.Origin) Source {
	e := p.Ecosystem
	switch f := formatOf(e, o.Location.Path); f {
	case formatNone:
		return Source{}
	case formatCargo:
		for _, prefix := range []string{"registry+", "sparse+"} {
			if raw, ok := strings.CutPrefix(o.Resolved, prefix); ok {
				return registrySource(e, raw)
			}
		}
		return sourceOf(e, classify(o.Resolved, "", o.VCS))
	case formatPython, formatPipfile, formatRequirements:
		return pythonSource(e, o)
	default:
		name := ""
		if f == formatYarn1 && strings.HasPrefix(o.Resolved, p.Name+"@") {
			name = p.Name // a Yarn 2 locator
		}
		return sourceOf(e, classify(o.Resolved, name, o.VCS))
	}
}

func pythonSource(e domain.Ecosystem, o *domain.Origin) Source {
	if o.Resolved != "" {
		return sourceOf(e, classify(o.Resolved, "", o.VCS))
	}
	// A private index can pass on the files of the public one. When every
	// file is a public one, so is the package.
	var other *Source
	files := 0
	for _, a := range o.Artifacts {
		if a.URL == "" {
			continue
		}
		files++
		if s := sourceOf(e, classify(a.URL, "", false)); s.Kind != SourcePublic && other == nil {
			other = &s
		}
	}
	reg := cmp.Or(o.Registry, o.Index)
	switch {
	case files > 0 && files == len(o.Artifacts) && other == nil:
		return Source{}
	case reg != "":
		if s := registrySource(e, reg); s.Kind != SourcePublic {
			return s
		}
	}
	if other != nil {
		return *other
	}
	return Source{}
}

// registrySource judges the registry URL a file names.
func registrySource(e domain.Ecosystem, raw string) Source {
	raw = envUserRe.ReplaceAllString(raw, "$1")
	switch {
	case strings.Contains(raw, "$"):
		return Source{Kind: SourceUnreadable, Shown: show(raw)}
	case localRe.MatchString(raw) || !strings.Contains(raw, ":") && !strings.HasPrefix(raw, "//"):
		return Source{Kind: SourceLocal, Shown: show(raw)}
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		return Source{Kind: SourceUnreadable, Shown: show(raw)}
	}
	return hostSource(e, u)
}

func hostSource(e domain.Ecosystem, u registryurl.URL) Source {
	if within(u, publicRegistries[e]) && !within(u, separateRegistries[e]) {
		return Source{}
	}
	return Source{Kind: SourceOtherHost, Shown: u.String()}
}

func sourceOf(e domain.Ecosystem, s source) Source {
	switch s.kind {
	case sourceNone, sourceImplied:
		return Source{}
	case sourceURL:
		return hostSource(e, s.url)
	case sourceGit:
		return Source{Kind: SourceVCS, Shown: s.shown}
	case sourceLocal:
		return Source{Kind: SourceLocal, Shown: s.shown}
	}
	return Source{Kind: SourceUnreadable, Shown: s.shown}
}
