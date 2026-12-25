// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// SourceKind says where a file obtains a package from, seen from the public
// registry of the ecosystem. Values are stable identifiers.
type SourceKind string

// Source kinds.
const (
	// SourcePublic: the public registry, a well-known or declared mirror of
	// it, or a file that records no source, which package managers take to
	// mean the public registry.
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
	// Mirror is the declared mirror (see [Mirrors]) that makes the source
	// public; empty when it is public without a declaration.
	Mirror string
}

// Mirrors holds the registries that the configuration declares as mirrors of
// the public one, by ecosystem. The declaration says that they serve the same
// packages. It says nothing about whether a project may use them: that is
// [Input.Allowed].
type Mirrors map[domain.Ecosystem][]registryurl.URL

// find returns the declared mirror that u lies below.
func (m Mirrors) find(e domain.Ecosystem, u registryurl.URL) (registryurl.URL, bool) {
	if i := slices.IndexFunc(m[e], u.Within); i >= 0 {
		return m[e][i], true
	}
	return registryurl.URL{}, false
}

// CheckMirror reports why u cannot be a mirror of the public registry of e.
func CheckMirror(e domain.Ecosystem, u registryurl.URL) error {
	for _, s := range separateRegistries[e] {
		if u.Within(s) || s.Within(u) {
			return errors.New("holds other packages than the public registry, so it is not a mirror of it")
		}
	}
	for _, p := range publicRegistries[e] {
		if p.Within(u) && !u.Within(p) {
			return fmt.Errorf("covers more than the public registry at %s%s; name the path of the mirror", p.Host, p.Path)
		}
	}
	return nil
}

// Sources judges where packages come from. The nil value knows no declared
// mirror and no registry that a file declares for all of its packages.
type Sources struct {
	mirrors Mirrors
	refs    map[string][]domain.RegistryRef
}

// NewSources returns the judge for one scan. mirrors must come from the
// configuration of antguard, never from a file that a package manager reads.
// refs are the registries that the scanned files declare.
func NewSources(mirrors Mirrors, refs []domain.RegistryRef) *Sources {
	return &Sources{mirrors: mirrors, refs: indexesByFile(refs)}
}

// indexesByFile groups the declared indexes by the files they apply to; see
// [fileKey].
func indexesByFile(refs []domain.RegistryRef) map[string][]domain.RegistryRef {
	out := map[string][]domain.RegistryRef{}
	for _, r := range refs {
		if r.Kind == domain.RegistryIndex || r.Kind == domain.RegistryExtraIndex {
			key := fileKey(r.Ecosystem, cmp.Or(r.Covers, r.Location.Path))
			out[key] = append(out[key], r)
		}
	}
	return out
}

// separateRegistries are public but hold other packages than the main
// registry, so they are no mirrors of it.
var separateRegistries = map[domain.Ecosystem][]registryurl.URL{
	domain.EcosystemPyPI: {{Host: "test.pypi.org"}, {Host: "test-files.pythonhosted.org"}},
}

// Of returns where the record o of package p obtains it from. Lockfiles and
// Python requirements files record that, per package or for the whole file.
func (j *Sources) Of(p *domain.Package, o *domain.Origin) Source {
	if j == nil {
		j = &Sources{}
	}
	s := j.record(p, o)
	if s.Kind != SourcePublic && s.Shown == "" {
		s.Shown = "..." // Nothing is left without the query and fragment.
	}
	return s
}

func (j *Sources) record(p *domain.Package, o *domain.Origin) Source {
	e := p.Ecosystem
	switch f := formatOf(e, o.Location.Path); f {
	case formatNone:
		return Source{}
	case formatCargo:
		for _, prefix := range []string{"registry+", "sparse+"} {
			if raw, ok := strings.CutPrefix(o.Resolved, prefix); ok {
				return j.registry(e, raw)
			}
		}
		return j.source(e, classify(o.Resolved, "", o.VCS))
	case formatPython, formatPipfile, formatRequirements:
		return j.python(e, o)
	default:
		name := ""
		if f == formatYarn1 && strings.HasPrefix(o.Resolved, p.Name+"@") {
			name = p.Name // a Yarn 2 locator
		}
		return j.source(e, classify(o.Resolved, name, o.VCS))
	}
}

func (j *Sources) python(e domain.Ecosystem, o *domain.Origin) Source {
	if o.Resolved != "" {
		return j.source(e, classify(o.Resolved, "", o.VCS))
	}
	// A private index can pass on the files of the public one. When every
	// file is a public one, so is the package.
	var other *Source
	var mirror Source
	files := 0
	for _, a := range o.Artifacts {
		if a.URL == "" {
			continue
		}
		files++
		s := j.source(e, classify(a.URL, "", false))
		switch {
		case s.Kind != SourcePublic && other == nil:
			other = &s
		case s.Mirror != "":
			mirror = s
		}
	}
	reg := cmp.Or(o.Registry, o.Index)
	switch {
	case files > 0 && files == len(o.Artifacts) && other == nil:
		return mirror
	case reg != "":
		s := j.registry(e, reg)
		if s.Kind != SourcePublic || other == nil {
			return s
		}
	}
	switch {
	case other != nil:
		return *other
	case files > 0:
		return mirror
	}
	return j.declared(e, o.Location.Path)
}

// declared judges a package by the indexes that its file declares for all
// packages. One public index among them is enough: the package manager asks
// it too, and it has the version that advisories are about. Without a main
// index pip also asks its default, which is public.
func (j *Sources) declared(e domain.Ecosystem, file string) Source {
	var mirror, foreign Source
	mainIndex, public := false, false
	for _, r := range j.refs[fileKey(e, file)] {
		mainIndex = mainIndex || r.Kind == domain.RegistryIndex
		s := j.registry(e, r.URL)
		switch {
		case s.Kind != SourcePublic:
			if foreign.Kind == SourcePublic || foreign.Kind == SourceLocal {
				foreign = s // A registry says more than a directory.
			}
		case s.Mirror != "":
			mirror = s
		default:
			public = true
		}
	}
	switch {
	case public || !mainIndex:
		return Source{}
	case mirror.Mirror != "":
		return mirror
	}
	return foreign
}

// registry judges the registry URL a file names.
func (j *Sources) registry(e domain.Ecosystem, raw string) Source {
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
	return j.host(e, u)
}

func (j *Sources) host(e domain.Ecosystem, u registryurl.URL) Source {
	// Without encryption anybody on the way can answer for the mirror.
	if m, ok := j.mirrors.find(e, u); ok && u.Scheme == "https" {
		return Source{Mirror: m.String()}
	}
	if within(u, publicRegistries[e]) && !within(u, separateRegistries[e]) {
		return Source{}
	}
	return Source{Kind: SourceOtherHost, Shown: u.String()}
}

func (j *Sources) source(e domain.Ecosystem, s source) Source {
	switch s.kind {
	case sourceNone, sourceImplied:
		return Source{}
	case sourceURL:
		return j.host(e, s.url)
	case sourceGit:
		return Source{Kind: SourceVCS, Shown: s.shown}
	case sourceLocal:
		return Source{Kind: SourceLocal, Shown: s.shown}
	}
	return Source{Kind: SourceUnreadable, Shown: s.shown}
}
