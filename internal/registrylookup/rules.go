// SPDX-License-Identifier: AGPL-3.0-or-later

package registrylookup

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

// publicHosts are the hosts of the registry that is asked, and of nobody
// else. A public mirror that somebody else runs is not among them: whoever
// uses it may have a reason not to talk to the registry.
var publicHosts = map[domain.Ecosystem][]string{
	domain.EcosystemNPM:  {"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"},
	domain.EcosystemPyPI: {"pypi.org", "files.pythonhosted.org"},
}

// Input is what decides whether a name may be sent.
type Input struct {
	// Packages are all packages of the scan.
	Packages []*domain.Package
	// Sources judges where they come from.
	Sources *lockintegrity.Sources
	// Internal are the declared internal packages.
	Internal []pkgpattern.Pattern
	// Declared are the registries that the configuration of antguard allows,
	// by ecosystem. When all of an ecosystem are the public registry, that
	// is taken as a statement about packages whose file names no registry.
	Declared map[domain.Ecosystem][]registryurl.URL
	// Configured are the registries that the scanned files name.
	Configured []domain.RegistryRef
}

// Rules says which package names may be sent to the public registry of their
// ecosystem. Names that are not in the scan may not.
type Rules struct {
	verdicts map[nameKey]releaseindex.Reason
}

type nameKey struct {
	eco  domain.Ecosystem
	name string // see pkgpattern.Normalize
}

func keyOf(eco domain.Ecosystem, name string) nameKey {
	return nameKey{eco, pkgpattern.Normalize(eco, name)}
}

// NewRules judges every name of the scan. One reason against a name is
// enough, whatever other versions or files say about it: a name that is
// private in one place must not be sent because of another.
func NewRules(in Input) *Rules {
	r := &Rules{verdicts: map[nameKey]releaseindex.Reason{}}
	for _, p := range in.Packages {
		if publicHosts[p.Ecosystem] == nil {
			continue
		}
		k := keyOf(p.Ecosystem, p.Name)
		old, seen := r.verdicts[k]
		if v := in.judge(p); !seen || rank(v) > rank(old) {
			r.verdicts[k] = v
		}
	}
	return r
}

// rank orders the verdicts of one name: the most definite one is reported.
func rank(v releaseindex.Reason) int {
	return slices.Index([]releaseindex.Reason{
		"", releaseindex.RegistryNotRecorded, releaseindex.OtherRegistry, releaseindex.InternalPackage,
	}, v)
}

// Refusal returns why a name must not be sent, or "" when it may be.
func (r *Rules) Refusal(eco domain.Ecosystem, name string) releaseindex.Reason {
	v, ok := r.verdicts[keyOf(eco, name)]
	if !ok {
		return releaseindex.RegistryNotRecorded
	}
	return v
}

func (in *Input) judge(p *domain.Package) releaseindex.Reason {
	if slices.ContainsFunc(in.Internal, func(pat pkgpattern.Pattern) bool {
		return pat.Ecosystem() == p.Ecosystem && pat.Match(p.Name)
	}) {
		return releaseindex.InternalPackage
	}
	if in.configuredElsewhere(p) {
		return releaseindex.OtherRegistry
	}
	names := namesRegistry
	if p.Ecosystem == domain.EcosystemPyPI {
		names = namesIndex
	}
	recorded := len(p.Origins) > 0
	for i := range p.Origins {
		o := &p.Origins[i]
		s := in.Sources.Of(p, o)
		if s.Kind != lockintegrity.SourcePublic || s.Mirror != "" {
			return releaseindex.OtherRegistry
		}
		switch public, named := names(p, o); {
		case !named:
			recorded = false
		case !public:
			return releaseindex.OtherRegistry
		}
	}
	if !recorded && in.searchesElsewhere(p.Ecosystem) {
		return releaseindex.OtherRegistry
	}
	if !recorded && !in.declaredPublic(p.Ecosystem) {
		return releaseindex.RegistryNotRecorded
	}
	return ""
}

// namesRegistry tells whether a record has the URL of the package, and
// whether that is a file of this very package in the public registry.
func namesRegistry(p *domain.Package, o *domain.Origin) (public, named bool) {
	if o.Resolved == "" || strings.HasPrefix(o.Resolved, p.Name+"@") {
		return false, false // The latter is a locator of Yarn 2.
	}
	u, err := registryurl.Parse(o.Resolved)
	if err != nil {
		return false, true
	}
	file, err := url.PathUnescape(u.Path)
	return err == nil && isPublic(p.Ecosystem, u) && strings.HasPrefix(file, "/"+p.Name+"/"), true
}

// namesIndex is namesRegistry for Python lockfiles, which name an index, the
// URL of every file, or both. All of them must be public.
func namesIndex(p *domain.Package, o *domain.Origin) (public, named bool) {
	urls := []string{o.Resolved, o.Registry, o.Index}
	named = o.Resolved != "" || o.Registry != "" || o.Index != ""
	files := len(o.Artifacts) > 0
	for _, a := range o.Artifacts {
		urls = append(urls, a.URL)
		files = files && a.URL != ""
		if !isFileOf(p.Name, fileName(a)) {
			return false, true
		}
	}
	for _, raw := range urls {
		if raw == "" {
			continue
		}
		u, err := registryurl.Parse(raw)
		if err != nil || !isPublic(p.Ecosystem, u) {
			return false, true
		}
	}
	return true, named || files
}

// fileName returns the name of a Python distribution file.
func fileName(a domain.Artifact) string {
	if a.URL == "" {
		return a.File
	}
	u, err := registryurl.Parse(a.URL)
	if err != nil {
		return ""
	}
	name, err := url.PathUnescape(path.Base(u.Path))
	if err != nil {
		return ""
	}
	return name
}

// isFileOf reports whether a distribution file has the name of project,
// followed by a version.
func isFileOf(project, file string) bool {
	rest, ok := strings.CutPrefix(pkgpattern.Normalize(domain.EcosystemPyPI, file), pkgpattern.Normalize(domain.EcosystemPyPI, project)+"-")
	return ok && rest != "" && rest[0] >= '0' && rest[0] <= '9'
}

// searchesElsewhere reports whether a scanned file names an index that is not
// the public one. A package without a recorded index may be from there.
func (in *Input) searchesElsewhere(eco domain.Ecosystem) bool {
	return slices.ContainsFunc(in.Configured, func(ref domain.RegistryRef) bool {
		if ref.Ecosystem != eco || ref.Kind == domain.RegistryConfig || ref.Kind == domain.RegistryTrustedHost {
			return false
		}
		u, err := registryurl.Parse(ref.URL)
		return err != nil || !isPublic(eco, u)
	})
}

func isPublic(eco domain.Ecosystem, u registryurl.URL) bool {
	return u.Port == "" && slices.Contains(publicHosts[eco], u.Host)
}

// declaredPublic reports whether the configuration of antguard names the
// public registry and nothing else.
func (in *Input) declaredPublic(eco domain.Ecosystem) bool {
	list := in.Declared[eco]
	return len(list) > 0 && !slices.ContainsFunc(list, func(u registryurl.URL) bool { return !isPublic(eco, u) })
}

// configuredElsewhere reports whether a configuration file of a package
// manager names another registry for the scope of p, or for every package.
// It counts for the whole scan and even against a URL in the lockfile: npm
// writes the public host for "the configured registry".
func (in *Input) configuredElsewhere(p *domain.Package) bool {
	for _, ref := range in.Configured {
		if ref.Ecosystem != p.Ecosystem || ref.Kind != domain.RegistryConfig ||
			ref.Scope != "" && !strings.HasPrefix(strings.ToLower(p.Name), strings.ToLower(ref.Scope)+"/") {
			continue
		}
		// What cannot be read could be any registry.
		if u, err := registryurl.Parse(ref.URL); err != nil || !isPublic(p.Ecosystem, u) {
			return true
		}
	}
	return false
}
