// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/package-url/packageurl-go"
)

// maxPURLLength bounds the size of Package URLs accepted from untrusted input.
const maxPURLLength = 4096

// Scope describes in which context a dependency is used.
type Scope string

// Dependency scopes. The zero value [ScopeUnknown] means the adapter could not
// determine the scope; consumers must treat it like [ScopeProd] so that an
// unknown scope never lowers the importance of a finding.
const (
	ScopeUnknown  Scope = ""
	ScopeProd     Scope = "prod"
	ScopeDev      Scope = "dev"
	ScopeOptional Scope = "optional"
	ScopePeer     Scope = "peer"
)

// Valid reports whether s is one of the defined scopes, including
// [ScopeUnknown].
func (s Scope) Valid() bool {
	switch s {
	case ScopeUnknown, ScopeProd, ScopeDev, ScopeOptional, ScopePeer:
		return true
	}
	return false
}

// scopeRank orders scopes by how much a package in that scope matters when
// the same package is found several times. Higher wins.
func scopeRank(s Scope) int {
	switch s {
	case ScopeDev:
		return 1
	case ScopePeer:
		return 2
	case ScopeOptional:
		return 3
	default: // prod and unknown are both treated as production
		return 4
	}
}

// Relationship says whether a package is declared by the project itself or
// pulled in by another dependency.
type Relationship string

// Relationships. The zero value [RelationshipUnknown] means it was not
// determined.
const (
	RelationshipUnknown    Relationship = ""
	RelationshipDirect     Relationship = "direct"
	RelationshipTransitive Relationship = "transitive"
)

// Valid reports whether r is one of the defined relationships, including
// [RelationshipUnknown].
func (r Relationship) Valid() bool {
	switch r {
	case RelationshipUnknown, RelationshipDirect, RelationshipTransitive:
		return true
	}
	return false
}

// Location points at the file a package or finding was derived from.
type Location struct {
	// Path is the slash-separated path relative to the scan root, in the
	// form accepted by [fs.ValidPath] (for example "web/package-lock.json").
	Path string
	// Line is the 1-based line number, or 0 when unknown. It is
	// informational only and never part of a finding identity.
	Line int
}

// Validate checks that the location has a valid relative path and a
// non-negative line number.
func (l Location) Validate() error {
	if l.Path == "" || l.Path == "." || !fs.ValidPath(l.Path) {
		return fmt.Errorf("location path %q must be a slash-separated path relative to the scan root", l.Path)
	}
	if l.Line < 0 {
		return fmt.Errorf("location %q has negative line %d", l.Path, l.Line)
	}
	return nil
}

// Package is one concrete package version found in a scanned target.
type Package struct {
	// PURL is the normalized Package URL, including the version. Note that
	// PURL normalization lowercases some names (for example Go module paths),
	// so Name carries the exact ecosystem-native spelling.
	PURL packageurl.PackageURL
	// Ecosystem is the OSV ecosystem of the package.
	Ecosystem Ecosystem
	// Name is the ecosystem-native package name, for example "@babel/core",
	// "github.com/BurntSushi/toml" or "org.apache.logging.log4j:log4j-core".
	Name string
	// Version is the installed version exactly as resolved by the ecosystem.
	Version string
	// Scope is the usage context of the package.
	Scope Scope
	// Relationship says whether the package is a direct dependency.
	Relationship Relationship
	// Locations lists the manifests or lockfiles the package was found in.
	Locations []Location
	// License is the declared license as an SPDX expression, or empty when
	// unknown.
	License string
	// Resolved is where the lockfile says the package was obtained from,
	// exactly as recorded: a registry tarball URL, a git locator, a local
	// path or another tarball URL. Empty when the file records none.
	Resolved string
	// Integrity is the integrity value recorded by the lockfile exactly as
	// written (for npm a Subresource Integrity string such as
	// "sha512-..."), or empty when the file records none.
	Integrity string
	// Bundled reports that the package ships inside the tarball of the
	// package that depends on it, so it has no Resolved or Integrity of its
	// own.
	Bundled bool
	// Unresolved reports that Version is not an exact resolved version:
	// for example a range or tag declared by a manifest without a
	// lockfile, or a git or tarball URL a lockfile recorded in place of a
	// version. The package identity is then uncertain and conclusions
	// drawn from it must carry low confidence.
	Unresolved bool
	// Origins lists every distinct record of where the package is obtained
	// from: one lockfile can hold several entries for the same version, and
	// several files can hold the same package. Resolved, Integrity and
	// Bundled above only describe the first one. Adapters may leave it
	// empty; [DependencyGraph.AddPackage] then derives one record from the
	// fields above and the first location.
	Origins []Origin
}

// ParsePURL parses and normalizes a Package URL. Input longer than 4096 bytes
// is rejected.
func ParsePURL(s string) (packageurl.PackageURL, error) {
	if len(s) > maxPURLLength {
		return packageurl.PackageURL{}, fmt.Errorf("purl is longer than %d bytes", maxPURLLength)
	}
	p, err := packageurl.FromString(s)
	if err != nil {
		return packageurl.PackageURL{}, fmt.Errorf("invalid purl: %w", err)
	}
	return p, nil
}

// NewPackage builds a validated package from a Package URL with a version.
// The ecosystem and version are derived from the PURL. name is the
// ecosystem-native package name.
func NewPackage(rawPURL, name string, scope Scope, rel Relationship, locations ...Location) (*Package, error) {
	purl, err := ParsePURL(rawPURL)
	if err != nil {
		return nil, err
	}
	eco, ok := EcosystemForPURLType(purl.Type)
	if !ok {
		return nil, fmt.Errorf("purl type %q does not belong to a known ecosystem", purl.Type)
	}
	p := &Package{
		PURL:         purl,
		Ecosystem:    eco,
		Name:         name,
		Version:      purl.Version,
		Scope:        scope,
		Relationship: rel,
		Locations:    slices.Clone(locations),
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Key returns the canonical PURL string, which uniquely identifies the
// package within a [DependencyGraph].
func (p *Package) Key() string {
	return p.PURL.ToString()
}

// Validate checks the package for internal consistency.
func (p *Package) Validate() error {
	var errs []error
	norm := p.PURL
	if err := norm.Normalize(); err != nil {
		errs = append(errs, fmt.Errorf("invalid purl: %w", err))
	} else if norm.ToString() != p.PURL.ToString() {
		errs = append(errs, fmt.Errorf("purl %q is not normalized (want %q)", p.PURL.ToString(), norm.ToString()))
	}
	if want, ok := p.Ecosystem.PURLType(); !ok {
		errs = append(errs, fmt.Errorf("unknown ecosystem %q", p.Ecosystem))
	} else if p.PURL.Type != want {
		errs = append(errs, fmt.Errorf("purl type %q does not match ecosystem %q", p.PURL.Type, p.Ecosystem))
	}
	if p.Name == "" {
		errs = append(errs, errors.New("package name is empty"))
	}
	if p.Version == "" {
		errs = append(errs, errors.New("package version is empty"))
	} else if p.PURL.Version != p.Version {
		errs = append(errs, fmt.Errorf("purl version %q differs from package version %q", p.PURL.Version, p.Version))
	}
	if !p.Scope.Valid() {
		errs = append(errs, fmt.Errorf("invalid scope %q", p.Scope))
	}
	if !p.Relationship.Valid() {
		errs = append(errs, fmt.Errorf("invalid relationship %q", p.Relationship))
	}
	for _, l := range p.Locations {
		if err := l.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// merge folds the information of other, which must describe the same package
// version, into p. Locations are unioned, a direct relationship wins over a
// transitive one, and the more important scope wins (production first).
func (p *Package) merge(other *Package) {
	for _, l := range other.Locations {
		if !slices.Contains(p.Locations, l) {
			p.Locations = append(p.Locations, l)
		}
	}
	if other.Relationship == RelationshipDirect ||
		(p.Relationship == RelationshipUnknown && other.Relationship != RelationshipUnknown) {
		p.Relationship = other.Relationship
	}
	// An unknown scope counts as production, so it is only replaced by a
	// known production scope, never downgraded to dev.
	if scopeRank(other.Scope) > scopeRank(p.Scope) || (p.Scope == ScopeUnknown && other.Scope == ScopeProd) {
		p.Scope = other.Scope
	}
	if p.License == "" {
		p.License = other.License
	}
	// The first recorded origin wins, like the license; the resolved
	// location and the integrity stay paired.
	if p.Resolved == "" && p.Integrity == "" {
		p.Resolved, p.Integrity = other.Resolved, other.Integrity
	}
	// One copy fetched on its own is enough to make the package not bundled,
	// and one resolved version is enough to make it resolved.
	p.Bundled = p.Bundled && other.Bundled
	p.Unresolved = p.Unresolved && other.Unresolved
	for _, o := range other.origins() {
		if !slices.ContainsFunc(p.Origins, o.equal) {
			p.Origins = append(p.Origins, o)
		}
	}
}
