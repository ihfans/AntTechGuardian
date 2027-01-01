// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"cmp"
	"slices"
	"strings"
)

// Origin is one record, in one file, of where a package is obtained from
// and how its content is verified. Every field is as recorded by the file;
// an empty field means that the file does not record it.
//
// The URLs are kept raw, because the parts that are normally removed can
// change which host a URL names. They can hold credentials: never print or
// store them without removing user information, query and fragment.
type Origin struct {
	// Location is the file and line of the record.
	Location Location
	// Registry is the registry or index the file names for the package.
	Registry string
	// Index is the registry the entry selects among those the file declares
	// for all packages (see [RegistryRef]), when it names one.
	Index string
	// Resolved is the source of the package, like [Package.Resolved].
	Resolved string
	// VCS reports that Resolved is a version control checkout, for formats
	// that say so apart from the URL.
	VCS bool
	// Integrity is the integrity value, like [Package.Integrity].
	Integrity string
	// Artifacts lists the files of the release, for formats that record
	// every file that may be installed (Python lockfiles).
	Artifacts []Artifact
	// Bundled reports that the package ships inside another package, like
	// [Package.Bundled].
	Bundled bool
	// Conditional reports that the file limits the package to some
	// platforms and therefore may have no integrity value for it, because
	// the package manager never downloaded it.
	Conditional bool
	// VersionComment is the version that a comment next to a commit SHA
	// names, for formats where that is the convention (GitHub Actions:
	// "uses: owner/repo@<sha> # v4.1.1"). It is a claim of whoever wrote
	// the file: nothing verified that the commit is that version.
	VersionComment string
	// Aliases lists the names of other packages under which the file
	// installs this one, if no manifest confirms that the project wants it.
	Aliases []Alias
}

// Alias is a name under which a lockfile installs a package that has another
// name, or a declared alias that it does not follow.
type Alias struct {
	// Name is the name the package is installed under.
	Name string
	// Location is where the lockfile says so.
	Location Location
	// Refuted is set when a declaration asks for another package. Otherwise
	// nothing outside of the lockfile says whether the alias is wanted.
	Refuted bool
	// Declared is that declaration; zero unless Refuted is set.
	Declared Location
}

func compareLocations(a, b Location) int {
	return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line))
}

// CompareAliases orders aliases by name and location. It returns 0 only for
// equal ones.
func CompareAliases(a, b Alias) int {
	return cmp.Or(strings.Compare(a.Name, b.Name), compareLocations(a.Location, b.Location),
		compareLocations(a.Declared, b.Declared), compareBool(a.Refuted, b.Refuted))
}

// Artifact is one file of a release.
type Artifact struct {
	// URL is where the file is downloaded from.
	URL string
	// File is the file name, for formats that record no URL.
	File string
	// Integrity is the hash of the file ("algorithm:hex").
	Integrity string
}

// CompareOrigins orders origins by location and then by content. It
// returns 0 only for equal records.
func CompareOrigins(a, b Origin) int {
	return cmp.Or(
		strings.Compare(a.Location.Path, b.Location.Path),
		cmp.Compare(a.Location.Line, b.Location.Line),
		strings.Compare(a.Registry, b.Registry),
		strings.Compare(a.Index, b.Index),
		strings.Compare(a.Resolved, b.Resolved),
		strings.Compare(a.Integrity, b.Integrity),
		compareBool(a.VCS, b.VCS),
		compareBool(a.Bundled, b.Bundled),
		compareBool(a.Conditional, b.Conditional),
		strings.Compare(a.VersionComment, b.VersionComment),
		slices.CompareFunc(a.Artifacts, b.Artifacts, func(x, y Artifact) int {
			return cmp.Or(strings.Compare(x.URL, y.URL), strings.Compare(x.File, y.File), strings.Compare(x.Integrity, y.Integrity))
		}),
		slices.CompareFunc(a.Aliases, b.Aliases, CompareAliases),
	)
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

func (o Origin) equal(p Origin) bool { return CompareOrigins(o, p) == 0 }

// origins returns a copy of the origins of p, or the record described by
// its own fields when the adapter listed none.
func (p *Package) origins() []Origin {
	if len(p.Origins) > 0 || len(p.Locations) == 0 {
		return slices.Clone(p.Origins)
	}
	return []Origin{{Location: p.Locations[0], Resolved: p.Resolved, Integrity: p.Integrity, Bundled: p.Bundled}}
}

// RegistryKind says how a file refers to a registry.
type RegistryKind string

// Registry kinds.
const (
	// RegistryIndex: a registry or index packages are resolved from.
	RegistryIndex RegistryKind = "index"
	// RegistryExtraIndex: an index that is searched in addition to the
	// main one (pip --extra-index-url). When a file declares no main index,
	// pip also searches its default, https://pypi.org/simple.
	RegistryExtraIndex RegistryKind = "extra_index"
	// RegistryFindLinks: a page or directory of package files.
	RegistryFindLinks RegistryKind = "find_links"
	// RegistryTrustedHost: a "host" or "host:port" that is contacted
	// without verifying its TLS certificate.
	RegistryTrustedHost RegistryKind = "trusted_host"
	// RegistryConfig: a registry named by a configuration file of a package
	// manager (such as .npmrc, .yarnrc.yml or bunfig.toml). It is only
	// reported, and never used to decide where a package comes from. The URL
	// is empty when the file could not be read.
	RegistryConfig RegistryKind = "package_manager_config"
)

// RegistryRef is a registry that a file declares for all of its packages,
// for formats that do not record it per package. Like the URLs of an
// [Origin], its URL is raw and can hold credentials.
type RegistryRef struct {
	// Ecosystem is the ecosystem of the registry.
	Ecosystem Ecosystem
	// Kind says what the file declares.
	Kind RegistryKind
	// URL is the declared value: a URL, a local path (find_links) or a
	// host (trusted_host).
	URL string
	// Location is where the registry is declared.
	Location Location
	// Scope is the npm scope ("@acme") that a [RegistryConfig] applies to;
	// empty when it applies to every package, or when that is not known.
	Scope string
	// Covers is empty for the declaration itself, which applies to the
	// packages of its own file. A copy with Covers set says that the
	// declaration also applies to that file, because one includes the other
	// (pip "-r" and "-c").
	Covers string
}
