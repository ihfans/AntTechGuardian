// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// RequirementKind says where a declared dependency is installed from.
type RequirementKind string

// Requirement kinds.
const (
	// RequirementRegistry: the dependency is resolved from a package
	// registry by name and version constraint.
	RequirementRegistry RequirementKind = "registry"
	// RequirementVCS: the dependency is installed from a version control
	// repository (for example git+https://...).
	RequirementVCS RequirementKind = "vcs"
	// RequirementURL: the dependency is installed from a direct archive URL.
	RequirementURL RequirementKind = "url"
	// RequirementPath: the dependency is installed from a local file or
	// directory.
	RequirementPath RequirementKind = "path"
)

// Valid reports whether k is one of the defined kinds.
func (k RequirementKind) Valid() bool {
	switch k {
	case RequirementRegistry, RequirementVCS, RequirementURL, RequirementPath:
		return true
	}
	return false
}

// Requirement is one dependency as declared in a manifest (for example a
// line of a pip requirements file), before or without resolution.
//
// A requirement is resolved when it determines exactly one package version;
// Package then holds the key of that package in the parse result's graph.
// An unresolved requirement (a version range, no version at all, or a
// source that is not a registry) carries no package: its installed version
// is not known from the scanned files, so anything derived from it has low
// confidence. Adapters never invent a version for it.
type Requirement struct {
	// Ecosystem is the ecosystem of the dependency.
	Ecosystem Ecosystem
	// Name is the declared package name, or empty when the declaration
	// does not state one (for example a bare local path).
	Name string
	// Specifier is the version constraint as declared, empty for none.
	Specifier string
	// Extras lists the optional features requested, as declared.
	Extras []string
	// Marker is the environment marker as declared. It is kept as
	// metadata and never evaluated.
	Marker string
	// Hashes lists the declared artifact hashes ("algorithm:hex").
	Hashes []string
	// Kind says where the dependency comes from.
	Kind RequirementKind
	// Source is the URL or path of a non-registry dependency, with any
	// credentials removed.
	Source string
	// Registries lists every registry that the package manager may ask for
	// a [RequirementRegistry], when the manifest says so. The values come
	// from [RegistryURL]; an empty one stands for a registry that is not
	// known. The list is empty when the manifest says nothing. Formats that
	// declare registries for the whole file have a [RegistryRef] instead.
	Registries []string
	// Editable is set for dependencies installed in editable mode.
	Editable bool
	// Scope is the declared usage context.
	Scope Scope
	// Location is where the requirement is declared.
	Location Location
	// Package is the key of the package the requirement resolves to, or
	// empty when it is unresolved.
	Package string
}

// Resolved reports whether the requirement determines exactly one package
// version.
func (r *Requirement) Resolved() bool { return r.Package != "" }

// Origin returns the declared source and hashes.
func (r *Requirement) Origin() Origin {
	return Origin{Location: r.Location, Resolved: r.Source, VCS: r.Kind == RequirementVCS, Integrity: strings.Join(r.Hashes, " ")}
}

// AsPackage describes an unresolved requirement as a package, for a statement
// about the file it names. The version is the declared source or constraint,
// as for other packages without a known version.
func (r *Requirement) AsPackage() (*Package, error) {
	typ, ok := r.Ecosystem.PURLType()
	if !ok {
		return nil, fmt.Errorf("ecosystem %q has no package URL type", r.Ecosystem)
	}
	p := &Package{
		Ecosystem: r.Ecosystem, Name: cmp.Or(r.Name, r.Source), Version: cmp.Or(r.Source, r.Specifier, "*"),
		Scope: r.Scope, Locations: []Location{r.Location}, Unresolved: true,
		Origins: []Origin{r.Origin()},
	}
	p.PURL = packageurl.PackageURL{Type: typ, Name: p.Name, Version: p.Version}
	if i := strings.LastIndexByte(r.Name, '/'); i > 0 {
		p.PURL.Namespace, p.PURL.Name = r.Name[:i], r.Name[i+1:] // "@scope/name"
	}
	if err := p.PURL.Normalize(); err != nil {
		return nil, err
	}
	p.Version = p.PURL.Version
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Validate checks the requirement for internal consistency.
func (r *Requirement) Validate() error {
	var errs []error
	if !r.Ecosystem.Known() {
		errs = append(errs, fmt.Errorf("unknown ecosystem %q", r.Ecosystem))
	}
	if r.Name == "" && r.Source == "" {
		errs = append(errs, errors.New("requirement needs a name or a source"))
	}
	if !r.Kind.Valid() {
		errs = append(errs, fmt.Errorf("invalid requirement kind %q", r.Kind))
	}
	if r.Kind == RequirementRegistry && r.Name == "" {
		errs = append(errs, errors.New("registry requirement without a name"))
	}
	if !r.Scope.Valid() {
		errs = append(errs, fmt.Errorf("invalid scope %q", r.Scope))
	}
	if err := r.Location.Validate(); err != nil {
		errs = append(errs, err)
	}
	if strings.Contains(r.Source, "@") && strings.Contains(r.Source, "://") {
		// Credentials must have been stripped: user info appears between
		// "://" and the first "@" before the host's path.
		rest := r.Source[strings.Index(r.Source, "://")+3:]
		if at := strings.IndexByte(rest, '@'); at >= 0 && !strings.ContainsAny(rest[:at], "/?#") {
			errs = append(errs, errors.New("requirement source must not contain credentials"))
		}
	}
	if slices.ContainsFunc(r.Registries, func(u string) bool { return RegistryURL(u) != u }) {
		errs = append(errs, errors.New("requirement registry is not in the form without credentials"))
	}
	return errors.Join(errs...)
}

// Values of [RegistryURL] that are not the URL of a server.
const (
	registryVariable = "$"
	registryLocal    = "file:///"
)

var (
	urlVariableUserRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/\\\\?#@]*\$[^/\\\\?#@]*@`)
	localRegistryRe   = regexp.MustCompile(`^(?:file:|\.{0,2}/[^/]|\.{1,2}$)`)
	longRunRe         = regexp.MustCompile(`[A-Za-z0-9]{16,}`)
	plainWordRe       = regexp.MustCompile(`^(?:[a-z]+|[A-Z]+)$`)
)

// RegistryURL returns what may be kept of the registry URL of a manifest:
// scheme, host, port and path. User information, query and fragment are
// dropped, and a part of the path that looks like a token is replaced, since
// some registries take one there. It returns "$" for a URL that depends on a
// variable, "file:///" for a local directory, and nothing for a value that
// cannot be read with certainty.
func RegistryURL(raw string) string {
	raw = urlVariableUserRe.ReplaceAllString(raw, "$1")
	switch {
	case strings.Contains(raw, "$"):
		return registryVariable
	case localRegistryRe.MatchString(raw):
		return registryLocal
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		return ""
	}
	segments := strings.Split(u.Path, "/")
	for i, s := range segments {
		if dec, err := url.PathUnescape(s); err != nil || slices.ContainsFunc(longRunRe.FindAllString(dec, -1), func(run string) bool { return !plainWordRe.MatchString(run) }) {
			segments[i] = "redacted"
		}
	}
	u.Path = strings.Join(segments, "/")
	out := u.String()
	// Unusual characters can read differently the second time.
	if again, err := registryurl.Parse(out); err != nil || again.String() != out || strings.Contains(out, "$") {
		return ""
	}
	return out
}

// MergeRegistries joins the registries of two equal declarations of one
// package. When only one of them says something, the other one adds a registry
// that is not known. The result does not depend on the order.
func MergeRegistries(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	var out []string
	for _, l := range [][]string{a, b} {
		if len(l) == 0 {
			l = []string{""}
		}
		out = append(out, l...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
