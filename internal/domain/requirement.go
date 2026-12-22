// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"strings"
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
	return errors.Join(errs...)
}
