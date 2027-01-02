// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"time"
)

// ErrNotDependencyFile is returned by [EcosystemAdapter.Parse] for a file
// that only shares its name with dependency files, such as a text about
// system requirements. A file that looks like a dependency file and cannot be
// read must be another error. The scanner accepts this one only for names it
// knows to be shared.
var ErrNotDependencyFile = errors.New("not a dependency file")

// EcosystemAdapter discovers and parses the manifests and lockfiles of one
// ecosystem. Adapters never execute project code or package manager
// commands; they only read files.
type EcosystemAdapter interface {
	// Ecosystem returns the ecosystem the adapter handles.
	Ecosystem() Ecosystem
	// Handles reports whether the adapter can parse the file at path, a
	// slash-separated path relative to the scan root. It must not do IO.
	Handles(path string) bool
	// Parse reads the file at path from fsys and returns the packages and
	// dependency relations found in it. Returned packages carry a Location
	// for path. Parse must honour ctx cancellation.
	Parse(ctx context.Context, fsys fs.FS, path string) (*ParseResult, error)
}

// ParseResult is the output of [EcosystemAdapter.Parse].
type ParseResult struct {
	// Graph holds the packages and dependency edges declared by the file.
	Graph *DependencyGraph
	// Requirements lists the dependencies as declared in a manifest, for
	// formats that declare them one by one (for example pip requirements
	// files). Unresolved requirements are how an adapter reports a
	// dependency whose version is not determined by the scanned files,
	// instead of inventing one. Lockfile adapters usually leave it empty.
	Requirements []Requirement
	// Registries lists the registries the file declares for all of its
	// packages, for formats that do not record a registry per package.
	Registries []RegistryRef
	// Includes lists other files that the file says are dependency files,
	// whatever they are called. The scanner reads those that it has not read
	// already.
	Includes []FileReference
}

// FileReference is a file that another one names as a dependency file.
type FileReference struct {
	// Ecosystem is the ecosystem of the packages in the file.
	Ecosystem Ecosystem
	// Path is the slash-separated path relative to the scan root.
	Path string
	// Name is how the file is named there, for reports, without credentials.
	Name string
	// Location is where the file is named.
	Location Location
	// Constraint is set for a file that only limits the versions of what other
	// files install.
	Constraint bool
	// Constraints are the paths of such files that apply to this one where it
	// is named.
	Constraints []string
}

// VersionComparator orders versions of one ecosystem according to that
// ecosystem's rules (semver, PEP 440, Go module versions, ...).
type VersionComparator interface {
	// Ecosystem returns the ecosystem whose version rules are implemented.
	Ecosystem() Ecosystem
	// Compare returns a negative number if a < b, zero if a == b and a
	// positive number if a > b. It returns an error if either version is
	// invalid in the ecosystem; it never guesses.
	Compare(a, b string) (int, error)
}

// FetchRequest narrows what an [IntelProvider] fetches.
type FetchRequest struct {
	// Since asks for records modified after this time; zero means all.
	Since time.Time
	// Ecosystems restricts the fetch; empty means all ecosystems.
	Ecosystems []Ecosystem
}

// IntelProvider retrieves advisories from one vulnerability intelligence
// source and converts them to the canonical [Advisory] model, preserving
// provenance and data license.
type IntelProvider interface {
	// Name returns the stable provider name recorded in provenance, for
	// example "osv".
	Name() string
	// Fetch streams advisories to yield. It stops and returns yield's error
	// if yield fails, and returns ctx.Err() when cancelled. Withdrawn
	// records are delivered too, with Withdrawn set.
	Fetch(ctx context.Context, req FetchRequest, yield func(*Advisory) error) error
}

// Matcher matches the packages of a dependency graph against vulnerability
// intelligence.
type Matcher interface {
	// Match returns the findings for g, each with an assigned ID, its
	// evidence chain and confidence. It must not use the network for each
	// package when a local database is available.
	Match(ctx context.Context, g *DependencyGraph) ([]Finding, error)
}

// Reporter renders a [ScanResult] in one output format.
type Reporter interface {
	// Format returns the format name, for example "json" or "sarif".
	Format() string
	// Report writes r to w.
	Report(ctx context.Context, w io.Writer, r *ScanResult) error
}

// PolicyEvaluator evaluates policy rules against a scan result.
type PolicyEvaluator interface {
	// Evaluate returns the policy decisions for r. An invalid policy is an
	// error, which callers report as [ReasonPolicyInvalid].
	Evaluate(ctx context.Context, r *ScanResult) (*PolicyResult, error)
}
