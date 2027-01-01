// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"time"
)

// EvidenceKind names the conclusion an [Evidence] item supports. Reporters
// use the kind to render a localized explanation from the item's facts.
type EvidenceKind string

// Evidence kinds. Together they form the chain that explains why a finding
// exists.
const (
	// EvidencePackageIdentity: the package identity matches the advisory's
	// ecosystem and name. Facts: "ecosystem", "name", "purl".
	EvidencePackageIdentity EvidenceKind = "package_identity"
	// EvidenceVersionInRange: the installed version lies in an affected
	// range. Facts: "installed", "range", "range_type".
	EvidenceVersionInRange EvidenceKind = "version_in_range"
	// EvidenceAdvisorySource: which source published the advisory and when
	// it was fetched. Facts: "source", "advisory".
	EvidenceAdvisorySource EvidenceKind = "advisory_source"
	// EvidenceVersionOrigin: where the installed version comes from and how
	// certain it is. Facts: "certainty" ("exact" or "inferred") and, as far
	// as they apply, "source_kind" and "source" (the package does not come
	// from the public registry) or "mirror" (the declared mirror it comes
	// from).
	EvidenceVersionOrigin EvidenceKind = "version_origin"
	// EvidenceDependencyPath: how the package enters the project. Facts:
	// "path" (keys joined by " > "), "depth".
	EvidenceDependencyPath EvidenceKind = "dependency_path"
	// EvidenceReachability: the outcome of reachability analysis. Facts:
	// "state", "analyzer".
	EvidenceReachability EvidenceKind = "reachability"
	// EvidenceExploitation: exploitation signals such as KEV, EPSS or a
	// public exploit. Facts depend on the signal, for example "kev_added".
	EvidenceExploitation EvidenceKind = "exploitation"
	// EvidenceSeverity: a severity score of one advisory record. Facts:
	// "advisory", "type", "vector", "score" (absent when it cannot be
	// computed), "rating", "computed" ("true" when antguard computed the
	// score from the vector), "error" (why no score is available). With the
	// type [SeverityTypePublisher] the record has no vector, and the facts
	// are "advisory", "type", "published" (the word used by the publisher)
	// and "rating".
	EvidenceSeverity EvidenceKind = "severity"
	// EvidenceReleaseAge: when the version was published and how that
	// compares with the release cooldown. Facts: "published",
	// "minimum_release_age", "index_from", "index_to".
	EvidenceReleaseAge EvidenceKind = "release_age"
	// EvidenceLockfileSource: what a lockfile records about the source or
	// the integrity of a package, and why that is reported. Facts:
	// "issue" (stable reason identifier) and, as far as they apply,
	// "source" (credentials, query and fragment removed), "host",
	// "expected", "integrity", "commit", "allowed", "installed_as" and
	// "declared_in" (a package under the name of another one), "package".
	// The first item about a file without hashes has the counts "packages",
	// "entries", "entries_examined" and "entries_hash_not_usable".
	EvidenceLockfileSource EvidenceKind = "lockfile_source"
	// EvidenceArchiveHash: a file records the hash of a package file that an
	// advisory records for a malicious package with another name. Facts:
	// "advisory", "algorithm", "digest" (hexadecimal), "ecosystem" and "name"
	// of the recorded package, and "file" when the advisory names the file.
	EvidenceArchiveHash EvidenceKind = "archive_hash"
	// EvidenceWorkflow: a setting of a CI workflow and why it is reported.
	// Facts: "issue" and "certainty" (stable identifiers) and, as far as
	// they apply, "reason", "job", "step", "trigger", "context" (the
	// expression that selects or holds the reported value), "uses",
	// "ref_kind".
	EvidenceWorkflow EvidenceKind = "ci_workflow"
)

// SeverityTypePublisher is the "type" of [EvidenceSeverity] for a rating that
// the publisher states in words instead of a CVSS vector. It is not a
// [SeverityType]: there is no score.
const SeverityTypePublisher = "publisher_rating"

// Valid reports whether k is a defined kind.
func (k EvidenceKind) Valid() bool {
	switch k {
	case EvidencePackageIdentity, EvidenceVersionInRange, EvidenceAdvisorySource,
		EvidenceVersionOrigin, EvidenceDependencyPath, EvidenceReachability,
		EvidenceExploitation, EvidenceSeverity, EvidenceReleaseAge,
		EvidenceLockfileSource, EvidenceArchiveHash, EvidenceWorkflow:
		return true
	}
	return false
}

// Evidence is one verifiable item in the evidence chain of a finding. It
// carries data, not prose, so it can be rendered in any language and checked
// by machines.
type Evidence struct {
	// Kind is the conclusion this item supports.
	Kind EvidenceKind
	// Source names who produced the evidence: an intelligence provider (for
	// example "osv"), an ecosystem adapter or an analyzer.
	Source string
	// Location is the file the evidence was read from, if any.
	Location *Location
	// Facts are the machine-readable details, with keys documented per
	// kind. Values are recorded as observed and never invented.
	Facts map[string]string
	// ObservedAt is when the underlying data was obtained, for example the
	// advisory fetch time; zero if not applicable.
	ObservedAt time.Time
}

// Validate checks the kind, source, location and fact keys.
func (e *Evidence) Validate() error {
	var errs []error
	if !e.Kind.Valid() {
		errs = append(errs, fmt.Errorf("unknown evidence kind %q", e.Kind))
	}
	if e.Source == "" {
		errs = append(errs, errors.New("evidence source is missing"))
	}
	if e.Location != nil {
		if err := e.Location.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if _, ok := e.Facts[""]; ok {
		errs = append(errs, errors.New("evidence fact with empty key"))
	}
	return errors.Join(errs...)
}
