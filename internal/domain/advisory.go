// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Advisory is the canonical, source-independent advisory model. Its shape
// follows the OSV schema (https://ossf.github.io/osv-schema/) so that OSV
// records map onto it without loss, and records from other sources are
// converted into it by their intelligence provider.
type Advisory struct {
	// ID is the identifier assigned by the source that published the record.
	ID AdvisoryID
	// Aliases are identifiers of the same vulnerability in other databases
	// (CVE, GHSA, EUVD, MAL, ...), as published upstream.
	Aliases []AdvisoryID
	// Summary is a one-line description, possibly empty.
	Summary string
	// Details is the full description in the source's markup, possibly
	// empty.
	Details string
	// Affected lists the affected packages and version ranges.
	Affected []Affected
	// Severity lists severity scores, one entry per type and scoring source.
	// An empty list means severity is not available, never "none".
	Severity []Severity
	// PublisherRating is the word with which the GitHub Advisory Database
	// rates the advisory (database_specific.severity), as published, for
	// example "MODERATE". It is not a score and is never turned into one.
	// Empty when the source publishes none.
	PublisherRating string
	// CWEs lists weakness identifiers such as "CWE-79".
	CWEs []string
	// References lists upstream links.
	References []Reference
	// Published is when the source first published the record; zero if
	// unknown.
	Published time.Time
	// Modified is when the source last modified the record.
	Modified time.Time
	// Withdrawn is when the source withdrew the record; zero if the record
	// is active. Withdrawn records are kept as evidence, not deleted.
	Withdrawn time.Time
	// Malware is set when the source classifies the record as a malicious
	// package report by other means than a MAL identifier, for example the
	// advisory type of the GitHub Advisory Database. Use
	// [Advisory.IsMalicious], which considers both.
	Malware bool
	// DataLicense is the SPDX identifier of the license of the record data,
	// for example "CC-BY-4.0". Attribution is required for most sources.
	DataLicense string
	// Provenance records where and when the record was obtained.
	Provenance Provenance
}

// Affected describes one affected package and the versions concerned.
type Affected struct {
	// Ecosystem is the OSV ecosystem string. It may carry a suffix such as
	// "Debian:12" and therefore is not restricted to known ecosystems.
	Ecosystem Ecosystem
	// Name is the package name as used by the ecosystem.
	Name string
	// PURL is the Package URL of the package without a version, if the
	// source provides one.
	PURL string
	// Ranges are affected version ranges.
	Ranges []Range
	// Versions enumerates affected versions explicitly.
	Versions []string
	// LastKnownAffected is the upper bound that the GitHub Advisory Database
	// publishes next to the ranges, as published, for example "< 3.0.0"
	// (database_specific.last_known_affected_version_range). It is not part
	// of the ranges; most entries repeat there what the ranges say.
	LastKnownAffected string
}

// RangeType is the OSV range type that defines how versions are compared.
type RangeType string

// OSV range types.
const (
	RangeSemver    RangeType = "SEMVER"
	RangeEcosystem RangeType = "ECOSYSTEM"
	RangeGit       RangeType = "GIT"
)

// Range is an OSV version range: an ordered list of events.
type Range struct {
	// Type selects the version ordering.
	Type RangeType
	// Repo is the repository URL; required for [RangeGit].
	Repo string
	// Events are the range events in the order given by the source.
	Events []RangeEvent
}

// RangeEvent is one OSV range event. Exactly one field is set. Introduced
// "0" means "all versions before the next event".
type RangeEvent struct {
	Introduced   string
	Fixed        string
	LastAffected string
	Limit        string
}

// Reference is an upstream link with its OSV reference type, for example
// "ADVISORY", "FIX" or "WEB".
type Reference struct {
	Type string
	URL  string
}

// Provenance records the origin of an advisory record.
type Provenance struct {
	// Source names the intelligence provider, for example "osv" or "ghsa".
	Source string
	// URL is where the record was obtained, if applicable.
	URL string
	// FetchedAt is when AntTechGuardian retrieved the record.
	FetchedAt time.Time
	// UpstreamModified is the modification time reported by the source at
	// fetch time; zero if the source does not report one.
	UpstreamModified time.Time
}

// IsWithdrawn reports whether the source has withdrawn the advisory.
func (a *Advisory) IsWithdrawn() bool { return !a.Withdrawn.IsZero() }

// IsMalicious reports whether the advisory describes a malicious package:
// its source says so ([Advisory.Malware]), or it has a MAL identifier (as
// published by OSV).
func (a *Advisory) IsMalicious() bool {
	if a.Malware || a.ID.Kind() == IDKindMAL {
		return true
	}
	return slices.ContainsFunc(a.Aliases, func(id AdvisoryID) bool { return id.Kind() == IDKindMAL })
}

// AllIDs returns the advisory ID and its aliases, deduplicated and sorted in
// canonical preference order.
func (a *Advisory) AllIDs() []AdvisoryID {
	return SortAdvisoryIDs(append([]AdvisoryID{a.ID}, a.Aliases...))
}

// CanonicalID returns the identifier that represents the alias group of this
// advisory, as chosen by [CanonicalAdvisoryID].
func (a *Advisory) CanonicalID() AdvisoryID {
	return CanonicalAdvisoryID(a.AllIDs()...)
}

// Validate checks the advisory against the rules of the canonical model.
func (a *Advisory) Validate() error {
	var errs []error
	if parsed, err := ParseAdvisoryID(string(a.ID)); err != nil {
		errs = append(errs, err)
	} else if parsed != a.ID {
		errs = append(errs, fmt.Errorf("advisory id %q is not normalized", a.ID))
	}
	for _, alias := range a.Aliases {
		if parsed, err := ParseAdvisoryID(string(alias)); err != nil {
			errs = append(errs, fmt.Errorf("alias: %w", err))
		} else if parsed != alias {
			errs = append(errs, fmt.Errorf("alias %q is not normalized", alias))
		}
	}
	if a.Modified.IsZero() {
		errs = append(errs, errors.New("modified time is missing"))
	}
	for i, af := range a.Affected {
		if err := af.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("affected[%d]: %w", i, err))
		}
	}
	for i, s := range a.Severity {
		if err := s.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("severity[%d]: %w", i, err))
		}
	}
	if a.Provenance.Source == "" {
		errs = append(errs, errors.New("provenance source is missing"))
	}
	if a.Provenance.FetchedAt.IsZero() {
		errs = append(errs, errors.New("provenance fetch time is missing"))
	}
	return errors.Join(errs...)
}

// Validate checks an affected entry.
func (af *Affected) Validate() error {
	var errs []error
	if af.Ecosystem == "" {
		errs = append(errs, errors.New("ecosystem is empty"))
	}
	if af.Name == "" {
		errs = append(errs, errors.New("package name is empty"))
	}
	if af.PURL != "" {
		if _, err := ParsePURL(af.PURL); err != nil {
			errs = append(errs, err)
		}
	}
	for i, r := range af.Ranges {
		if err := r.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("range[%d]: %w", i, err))
		}
	}
	if slices.Contains(af.Versions, "") {
		errs = append(errs, errors.New("versions contain an empty value"))
	}
	return errors.Join(errs...)
}

// Validate checks a range: a known type, a repository for GIT ranges, at
// least one introduced event, and exactly one non-empty field per event.
func (r *Range) Validate() error {
	switch r.Type {
	case RangeSemver, RangeEcosystem:
	case RangeGit:
		if r.Repo == "" {
			return errors.New("GIT range requires a repo")
		}
	default:
		return fmt.Errorf("unknown range type %q", r.Type)
	}
	introduced := false
	for i, e := range r.Events {
		n := 0
		for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
			if v != "" {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("event[%d] must set exactly one field", i)
		}
		if e.Introduced != "" {
			introduced = true
		}
	}
	if !introduced {
		return errors.New("range has no introduced event")
	}
	return nil
}

// FixedVersions returns the distinct fixed versions of all ranges in the
// order they first appear. The fixes of GIT ranges are left out: they are
// commits, not released versions that could be installed.
func (af *Affected) FixedVersions() []string {
	var out []string
	for _, r := range af.Ranges {
		if r.Type == RangeGit {
			continue
		}
		for _, e := range r.Events {
			if e.Fixed != "" && !slices.Contains(out, e.Fixed) {
				out = append(out, e.Fixed)
			}
		}
	}
	return out
}

// FixCommit is a source code commit that fixes a vulnerability. It is not a
// released version: a package that contains it may not exist.
type FixCommit struct {
	// Repo is the repository URL, as published.
	Repo string
	// Commit is the commit identifier, as published.
	Commit string
}

// FixCommits returns the distinct fixes of the GIT ranges in the order they
// first appear; see [Affected.FixedVersions] for released versions.
func (af *Affected) FixCommits() []FixCommit {
	var out []FixCommit
	for _, r := range af.Ranges {
		if r.Type != RangeGit {
			continue
		}
		for _, e := range r.Events {
			if c := (FixCommit{Repo: r.Repo, Commit: e.Fixed}); e.Fixed != "" && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// SeverityType is the scoring system of a [Severity] entry, using OSV names.
type SeverityType string

// Severity types.
const (
	SeverityCVSSv2 SeverityType = "CVSS_V2"
	SeverityCVSSv3 SeverityType = "CVSS_V3"
	SeverityCVSSv4 SeverityType = "CVSS_V4"
)

// Severity is a severity score from one source. Several entries may exist for
// the same advisory, for example a CNA score and an NVD score; none of them
// replaces the others.
type Severity struct {
	// Type is the scoring system.
	Type SeverityType
	// Vector is the vector string as published, for example
	// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
	Vector string
	// Score is the base score as published by the source. Nil means the
	// score is not available; it must never be read as 0.
	Score *float64
	// Source names who assigned the score, for example "nvd@nist.gov",
	// "GHSA" or a CNA name.
	Source string
}

// BaseScore returns the published base score and whether it is available.
func (s Severity) BaseScore() (float64, bool) {
	if s.Score == nil {
		return 0, false
	}
	return *s.Score, true
}

// Validate checks the vector prefix for the scoring system, the score range
// and that a source is named.
func (s Severity) Validate() error {
	var errs []error
	switch s.Type {
	case SeverityCVSSv2:
		if s.Vector == "" {
			errs = append(errs, errors.New("CVSS v2 vector is empty"))
		}
	case SeverityCVSSv3:
		if !strings.HasPrefix(s.Vector, "CVSS:3.0/") && !strings.HasPrefix(s.Vector, "CVSS:3.1/") {
			errs = append(errs, fmt.Errorf("CVSS v3 vector %q must start with CVSS:3.0/ or CVSS:3.1/", s.Vector))
		}
	case SeverityCVSSv4:
		if !strings.HasPrefix(s.Vector, "CVSS:4.0/") {
			errs = append(errs, fmt.Errorf("CVSS v4 vector %q must start with CVSS:4.0/", s.Vector))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown severity type %q", s.Type))
	}
	if score, ok := s.BaseScore(); ok && (score < 0 || score > 10 || math.IsNaN(score)) {
		errs = append(errs, fmt.Errorf("score %v is outside 0-10", score))
	}
	if s.Source == "" {
		errs = append(errs, errors.New("severity source is missing"))
	}
	return errors.Join(errs...)
}

// Rating is a qualitative severity rating. The zero value [RatingUnknown]
// means no score is available. Ratings are ordered: a larger value is more
// severe.
type Rating int

// Qualitative ratings as defined by the CVSS specification.
const (
	RatingUnknown Rating = iota
	RatingNone
	RatingLow
	RatingMedium
	RatingHigh
	RatingCritical
)

var ratingNames = []string{"unknown", "none", "low", "medium", "high", "critical"}

// String returns the lower-case rating name.
func (r Rating) String() string { return enumName("Rating", ratingNames, int(r)) }

// MarshalText implements [encoding.TextMarshaler].
func (r Rating) MarshalText() ([]byte, error) { return enumMarshal("rating", ratingNames, int(r)) }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (r *Rating) UnmarshalText(b []byte) error {
	i, err := enumParse("rating", ratingNames, string(b))
	*r = Rating(i)
	return err
}

// RatingFromScore converts a CVSS v3 or v4 base score to its qualitative
// rating (0.0 none, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0
// critical). Scores outside 0-10 yield [RatingUnknown].
func RatingFromScore(score float64) Rating {
	switch {
	case math.IsNaN(score) || score < 0 || score > 10:
		return RatingUnknown
	case score == 0:
		return RatingNone
	case score < 4:
		return RatingLow
	case score < 7:
		return RatingMedium
	case score < 9:
		return RatingHigh
	default:
		return RatingCritical
	}
}
