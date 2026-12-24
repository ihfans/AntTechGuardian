// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// FindingKind classifies findings.
type FindingKind string

// Finding kinds.
const (
	// FindingVulnerability: a package version is affected by a
	// vulnerability advisory.
	FindingVulnerability FindingKind = "vulnerability"
	// FindingMalicious: a package version is known to be malicious.
	FindingMalicious FindingKind = "malicious"
	// FindingRule: a rule of AntTechGuardian itself (for example a CI
	// hardening check) fired. RuleID names the rule.
	FindingRule FindingKind = "rule"
)

// Valid reports whether k is a defined kind.
func (k FindingKind) Valid() bool {
	switch k {
	case FindingVulnerability, FindingMalicious, FindingRule:
		return true
	}
	return false
}

// FindingID is the stable identifier of a finding, of the form
// "agf1-" followed by 32 lower-case hexadecimal digits. The "1" is the
// version of the identity scheme. See [ComputeFindingID].
type FindingID string

const findingIDPrefix = "agf1-"

// findingIDDomain separates the identity hash from any other SHA-256 use.
const findingIDDomain = "antguard/finding-id/v1"

var findingIDPattern = regexp.MustCompile(`^agf1-[0-9a-f]{32}$`)

// ParseFindingID validates a finding identifier.
func ParseFindingID(s string) (FindingID, error) {
	if !findingIDPattern.MatchString(s) {
		return "", fmt.Errorf("finding id %q is malformed", s)
	}
	return FindingID(s), nil
}

// FindingIdentity is the set of facts that defines which finding is "the
// same" across scans. It deliberately excludes anything that changes without
// the finding changing, such as line numbers, risk, severity, evidence
// wording or scan time.
type FindingIdentity struct {
	// PURL is the canonical Package URL with version, without qualifiers
	// and subpath. Empty only for rule findings that are not about a
	// package.
	PURL string
	// Subject is the canonical advisory ID (see [CanonicalAdvisoryID]) or,
	// for rule findings, the rule ID.
	Subject string
	// Location is the slash-separated path of the manifest, lockfile or
	// other file the finding was derived from.
	Location string
	// Discriminator distinguishes findings that share all other fields,
	// for example the workflow job and step of a CI rule finding. It must
	// itself be stable and never contain line numbers. Usually empty.
	Discriminator string
}

// ComputeFindingID derives the stable identifier of a finding from its
// identity. Every field is length-prefixed before hashing, so distinct
// identities cannot collide by shifting bytes between fields.
func ComputeFindingID(id FindingIdentity) (FindingID, error) {
	if id.Subject == "" {
		return "", errors.New("finding identity needs a subject")
	}
	if id.Location == "" || !fs.ValidPath(id.Location) {
		return "", fmt.Errorf("finding identity location %q must be a slash-separated relative path", id.Location)
	}
	h := sha256.New()
	var buf [binary.MaxVarintLen64]byte
	for _, f := range []string{findingIDDomain, id.PURL, id.Subject, id.Location, id.Discriminator} {
		n := binary.PutUvarint(buf[:], uint64(len(f)))
		h.Write(buf[:n])
		h.Write([]byte(f))
	}
	sum := h.Sum(nil)
	return FindingID(findingIDPrefix + hex.EncodeToString(sum[:16])), nil
}

// Finding is one result of a scan: a package affected by an advisory, a
// malicious package, or a rule violation, together with the evidence and
// assessments that explain it.
type Finding struct {
	// ID is the stable identifier, set by [Finding.AssignID].
	ID FindingID
	// Kind classifies the finding.
	Kind FindingKind
	// Package is the affected package. Required except for rule findings
	// that do not concern a package.
	Package *Package
	// AdvisoryID is the identifier of the matched advisory record. Required
	// for vulnerability and malicious findings.
	AdvisoryID AdvisoryID
	// Aliases are the other identifiers of the advisory.
	Aliases []AdvisoryID
	// RuleID names the AntTechGuardian rule for rule findings, for example
	// "AG-CI-001".
	RuleID string
	// Location is the file the finding was derived from.
	Location Location
	// Discriminator is an optional stable value that separates otherwise
	// identical findings; see [FindingIdentity].
	Discriminator string
	// Paths are dependency paths (package keys from a direct dependency to
	// the package), possibly truncated.
	Paths [][]string
	// FixedVersions lists released versions that fix the finding, as
	// published. It is empty when only a fixing commit is known.
	FixedVersions []string
	// FixCommits lists source code commits that fix the finding. They are
	// not versions that can be installed and do not make a fix available.
	FixCommits []FixCommit
	// Evidence is the ordered evidence chain.
	Evidence []Evidence
	// Confidence is the five-dimension confidence assessment.
	Confidence Confidence
	// Risk is the result of the risk model.
	Risk Risk
}

// Subject returns the identity subject: the canonical identifier of the
// advisory and its aliases, or the rule ID for rule findings.
func (f *Finding) Subject() string {
	if f.Kind == FindingRule {
		return f.RuleID
	}
	return string(CanonicalAdvisoryID(append([]AdvisoryID{f.AdvisoryID}, f.Aliases...)...))
}

// Identity returns the identity facts of the finding.
func (f *Finding) Identity() FindingIdentity {
	id := FindingIdentity{
		Subject:       f.Subject(),
		Location:      f.Location.Path,
		Discriminator: f.Discriminator,
	}
	if f.Package != nil {
		p := f.Package.PURL
		p.Qualifiers = nil
		p.Subpath = ""
		id.PURL = p.ToString()
	}
	return id
}

// AssignID computes the stable identifier from the finding's identity and
// stores it in f.ID.
func (f *Finding) AssignID() error {
	id, err := ComputeFindingID(f.Identity())
	if err != nil {
		return err
	}
	f.ID = id
	return nil
}

// Validate checks the finding for completeness and that its ID matches its
// identity.
func (f *Finding) Validate() error {
	var errs []error
	if !f.Kind.Valid() {
		errs = append(errs, fmt.Errorf("unknown finding kind %q", f.Kind))
	}
	switch f.Kind {
	case FindingVulnerability, FindingMalicious:
		if f.Package == nil {
			errs = append(errs, errors.New("package is missing"))
		}
		if _, err := ParseAdvisoryID(string(f.AdvisoryID)); err != nil {
			errs = append(errs, err)
		}
	case FindingRule:
		if strings.TrimSpace(f.RuleID) == "" {
			errs = append(errs, errors.New("rule id is missing"))
		}
	}
	if f.Package != nil {
		if err := f.Package.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("package: %w", err))
		}
	}
	if err := f.Location.Validate(); err != nil {
		errs = append(errs, err)
	}
	for i := range f.Evidence {
		if err := f.Evidence[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("evidence[%d]: %w", i, err))
		}
	}
	if !f.Confidence.Valid() {
		errs = append(errs, errors.New("invalid confidence level"))
	}
	if err := f.Risk.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		want, err := ComputeFindingID(f.Identity())
		switch {
		case err != nil:
			errs = append(errs, err)
		case f.ID != want:
			errs = append(errs, fmt.Errorf("finding id %q does not match its identity (want %q)", f.ID, want))
		}
	}
	return errors.Join(errs...)
}

// SortFindings orders findings by risk level (most urgent first) and then by
// ID, which gives reports a deterministic order.
func SortFindings(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		if a.Risk.Level != b.Risk.Level {
			return int(b.Risk.Level) - int(a.Risk.Level)
		}
		return strings.Compare(string(a.ID), string(b.ID))
	})
}
