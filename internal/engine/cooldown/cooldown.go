// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cooldown applies the release cooldown: a package version that
// was published less than a minimum time ago violates rule [RuleID],
// because malicious releases are usually found and removed within days.
//
// Publication times come from the local release index or, for npm when the
// user allows it, from the registry. Whatever they cannot tell is reported
// as [Unknown] with a reason and never counted as having passed.
//
// # Emergency exemption
//
// The cooldown must not hold back the very release that repairs an
// actively exploited or critical vulnerability. A violation becomes a
// warning ([Exempt]) when all of the following are established:
//
//   - the version fixes an advisory that is in the CISA KEV catalog or
//     rated critical (see [matching.Fixes]);
//   - no older release could be used instead: the version named by the
//     advisory as the fix is itself still inside the cooldown. Without
//     this condition every new release of a package that ever had a
//     critical advisory would be exempt;
//   - the advisory data is complete and current, no advisory calls the
//     version malicious, and none is undetermined for it;
//   - the provenance of the version is verified, including the signature. An
//     attestation that a registry merely shows is not enough.
//
// Anything that is not established blocks the exemption.
package cooldown

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// RuleID identifies the cooldown rule in findings and exit reasons.
const RuleID = "AG-REL-001"

// ExemptLabel marks a violation that the emergency exemption turned into a
// warning.
const ExemptLabel = "cooldown-emergency-exempt"

// Status is the outcome for one package version.
type Status string

// Statuses.
const (
	// Violation: published less than the minimum time ago.
	Violation Status = "violation"
	// Exempt: a violation that the emergency exemption covers.
	Exempt Status = "exempt"
	// Older: published before the cooldown period.
	Older Status = "older"
	// Unknown: the age could not be determined; Check.Reason says why.
	Unknown Status = "unknown"
	// NotApplicable: the dependency is not a registry release (git, URL or
	// local path), so it has no publication time.
	NotApplicable Status = "not_applicable"
)

// Reason explains an [Unknown] or [NotApplicable] status. The values of
// [releaseindex.Reason] are used unchanged.
type Reason string

// Reasons added by this package.
const (
	NoIndex        = Reason(releaseindex.NoIndex)
	OutOfScope     = Reason(releaseindex.OutOfScope)
	WindowTooShort = Reason(releaseindex.WindowTooShort)
	NotListed      = Reason(releaseindex.NotListed)

	InternalPackage     = Reason(releaseindex.InternalPackage)
	RegistryNotRecorded = Reason(releaseindex.RegistryNotRecorded)
	NotInRegistry       = Reason(releaseindex.NotInRegistry)
	LookupFailed        = Reason(releaseindex.LookupFailed)
	LookupLimit         = Reason(releaseindex.LookupLimit)

	// IndexOutdated: the version is absent from an index that has not been
	// updated recently enough to know the newest releases.
	IndexOutdated Reason = "index_outdated"
	// UnresolvedVersion: the scanned files do not determine the version.
	UnresolvedVersion Reason = "unresolved_version"
	// OtherRegistry: the package comes from another source than the public
	// registry the index describes.
	OtherRegistry = Reason(releaseindex.OtherRegistry)
	// NotARelease: a git, URL or path dependency.
	NotARelease Reason = "not_a_registry_release"
)

// ProvenanceStatus is the outcome of a provenance check.
type ProvenanceStatus string

// Provenance statuses.
const (
	// ProvenanceUnknown: nothing could be established.
	ProvenanceUnknown ProvenanceStatus = "unknown"
	// ProvenanceVerified: an attestation links the version to its source
	// repository and build, and its signature was verified. Only this status
	// allows the emergency exemption, and no source of antguard returns it
	// yet.
	ProvenanceVerified ProvenanceStatus = "verified"
	// ProvenanceClaimed: the registry shows an attestation that names the
	// files and a source repository, but its signature was not verified. It
	// is information for a person and proves nothing.
	ProvenanceClaimed ProvenanceStatus = "claimed"
	// ProvenanceUnverified: there is no attestation, or it is not valid.
	ProvenanceUnverified ProvenanceStatus = "unverified"
)

// ProvenanceReason explains the statuses [ProvenanceUnknown] and
// [ProvenanceUnverified]. A name that must not be sent to the registry has
// the value of the [releaseindex.Reason].
type ProvenanceReason string

// Provenance reasons.
const (
	// ProvenanceNotAsked: registry lookups are turned off.
	ProvenanceNotAsked ProvenanceReason = "lookup_off"
	// ProvenanceNotSupported: antguard reads no attestations of the ecosystem.
	ProvenanceNotSupported ProvenanceReason = "not_supported"
	// ProvenanceNoHash: the scanned files do not name the files of the
	// version with a hash that an attestation could name.
	ProvenanceNoHash ProvenanceReason = "hash_not_recorded"
	// ProvenanceFailed: the registry gave no usable answer.
	ProvenanceFailed = ProvenanceReason(releaseindex.LookupFailed)
	// ProvenanceLimit: the limit of requests or time was reached.
	ProvenanceLimit = ProvenanceReason(releaseindex.LookupLimit)
	// ProvenanceNone: the registry has no attestation for a file.
	ProvenanceNone ProvenanceReason = "no_attestation"
	// ProvenanceOtherFile: an attestation names another file or hash than
	// the scanned files do.
	ProvenanceOtherFile ProvenanceReason = "other_file"
	// ProvenanceOtherRepository: the parts of the attestations name
	// different source repositories.
	ProvenanceOtherRepository ProvenanceReason = "repository_mismatch"
	// ProvenanceInvalid: an attestation is malformed or names no repository.
	ProvenanceInvalid ProvenanceReason = "invalid_attestation"
)

// Provenance is what is known about the origin of a version.
type Provenance struct {
	Status ProvenanceStatus
	// Reason is set for [ProvenanceUnknown] and [ProvenanceUnverified].
	Reason ProvenanceReason
	// Claim is set for [ProvenanceClaimed].
	Claim *ProvenanceClaim
}

// ProvenanceClaim is what the attestations of a version say. Nothing of it
// is verified.
type ProvenanceClaim struct {
	// Registry is where the attestations are from.
	Registry string
	// Repository is the https URL of the source repository.
	Repository string
	// Workflow and Commit are empty when they are not named.
	Workflow, Commit string
	// Files counts the files whose recorded hash the attestations name.
	Files int
}

// ProvenanceSource looks up the provenance of a package version.
type ProvenanceSource interface {
	Provenance(ctx context.Context, p domain.Package) (Provenance, error)
}

// NoProvenance is the source used when no registry may be asked: it answers
// [ProvenanceUnknown] for every package.
type NoProvenance struct{}

// Provenance implements [ProvenanceSource].
func (NoProvenance) Provenance(context.Context, domain.Package) (Provenance, error) {
	return Provenance{Status: ProvenanceUnknown, Reason: ProvenanceNotAsked}, nil
}

// Blocker is a condition of the emergency exemption that is not met.
type Blocker string

// Blockers.
const (
	BlockerMalicious            Blocker = "malicious"
	BlockerUndetermined         Blocker = "undetermined_advisories"
	BlockerAdvisoryData         Blocker = "advisory_data_incomplete"
	BlockerOlderFix             Blocker = "fix_not_in_cooldown"
	BlockerProvenanceUnknown    Blocker = "provenance_unknown"
	BlockerProvenanceClaimed    Blocker = "provenance_claimed"
	BlockerProvenanceUnverified Blocker = "provenance_unverified"
)

// Exemption is the assessment of the emergency exemption for a version
// that fixes a KEV-listed or critical vulnerability.
type Exemption struct {
	// Fix is the vulnerability the version fixes.
	Fix matching.Fix
	// Blockers lists the unmet conditions; empty when the exemption
	// applies.
	Blockers []Blocker
	// Provenance is the outcome of the provenance check.
	Provenance Provenance
}

// Check is the outcome for one package version or declared dependency.
type Check struct {
	Ecosystem domain.Ecosystem
	Name      string
	Version   string
	// PURL is empty for a dependency without a resolved version.
	PURL     string
	Location domain.Location
	Status   Status
	Reason   Reason
	// Published is set for [Violation] and [Exempt].
	Published time.Time
	// Findings holds one rule finding per file, for [Violation] and
	// [Exempt].
	Findings []domain.Finding
	// Exemption is set when the version fixes an urgent vulnerability.
	Exemption *Exemption
}

// Lookup finds a version in the release index; see [releaseindex.Lookup].
type Lookup func(ctx context.Context, eco domain.Ecosystem, name, version string, since time.Time) (releaseindex.Result, error)

// Options configures [Evaluate].
type Options struct {
	// MinAge is the cooldown. It must be positive.
	MinAge time.Duration
	// Now is the evaluation time.
	Now time.Time
	// Lookup reads the release index; nil means there is none.
	Lookup Lookup
	// FetchedAt maps the name of each release index source to its last
	// successful fetch.
	FetchedAt map[string]time.Time
	// Fixes returns the vulnerabilities a version fixes; nil disables the
	// exemption.
	Fixes func(ctx context.Context, p domain.Package) ([]matching.Fix, error)
	// Match is the result of matching the same packages, nil when matching
	// did not run.
	Match *matching.Result
	// AdvisoriesCurrent is set when the advisory data covers every
	// ecosystem in use and is fresh.
	AdvisoriesCurrent bool
	// Provenance verifies provenance; nil means [NoProvenance].
	Provenance ProvenanceSource
	// Sources judges where packages come from, as for matching; nil knows no
	// declared mirrors.
	Sources *lockintegrity.Sources
}

// Result is the outcome of [Evaluate].
type Result struct {
	// Checks holds one entry per package, in graph order, followed by the
	// unresolved requirements. A package that some files obtain from the
	// public registry and others from elsewhere has one more entry for each
	// of the others.
	Checks []Check
}

// Count returns the number of checks with status s.
func (r *Result) Count(s Status) int {
	n := 0
	for i := range r.Checks {
		if r.Checks[i].Status == s {
			n++
		}
	}
	return n
}

type evaluator struct {
	Options
	since     time.Time
	malicious map[string]bool
	open      map[string]bool
}

// newEvaluator checks the options and fills in the defaults.
func newEvaluator(opts Options) (*evaluator, error) {
	if opts.MinAge <= 0 {
		return nil, errors.New("cooldown: the minimum release age must be positive")
	}
	if opts.Lookup == nil {
		opts.Lookup = func(context.Context, domain.Ecosystem, string, string, time.Time) (releaseindex.Result, error) {
			return releaseindex.Result{Status: releaseindex.Unknown, Reason: releaseindex.NoIndex}, nil
		}
	}
	if opts.Provenance == nil {
		opts.Provenance = NoProvenance{}
	}
	return &evaluator{Options: opts, since: opts.Now.Add(-opts.MinAge), malicious: map[string]bool{}, open: map[string]bool{}}, nil
}

// Evaluate checks the packages of g and the unresolved requirements.
func Evaluate(ctx context.Context, g *graph.Graph, requirements []domain.Requirement, opts Options) (*Result, error) {
	e, err := newEvaluator(opts)
	if err != nil {
		return nil, err
	}
	if opts.Match != nil {
		for i := range opts.Match.Findings {
			if f := &opts.Match.Findings[i]; f.Kind == domain.FindingMalicious {
				e.malicious[f.Package.Key()] = true
			}
		}
		for i := range opts.Match.Undetermined {
			e.open[opts.Match.Undetermined[i].Package.Key()] = true
		}
	}
	res := &Result{}
	for _, n := range g.Nodes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, err := e.check(ctx, n, g)
		if err != nil {
			return nil, fmt.Errorf("release cooldown of %s: %w", n.Key, err)
		}
		res.Checks = append(res.Checks, c)
		res.Checks = append(res.Checks, e.foreignFiles(&n.Package)...)
	}
	for i := range requirements {
		q := &requirements[i]
		if q.Resolved() {
			continue
		}
		c := Check{
			Ecosystem: q.Ecosystem, Name: q.Name, Version: q.Specifier, Location: q.Location,
			Status: Unknown, Reason: UnresolvedVersion,
		}
		if q.Kind != domain.RequirementRegistry {
			c.Status, c.Reason = NotApplicable, NotARelease
			c.Version = q.Source
		}
		res.Checks = append(res.Checks, c)
	}
	return res, nil
}

// foreignFiles returns one check for each file that obtains p from another
// source, when a different file obtains it from the public registry. The age of
// the public release says nothing about those files.
func (e *evaluator) foreignFiles(p *domain.Package) []Check {
	foreign := matching.ForeignSources(e.Sources, p)
	if _, only := foreignOnly(p, foreign); only || p.Unresolved {
		return nil
	}
	var out []Check
	for _, f := range foreign {
		c := Check{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL.ToString(), Location: f.Location}
		c.Status, c.Reason = foreignCheck(p, f.Kind)
		out = append(out, c)
	}
	return out
}

// CheckVersion judges the age of one version of a package that does not have
// to be in the graph, such as the target of an upgrade. p says where the
// package comes from, as for the packages of the graph. The result has no
// findings and never the status [Exempt]: the emergency exemption is only
// assessed for versions that are in use.
func CheckVersion(ctx context.Context, p domain.Package, opts Options) (Check, error) {
	e, err := newEvaluator(opts)
	if err != nil {
		return Check{}, err
	}
	c, _, err := e.classify(ctx, &p)
	if err != nil {
		return Check{}, fmt.Errorf("release cooldown of %s: %w", p.Key(), err)
	}
	return c, nil
}

func (e *evaluator) check(ctx context.Context, n graph.Node, g *graph.Graph) (Check, error) {
	p := n.Package
	c, r, err := e.classify(ctx, &p)
	if err != nil || c.Status != Violation {
		return c, err
	}
	if c.Exemption, err = e.exemption(ctx, p); err != nil {
		return c, err
	}
	if c.Exemption != nil && len(c.Exemption.Blockers) == 0 {
		c.Status = Exempt
	}
	c.Findings, err = e.findings(n, g, r)
	return c, err
}

// classify decides the status of a version, without the exemption.
func (e *evaluator) classify(ctx context.Context, p *domain.Package) (Check, age, error) {
	c := Check{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL.ToString(), Status: Unknown}
	if len(p.Locations) > 0 {
		c.Location = p.Locations[0]
	}
	if kind, ok := foreignOnly(p, matching.ForeignSources(e.Sources, p)); ok {
		c.Status, c.Reason = foreignCheck(p, kind)
	}
	switch {
	case c.Status == NotApplicable:
		return c, age{}, nil
	case p.Unresolved:
		c.Reason = UnresolvedVersion
		return c, age{}, nil
	case c.Reason != "":
		return c, age{}, nil
	case p.Ecosystem == domain.EcosystemPyPI && strings.Contains(p.Version, "+"):
		// PyPI refuses local versions (PEP 440), so this is another index.
		c.Reason = OtherRegistry
		return c, age{}, nil
	case p.Ecosystem == domain.EcosystemGo && (p.Name == osvrange.GoStdlib || p.Name == osvrange.GoToolchain):
		// Go releases are not modules and never in the module index.
		c.Reason = OutOfScope
		return c, age{}, nil
	}
	r, err := e.age(ctx, p.Ecosystem, p.Name, p.Version)
	if err != nil {
		return c, age{}, err
	}
	c.Status, c.Reason = r.status, r.reason
	if c.Status == Violation {
		c.Published = r.published
	}
	return c, r, nil
}

type age struct {
	status    Status
	reason    Reason
	published time.Time
	coverage  *storage.ReleaseCoverage
	// source and observed are set when a registry was asked.
	source   string
	observed time.Time
}

// age compares the publication time of a version with the cooldown.
func (e *evaluator) age(ctx context.Context, eco domain.Ecosystem, name, version string) (age, error) {
	r, err := e.Lookup(ctx, eco, name, version, e.since)
	if err != nil {
		return age{}, err
	}
	a := age{status: Unknown, coverage: r.Coverage, source: r.Source, observed: r.ObservedAt}
	switch r.Status {
	case releaseindex.Published:
		a.published = r.Published
		a.status = Older
		if r.Published.After(e.since) {
			a.status = Violation
		}
	case releaseindex.Older:
		a.status = Older
		if e.outdated(r.Coverage) {
			a.status, a.reason = Unknown, IndexOutdated
		}
	default:
		a.reason = Reason(r.Reason)
	}
	return a, nil
}

// outdated reports whether an index is too old for the absence of a
// version to mean anything. The built-in limit applies even when
// db.max_age relaxes it: relaxing a limit does not tell what was published
// in the meantime. An index that lists every version is never too old for
// this: a listed version without a recent release time is known to be older.
func (e *evaluator) outdated(cov *storage.ReleaseCoverage) bool {
	if cov != nil && cov.Listed {
		return false
	}
	if cov == nil || !cov.To.After(e.since) {
		return true
	}
	fetched, ok := e.FetchedAt[cov.Source]
	if !ok || fetched.IsZero() {
		return true
	}
	d := e.Now.Sub(fetched)
	return d > freshness.DefaultLimit(freshness.FeedReleases) || d < -freshness.ClockSkew
}

// exemption assesses the emergency exemption of a violating version. It
// returns nil when the version fixes no urgent vulnerability.
func (e *evaluator) exemption(ctx context.Context, p domain.Package) (*Exemption, error) {
	if e.Fixes == nil {
		return nil, nil
	}
	fixes, err := e.Fixes(ctx, p)
	if err != nil {
		return nil, err
	}
	var best *matching.Fix
	bestRecent := false
	for i := range fixes {
		f := &fixes[i]
		if f.KEV == nil && f.Rating != domain.RatingCritical {
			continue
		}
		recent, err := e.fixInCooldown(ctx, p, f.FixedIn)
		if err != nil {
			return nil, err
		}
		// Prefer a fix that qualifies, then one that is exploited.
		if best == nil || (recent && !bestRecent) || (recent == bestRecent && f.KEV != nil && best.KEV == nil) {
			best, bestRecent = f, recent
		}
	}
	if best == nil {
		return nil, nil
	}
	x := &Exemption{Fix: *best}
	if !bestRecent {
		x.Blockers = append(x.Blockers, BlockerOlderFix)
	}
	if e.Match == nil || !e.AdvisoriesCurrent {
		x.Blockers = append(x.Blockers, BlockerAdvisoryData)
	}
	if e.malicious[p.Key()] {
		x.Blockers = append(x.Blockers, BlockerMalicious)
	}
	if e.open[p.Key()] {
		x.Blockers = append(x.Blockers, BlockerUndetermined)
	}
	if x.Provenance, err = e.Provenance.Provenance(ctx, p); err != nil {
		return nil, fmt.Errorf("provenance: %w", err)
	}
	switch x.Provenance.Status {
	case ProvenanceVerified:
	case ProvenanceClaimed:
		x.Blockers = append(x.Blockers, BlockerProvenanceClaimed)
	case ProvenanceUnverified:
		x.Blockers = append(x.Blockers, BlockerProvenanceUnverified)
	default:
		x.Provenance.Status = ProvenanceUnknown
		x.Blockers = append(x.Blockers, BlockerProvenanceUnknown)
	}
	return x, nil
}

// fixInCooldown reports whether the fixed version of an advisory is known
// to be inside the cooldown itself.
func (e *evaluator) fixInCooldown(ctx context.Context, p domain.Package, fixed string) (bool, error) {
	candidates := []string{fixed}
	if p.Ecosystem == domain.EcosystemGo {
		// Advisories write Go versions without "v" and "+incompatible".
		v, _ := golang.Canonical(fixed)
		if v == "" {
			return false, nil // not a version, so not known to be recent
		}
		candidates = []string{v}
		if strings.HasSuffix(p.Version, "+incompatible") && !strings.HasSuffix(v, "+incompatible") {
			candidates = append(candidates, v+"+incompatible")
		}
	}
	for _, v := range candidates {
		a, err := e.age(ctx, p.Ecosystem, p.Name, v)
		if err != nil {
			return false, err
		}
		if a.status == Violation {
			return true, nil
		}
	}
	return false, nil
}

// findings builds one rule finding per file that names the package.
func (e *evaluator) findings(n graph.Node, g *graph.Graph, a age) ([]domain.Finding, error) {
	p := n.Package
	facts := map[string]string{
		"published":           a.published.UTC().Format(time.RFC3339),
		"minimum_release_age": e.MinAge.String(),
	}
	source, observed := "release-index", e.FetchedAt["release-index"]
	switch cov := a.coverage; {
	case a.source != "":
		source, observed = a.source, a.observed
	case cov != nil:
		source, observed = cov.Source, e.FetchedAt[cov.Source]
		facts["index_from"] = cov.From.UTC().Format(time.RFC3339)
		facts["index_to"] = cov.To.UTC().Format(time.RFC3339)
	}
	paths := g.Paths(n.Key, matching.MaxPaths)
	var out []domain.Finding
	seen := map[string]bool{}
	for _, f := range matching.ForeignSources(e.Sources, &p) {
		seen[f.Location.Path] = true // See foreignFiles.
	}
	for _, loc := range p.Locations {
		if seen[loc.Path] {
			continue
		}
		seen[loc.Path] = true
		f := domain.Finding{
			Kind: domain.FindingRule, RuleID: RuleID, Package: &p, Location: loc, Paths: paths,
			Evidence: []domain.Evidence{
				{Kind: domain.EvidenceReleaseAge, Source: source, Facts: facts, ObservedAt: observed},
				{
					Kind: domain.EvidenceVersionOrigin, Source: matching.EvidenceSourceScanner, Location: &loc,
					Facts: map[string]string{"certainty": "exact", "version": p.Version},
				},
			},
			Confidence: domain.Confidence{PackageIdentification: domain.ConfidenceHigh},
		}
		if err := f.AssignID(); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// foreignCheck says why the age of a package from another source than the
// public registry is not known.
func foreignCheck(p *domain.Package, kind lockintegrity.SourceKind) (Status, Reason) {
	switch kind {
	case lockintegrity.SourceVCS, lockintegrity.SourceLocal:
		return NotApplicable, NotARelease
	case lockintegrity.SourceOtherHost:
		if p.PURL.Qualifiers.Map()["download_url"] != "" {
			return NotApplicable, NotARelease // The file says it is a plain URL.
		}
	}
	// Another registry or a plain tarball URL: in most files the two look
	// alike. What cannot be read is not known either.
	return Unknown, OtherRegistry
}

// foreignOnly returns the kind of source of a package that no file obtains
// from the public registry. A registry weighs more than a checkout, because
// it leaves the age open. The sources are those of
// [matching.ForeignSources], so that the cooldown and the advisories agree on
// what the public package is.
func foreignOnly(p *domain.Package, foreign []matching.ForeignSource) (lockintegrity.SourceKind, bool) {
	files := map[string]bool{}
	for _, o := range p.Origins {
		files[o.Location.Path] = true
	}
	if len(foreign) == 0 || len(foreign) < len(files) {
		return "", false
	}
	for _, f := range foreign {
		if s, _ := foreignCheck(p, f.Kind); s == Unknown {
			return f.Kind, true
		}
	}
	return foreign[0].Kind, true
}
