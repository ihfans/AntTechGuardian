// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// Checks that produce findings. The values of the last four are also the
// names of the report objects that say what those checks examined.
const (
	checkAdvisory  = "advisory"
	checkCooldown  = "release_cooldown"
	checkIntegrity = "lockfile_integrity"
	checkConfusion = "dependency_confusion"
	checkHardening = "ci_hardening"
)

// scanFinding is the JSON form of a finding, the same for every check.
type scanFinding struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Check names the check that produced the finding.
	Check string `json:"check"`
	// AdvisoryID is set for vulnerabilities and malicious packages, RuleID
	// for the other findings.
	AdvisoryID string   `json:"advisory_id,omitempty"`
	RuleID     string   `json:"rule_id,omitempty"`
	Aliases    []string `json:"aliases"`
	// Package is absent for a rule finding that is not about a package
	// version, such as a registry declared by a file.
	Package  *scanPackage `json:"package,omitempty"`
	Location scanLocation `json:"location"`
	// Relationship is that of the package in the file at Location; the one
	// in Package is for the whole project. Absent without a package, and
	// when the file does not say.
	Relationship  string   `json:"relationship,omitempty"`
	FixedVersions []string `json:"fixed_versions"`
	// FixCommits are source code commits, not versions to install.
	FixCommits []scanFixCommit `json:"fix_commits"`
	Paths      [][]string      `json:"paths"`
	Evidence   []scanEvidence  `json:"evidence"`
	Confidence scanConfidence  `json:"confidence"`
	// Risk is null when no risk model rates the finding (release
	// cooldown). That is not a low risk.
	Risk *scanRisk `json:"risk"`
	// Release is set for findings of the release cooldown.
	Release *scanRelease `json:"release,omitempty"`
	// Policy is absent where no policy is evaluated ("antguard explain").
	Policy *scanVerdict `json:"policy,omitempty"`
}

// scanRisk is the risk assessment of a finding.
type scanRisk struct {
	Level       domain.RiskLevel `json:"level"`
	Model       string           `json:"model"`
	Rules       []string         `json:"rules"`
	Rating      domain.Rating    `json:"cvss_rating"`
	Publisher   domain.Rating    `json:"publisher_rating"`
	KEV         *scanKEV         `json:"kev"`
	Malicious   bool             `json:"malicious"`
	FixAvail    bool             `json:"fix_available"`
	EvaluatedAt time.Time        `json:"evaluated_at"`
}

type scanKEV struct {
	DateAdded     string `json:"date_added"`
	DueDate       string `json:"due_date"`
	RansomwareUse string `json:"known_ransomware_campaign_use"`
}

type scanEvidence struct {
	Kind       string            `json:"kind"`
	Source     string            `json:"source"`
	Location   *scanLocation     `json:"location,omitempty"`
	Facts      map[string]string `json:"facts"`
	ObservedAt *time.Time        `json:"observed_at,omitempty"`
}

type scanConfidence struct {
	PackageIdentification domain.ConfidenceLevel `json:"package_identification"`
	VulnerabilityMatch    domain.ConfidenceLevel `json:"vulnerability_match"`
	AffectedVersion       domain.ConfidenceLevel `json:"affected_version"`
	Reachability          domain.ConfidenceLevel `json:"reachability"`
	Remediation           domain.ConfidenceLevel `json:"remediation"`
}

// scanInventoryPackage is a package version found by the scan.
type scanInventoryPackage struct {
	scanPackage
	// Unresolved is true when Version is not an exact released version.
	Unresolved bool `json:"unresolved"`
	// Compared is true when the version was compared with the advisories of
	// its ecosystem.
	Compared bool `json:"compared"`
	// RefKind says what Version, a git ref, is known to be; empty for
	// packages that are not identified by a git ref.
	RefKind   string         `json:"ref_kind,omitempty"`
	Locations []scanLocation `json:"locations"`
}

// findingJSON returns the JSON form of a finding in the project g. pol is nil
// when no policy was evaluated.
func findingJSON(check string, f *domain.Finding, g *graph.Graph, pol *policyOutcome) scanFinding {
	out := scanFinding{
		ID: string(f.ID), Kind: string(f.Kind), Check: check,
		AdvisoryID: string(f.AdvisoryID), RuleID: f.RuleID, Aliases: ids(f.Aliases),
		Location:      scanLocation{Path: f.Location.Path, Line: f.Location.Line},
		FixedVersions: append([]string{}, f.FixedVersions...),
		FixCommits:    fixCommitsJSON(f.FixCommits),
		Paths:         append([][]string{}, f.Paths...),
		Evidence:      []scanEvidence{},
		Confidence:    scanConfidence(f.Confidence),
	}
	if f.Package != nil {
		p := packageJSON(f.Package)
		out.Package = &p
		out.Relationship = string(g.FileRelationship(f.Package.Key(), f.Location.Path))
	}
	if pol != nil {
		out.Policy = pol.verdict(f.ID)
	}
	if f.Risk.Model != "" {
		out.Risk = &scanRisk{
			Level: f.Risk.Level, Model: f.Risk.Model, Rules: append([]string{}, f.Risk.Rules...),
			Rating: f.Risk.Signals.Rating, Publisher: f.Risk.Signals.PublisherRating, Malicious: f.Risk.Signals.Malicious,
			FixAvail: f.Risk.Signals.FixAvailable, EvaluatedAt: f.Risk.EvaluatedAt.UTC(),
		}
		if k := f.Risk.Signals.KEV; k != nil {
			out.Risk.KEV = &scanKEV{
				DateAdded: k.DateAdded.UTC().Format(time.DateOnly), DueDate: k.DueDate.UTC().Format(time.DateOnly),
				RansomwareUse: string(k.RansomwareUse),
			}
		}
	}
	for _, e := range f.Evidence {
		se := scanEvidence{Kind: string(e.Kind), Source: e.Source, Facts: e.Facts, ObservedAt: optTime(e.ObservedAt)}
		if se.Facts == nil {
			se.Facts = map[string]string{}
		}
		if e.Location != nil {
			se.Location = &scanLocation{Path: e.Location.Path, Line: e.Location.Line}
		}
		out.Evidence = append(out.Evidence, se)
	}
	return out
}

// addFindings adds the findings of every check and their counts. The other
// parts of the report must be complete: they say which checks ran.
func (rep *scanReport) addFindings(g *graph.Graph, mo *matchOutcome, integrity, confusion, hardening []domain.Finding, pol *policyOutcome) {
	rep.Findings = []scanFinding{}
	add := func(check string, fs []domain.Finding) {
		for i := range fs {
			rep.Findings = append(rep.Findings, findingJSON(check, &fs[i], g, pol))
		}
	}
	if mo.result != nil {
		add(checkAdvisory, mo.result.Findings)
	}
	if o := mo.cooldown; o.result != nil {
		for i := range o.result.Checks {
			c := &o.result.Checks[i]
			first := len(rep.Findings)
			add(checkCooldown, c.Findings)
			for j := range rep.Findings[first:] {
				rep.Findings[first+j].Release = releaseJSON(c, o.now, pol)
			}
		}
	}
	add(checkIntegrity, integrity)
	add(checkConfusion, confusion)
	add(checkHardening, hardening)

	level := func(f *scanFinding) int {
		if f.Risk == nil {
			return -1
		}
		return int(f.Risk.Level)
	}
	// The checks order findings of the same level themselves.
	slices.SortStableFunc(rep.Findings, func(x, y scanFinding) int { return cmp.Compare(level(&y), level(&x)) })
	rep.countFindings()
}

// countFindings fills the finding counts of the summary.
func (rep *scanReport) countFindings() {
	t := tallyFindings(rep)
	s := &rep.Summary
	s.Findings, s.Unrated = t.Total, t.Unrated
	s.ByRisk = map[string]int{}
	for l := domain.RiskUnknown; l.Valid(); l++ {
		s.ByRisk[l.String()] = t.Rated[l]
	}
	s.ByAction = map[string]int{
		string(domain.PolicyFail): t.Failing, string(domain.PolicyWarn): t.Warning, string(domain.PolicyIgnore): t.Accepted,
	}
	// A check that examined nothing has no count: 0 would read as a pass.
	count := func(examined bool, n int) *int {
		if !examined && n == 0 {
			return nil
		}
		return &n
	}
	matched := s.Compared > 0 && rep.Database.hasAdvisories
	s.ByCheck = map[string]*int{
		checkAdvisory:  count(matched, t.Malicious+t.Vulnerabilities),
		checkCooldown:  count(rep.Cooldown.Summary.Older > 0, t.Cooldown),
		checkIntegrity: count(rep.Integrity.Records > 0, t.Integrity),
		checkConfusion: count(rep.Confusion.Records > 0, t.Confusion),
		checkHardening: count(rep.Hardening.Workflows+rep.Hardening.Actions > 0, t.Hardening),
	}
	s.Malicious, s.Vulnerabilities = count(matched, t.Malicious), count(matched, t.Vulnerabilities)
	s.FixAvailable = count(matched, t.Fixable)
	s.Exploited = count(matched && rep.Database.KEVAvailable, t.KEV)
	s.ExploitedRansomware = count(matched && rep.Database.KEVAvailable, t.Ransomware)
}

// findingsOf returns the findings of one check in report order.
func (rep *scanReport) findingsOf(check string) []*scanFinding {
	var out []*scanFinding
	for i := range rep.Findings {
		if rep.Findings[i].Check == check {
			out = append(out, &rep.Findings[i])
		}
	}
	return out
}

// inventoryJSON lists every package of a scan, sorted by Package URL.
func inventoryJSON(res *scanner.Result, mo *matchOutcome) []scanInventoryPackage {
	out := []scanInventoryPackage{}
	for _, n := range res.Graph.Nodes() {
		p := scanInventoryPackage{scanPackage: packageJSON(&n.Package), Unresolved: n.Package.Unresolved, Locations: []scanLocation{}}
		if n.Package.Ecosystem == domain.EcosystemGitHubActions {
			p.RefKind = string(domain.ClassifyGitRef(n.Package.Version))
		}
		p.Compared = mo.result != nil && slices.Contains(advisoryEcosystems, n.Package.Ecosystem) &&
			!slices.Contains(mo.db.MissingEcosystems, string(n.Package.Ecosystem)) && matching.Comparable(&n.Package)
		for _, l := range n.Package.Locations {
			p.Locations = append(p.Locations, scanLocation{Path: l.Path, Line: l.Line})
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y scanInventoryPackage) int { return strings.Compare(x.PURL, y.PURL) })
	return out
}

// targetDir returns the absolute path of a target argument.
func (a *app) targetDir(target string) string {
	if !filepath.IsAbs(target) {
		target = filepath.Join(a.inv.workdir, target)
	}
	return filepath.Clean(target)
}

// reportTarget is the form of a target in a JSON report: relative to the
// working directory, or only the directory name when it is elsewhere, so
// that reports do not carry local paths such as home directories.
func (a *app) reportTarget(target string) string {
	dir := a.targetDir(target)
	if rel, err := filepath.Rel(a.inv.workdir, dir); err == nil && filepath.IsLocal(rel) {
		return filepath.ToSlash(rel)
	}
	return filepath.Base(dir)
}

// hideLocalPaths replaces the absolute paths of the target and the database
// in a report that is written to be shared.
func (a *app) hideLocalPaths(rep *scanReport, target, db string) {
	dir := a.targetDir(target)
	rep.Target, rep.Project.Name = a.reportTarget(target), filepath.Base(dir)
	hideCompromisePaths(rep.Compromise, dir, db)
}

// hideCompromisePaths does the same for the error texts of the guidance.
func hideCompromisePaths(c *scanCompromise, dir, db string) {
	if c == nil {
		return
	}
	paths := []string{db, dir}
	for _, p := range paths[:2] {
		// Errors of the operating system can name the resolved path.
		if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
			paths = append([]string{real}, paths...)
		}
	}
	for _, s := range []*string{&c.Error, &c.Search.Error} {
		for _, p := range paths {
			if p != "" {
				*s = strings.ReplaceAll(*s, p, filepath.Base(p))
			}
		}
	}
}
