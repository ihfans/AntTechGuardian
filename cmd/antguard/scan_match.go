// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"

	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Database states in the scan report.
const (
	// dbNotNeeded: the scan found no package, so no database was opened.
	dbNotNeeded = "not_needed"
	// dbMissing: the database file does not exist.
	dbMissing = "missing"
	// dbIncomplete: the database has no data for an ecosystem the project
	// uses.
	dbIncomplete = "incomplete"
	// dbStale: a source the scan relies on is older than allowed.
	dbStale = "stale"
	// dbFresh: every source the scan relies on is fresh enough.
	dbFresh = "fresh"
)

// scanDatabase is the database part of the scan report.
type scanDatabase struct {
	Status string `json:"status"`
	Path   string `json:"path,omitempty"`
	// Sources are the sources the scan relied on, with their freshness.
	Sources []scanDBSource `json:"sources"`
	// MissingEcosystems lists ecosystems of the project without data in
	// the database.
	MissingEcosystems []string `json:"missing_ecosystems"`
	// Enforced is true when a stale source fails the scan (CI or
	// air-gapped mode), not only warns.
	Enforced bool `json:"enforced"`
	// MaxAgeOverride is db.max_age when the built-in limits were replaced.
	MaxAgeOverride string `json:"max_age_override,omitempty"`
}

type scanDBSource struct {
	Source        string    `json:"source"`
	FetchedAt     time.Time `json:"fetched_at"`
	AgeSeconds    int64     `json:"age_seconds"`
	MaxAgeSeconds int64     `json:"max_age_seconds"`
	Stale         bool      `json:"stale"`
}

// matchOutcome is the result of matching a scan against the database.
type matchOutcome struct {
	db scanDatabase
	// result is nil when matching did not run.
	result *matching.Result
	// reasons are the database and matching reasons that fail the run,
	// including the built-in rule that fails on any finding.
	reasons []domain.ExitReason
}

// usedEcosystems returns the ecosystems of the scanned packages and of the
// unresolved requirements that name a package, sorted.
func usedEcosystems(res *scanner.Result) []domain.Ecosystem {
	set := map[domain.Ecosystem]bool{}
	for _, n := range res.Graph.Nodes() {
		set[n.Package.Ecosystem] = true
	}
	for _, q := range res.Unresolved() {
		if q.Name != "" {
			set[q.Ecosystem] = true
		}
	}
	out := make([]domain.Ecosystem, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	slices.Sort(out)
	return out
}

// matchScan opens the vulnerability database read-only, checks that it
// covers the project's ecosystems and is fresh enough under the run's
// policy, and matches the scanned packages. A database that cannot be
// opened for another reason than being absent (for example an older
// schema) is returned as an error.
func (a *app) matchScan(ctx context.Context, res *scanner.Result, flagPath string) (*matchOutcome, error) {
	policy := a.freshnessPolicy()
	out := &matchOutcome{db: scanDatabase{
		Sources:           []scanDBSource{},
		MissingEcosystems: []string{},
		Enforced:          policy.Enforced(),
		MaxAgeOverride:    a.cfg.DB.MaxAgeText,
	}}
	ecos := usedEcosystems(res)
	if len(ecos) == 0 {
		out.db.Status = dbNotNeeded
		return out, nil
	}
	file, err := dbPath(flagPath)
	if err != nil {
		return nil, err
	}
	out.db.Path = file
	st, err := storage.Open(ctx, file, storage.Options{ReadOnly: true})
	if errors.Is(err, storage.ErrMissing) {
		out.db.Status = dbMissing
		out.reasons = append(out.reasons, domain.ExitReason{Code: domain.ReasonDBMissing, Subject: file})
		return out, nil
	}
	if errors.Is(err, storage.ErrSchemaVersion) {
		return nil, exitcode.New(domain.ReasonDBUnverified, fmt.Errorf("%s", a.loc.T("scan_err_db_schema", map[string]any{
			"Error": err.Error(),
		})))
	}
	if err != nil {
		return nil, err
	}
	defer st.Close()
	meta, err := st.Metadata(ctx)
	if err != nil {
		return nil, err
	}

	// Keep the sources the scan relies on: the export of each ecosystem in
	// use, and every source that is not tied to one ecosystem.
	have := map[domain.Ecosystem]bool{}
	var relevant []storage.SourceFreshness
	for _, s := range meta.Sources {
		eco, perEcosystem := strings.CutPrefix(s.Source, dbupdate.SourcePrefix)
		if perEcosystem {
			if !slices.Contains(ecos, domain.Ecosystem(eco)) {
				continue
			}
			have[domain.Ecosystem(eco)] = true
		}
		relevant = append(relevant, s)
	}
	for _, e := range ecos {
		if !have[e] {
			out.db.MissingEcosystems = append(out.db.MissingEcosystems, string(e))
			out.reasons = append(out.reasons, domain.ExitReason{Code: domain.ReasonDBMissing, Subject: string(e)})
		}
	}
	out.db.Status = dbFresh
	if len(out.db.MissingEcosystems) > 0 {
		out.db.Status = dbIncomplete
	}
	if len(relevant) > 0 {
		fr := freshness.Evaluate(relevant, policy, clock())
		for _, s := range fr.Sources {
			out.db.Sources = append(out.db.Sources, scanDBSource{
				Source: s.Source, FetchedAt: s.FetchedAt.UTC(),
				AgeSeconds: int64(s.Age / time.Second), MaxAgeSeconds: int64(s.MaxAge / time.Second), Stale: s.Stale,
			})
		}
		if fr.Stale() && out.db.Status == dbFresh {
			out.db.Status = dbStale
		}
		out.reasons = append(out.reasons, fr.Failing()...)
	}

	m, err := matching.Match(ctx, st, res.Graph, res.Requirements, matching.Options{})
	if err != nil {
		return nil, err
	}
	out.result = m
	out.reasons = append(out.reasons, m.ExitReasons()...)
	// Until policies can be configured, the built-in rule fails the run
	// on any finding, so a scan in CI never passes with known
	// vulnerabilities or malicious packages.
	for _, f := range m.Findings {
		out.reasons = append(out.reasons, domain.ExitReason{
			Code:    domain.ReasonPolicyFail,
			Subject: string(f.AdvisoryID) + " " + f.Package.PURL.ToString(),
		})
	}
	return out, nil
}

// scanFinding is the JSON form of a finding.
type scanFinding struct {
	ID            string         `json:"id"`
	Kind          string         `json:"kind"`
	AdvisoryID    string         `json:"advisory_id"`
	Aliases       []string       `json:"aliases"`
	Package       scanPackage    `json:"package"`
	Location      scanLocation   `json:"location"`
	FixedVersions []string       `json:"fixed_versions"`
	Paths         [][]string     `json:"paths"`
	Evidence      []scanEvidence `json:"evidence"`
	Confidence    scanConfidence `json:"confidence"`
}

type scanPackage struct {
	Ecosystem    string `json:"ecosystem"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	PURL         string `json:"purl"`
	Scope        string `json:"scope,omitempty"`
	Relationship string `json:"relationship,omitempty"`
}

type scanLocation struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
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

type scanUndetermined struct {
	AdvisoryID string      `json:"advisory_id"`
	Aliases    []string    `json:"aliases"`
	Package    scanPackage `json:"package"`
	Issues     []string    `json:"issues"`
}

type scanNotChecked struct {
	Ecosystem  string   `json:"ecosystem"`
	Name       string   `json:"name"`
	Declared   string   `json:"declared,omitempty"`
	Path       string   `json:"path,omitempty"`
	Line       int      `json:"line,omitempty"`
	Advisories []string `json:"advisories"`
}

func ids(xs []domain.AdvisoryID) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = string(x)
	}
	return out
}

func packageJSON(p *domain.Package) scanPackage {
	return scanPackage{
		Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version, PURL: p.PURL.ToString(),
		Scope: string(p.Scope), Relationship: string(p.Relationship),
	}
}

// addMatch adds the database and matching results to the report.
func (rep *scanReport) addMatch(mo *matchOutcome) {
	rep.Database = mo.db
	rep.Findings = []scanFinding{}
	rep.Undetermined = []scanUndetermined{}
	rep.NotChecked = []scanNotChecked{}
	m := mo.result
	if m == nil {
		return
	}
	rep.Summary.Compared = m.Packages
	rep.Summary.Advisories = m.Advisories
	for _, f := range m.Findings {
		sf := scanFinding{
			ID: string(f.ID), Kind: string(f.Kind), AdvisoryID: string(f.AdvisoryID), Aliases: ids(f.Aliases),
			Package:       packageJSON(f.Package),
			Location:      scanLocation{Path: f.Location.Path, Line: f.Location.Line},
			FixedVersions: append([]string{}, f.FixedVersions...),
			Paths:         append([][]string{}, f.Paths...),
			Evidence:      []scanEvidence{},
			Confidence: scanConfidence{
				PackageIdentification: f.Confidence.PackageIdentification,
				VulnerabilityMatch:    f.Confidence.VulnerabilityMatch,
				AffectedVersion:       f.Confidence.AffectedVersion,
				Reachability:          f.Confidence.Reachability,
				Remediation:           f.Confidence.Remediation,
			},
		}
		for _, e := range f.Evidence {
			se := scanEvidence{Kind: string(e.Kind), Source: e.Source, Facts: e.Facts}
			if e.Location != nil {
				se.Location = &scanLocation{Path: e.Location.Path, Line: e.Location.Line}
			}
			if !e.ObservedAt.IsZero() {
				t := e.ObservedAt.UTC()
				se.ObservedAt = &t
			}
			sf.Evidence = append(sf.Evidence, se)
		}
		if f.Kind == domain.FindingMalicious {
			rep.Summary.Malicious++
		}
		rep.Findings = append(rep.Findings, sf)
	}
	for _, u := range m.Undetermined {
		p := u.Package
		rep.Undetermined = append(rep.Undetermined, scanUndetermined{
			AdvisoryID: string(u.AdvisoryID), Aliases: ids(u.Aliases), Package: packageJSON(&p),
			Issues: append([]string{}, u.Issues...),
		})
	}
	for _, n := range m.NotChecked {
		if len(n.Advisories) == 0 {
			continue
		}
		rep.NotChecked = append(rep.NotChecked, scanNotChecked{
			Ecosystem: string(n.Ecosystem), Name: n.Name, Declared: n.Declared,
			Path: n.Location.Path, Line: n.Location.Line, Advisories: ids(n.Advisories),
		})
	}
	rep.Summary.Findings = len(rep.Findings)
	rep.Summary.Undetermined = len(rep.Undetermined)
	rep.Summary.NotChecked = len(rep.NotChecked)
}

// databaseText is the "Database" line of the text summary.
func (a *app) databaseText(db scanDatabase) string {
	switch db.Status {
	case dbNotNeeded:
		return a.loc.T("scan_db_not_needed")
	case dbMissing:
		return a.loc.T("scan_db_missing", map[string]any{"Path": quote(db.Path)})
	case dbIncomplete:
		return a.loc.T("scan_db_incomplete", map[string]any{"Ecosystems": strings.Join(db.MissingEcosystems, ", ")})
	}
	oldest := time.Duration(0)
	var stale []string
	for _, s := range db.Sources {
		oldest = max(oldest, time.Duration(s.AgeSeconds)*time.Second)
		if s.Stale {
			stale = append(stale, s.Source)
		}
	}
	text := a.loc.T("scan_db_fresh", map[string]any{"Count": len(db.Sources), "Age": formatAge(oldest)})
	if len(stale) > 0 {
		key := "scan_db_stale_warning"
		if db.Enforced {
			key = "scan_db_stale"
		}
		text = a.loc.T(key, map[string]any{"Sources": strings.Join(stale, ", ")})
	}
	if db.MaxAgeOverride != "" {
		text += " " + a.loc.T("scan_db_max_age", map[string]any{"MaxAge": db.MaxAgeOverride})
	}
	return text
}

// writeMatchText lists the findings, the undetermined advisories and the
// dependencies that could not be compared.
func (a *app) writeMatchText(b *strings.Builder, rep scanReport) {
	limit := func(n int) int {
		if a.cfg.LogLevel == config.LogInfo || a.cfg.LogLevel == config.LogDebug {
			return n
		}
		return min(n, maxListedGaps)
	}
	more := func(rest int) {
		if rest > 0 {
			b.WriteString("  " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}
	if len(rep.Findings) > 0 {
		b.WriteString("\n" + a.loc.T("scan_findings_heading", map[string]any{"Count": len(rep.Findings)}) + "\n")
		n := limit(len(rep.Findings))
		for _, f := range rep.Findings[:n] {
			head := fmt.Sprintf("  %s  %s %s (%s)", f.AdvisoryID, quote(f.Package.Name), quote(f.Package.Version), f.Package.Ecosystem)
			if f.Kind == string(domain.FindingMalicious) {
				tag := a.loc.T("scan_finding_malicious")
				if a.colorOut {
					tag = console.Red(tag)
				}
				head += "  " + tag
			}
			b.WriteString(head + "\n")
			where := f.Location.Path
			if f.Location.Line > 0 {
				where += ":" + strconv.Itoa(f.Location.Line)
			}
			b.WriteString("      " + a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)}) + "\n")
			if len(f.Aliases) > 0 {
				b.WriteString("      " + a.loc.T("scan_finding_aliases", map[string]any{"Aliases": strings.Join(f.Aliases, ", ")}) + "\n")
			}
			if len(f.FixedVersions) > 0 {
				b.WriteString("      " + a.loc.T("scan_finding_fixed", map[string]any{"Versions": quote(strings.Join(f.FixedVersions, ", "))}) + "\n")
			} else {
				b.WriteString("      " + a.loc.T("scan_finding_no_fix") + "\n")
			}
			if len(f.Paths) > 0 && len(f.Paths[0]) > 1 {
				b.WriteString("      " + a.loc.T("scan_finding_path", map[string]any{"Path": quote(strings.Join(f.Paths[0], " > "))}) + "\n")
			}
		}
		more(len(rep.Findings) - n)
	}
	if len(rep.Undetermined) > 0 {
		b.WriteString("\n" + a.loc.T("scan_undetermined_heading") + "\n")
		n := limit(len(rep.Undetermined))
		for _, u := range rep.Undetermined[:n] {
			fmt.Fprintf(b, "  %s  %s %s (%s)\n", u.AdvisoryID, quote(u.Package.Name), quote(u.Package.Version), u.Package.Ecosystem)
			for _, is := range u.Issues {
				b.WriteString("      " + quote(is) + "\n")
			}
		}
		more(len(rep.Undetermined) - n)
	}
	if len(rep.NotChecked) > 0 {
		b.WriteString("\n" + a.loc.T("scan_not_checked_heading") + "\n")
		n := limit(len(rep.NotChecked))
		for _, c := range rep.NotChecked[:n] {
			where := c.Path
			if c.Line > 0 {
				where += ":" + strconv.Itoa(c.Line)
			}
			shown := c.Advisories
			if len(shown) > 3 {
				shown = shown[:3]
			}
			list := strings.Join(shown, ", ")
			if len(c.Advisories) > 3 {
				list += ", ..."
			}
			fmt.Fprintf(b, "  %s %s (%s): %s\n", quote(c.Name), quote(c.Declared), quote(where),
				a.loc.T("scan_not_checked_value", map[string]any{"Count": len(c.Advisories), "IDs": list}))
		}
		more(len(rep.NotChecked) - n)
	}
}

// matchVerdict is the closing line about vulnerability matching. It never
// claims that packages are safe.
func (a *app) matchVerdict(rep scanReport) string {
	s := rep.Summary
	switch rep.Database.Status {
	case dbNotNeeded:
		return a.loc.T("scan_verdict_no_packages")
	case dbMissing:
		return a.loc.T("scan_verdict_no_database")
	}
	if s.Findings > 0 {
		msg := a.loc.T("scan_verdict_findings", map[string]any{"Count": s.Findings, "Malicious": s.Malicious})
		if a.colorOut {
			msg = console.Red(msg)
		}
		return msg
	}
	if s.Undetermined > 0 {
		return a.loc.T("scan_verdict_undetermined", map[string]any{"Count": s.Undetermined})
	}
	return a.loc.T("scan_verdict_none", map[string]any{"Packages": s.Compared})
}
