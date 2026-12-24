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
	// KEVAvailable is false when the database has no CISA KEV catalog, so
	// that exploitation was not checked.
	KEVAvailable bool `json:"kev_available"`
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
	// notMatched are packages of ecosystems without an advisory source.
	notMatched []domain.Package
	// reasons are the database and matching reasons that make the run
	// incomplete. Findings are judged by the policy.
	reasons []domain.ExitReason
	// cooldown is the release cooldown, nil until it was evaluated.
	cooldown *cooldownOutcome
}

// advisoryEcosystems are the ecosystems the vulnerability database can
// hold advisories for (each has an OSV export). Packages of any other
// ecosystem, such as container image references, are listed as not
// matched instead of requiring data that does not exist.
var advisoryEcosystems = []domain.Ecosystem{
	domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemCratesIO,
	domain.EcosystemGitHubActions, domain.EcosystemPackagist, domain.EcosystemMaven,
	domain.EcosystemNuGet, domain.EcosystemRubyGems, domain.EcosystemPub,
}

// kevAdapter serves the KEV catalog of the database to the matcher.
type kevAdapter struct{ st *storage.Store }

func (k kevAdapter) KEVFor(ctx context.Context, id domain.AdvisoryID) ([]matching.KEVEntry, error) {
	es, err := k.st.KEVForAdvisory(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]matching.KEVEntry, len(es))
	for i := range es {
		out[i] = matching.KEVEntry{CVE: es[i].CVE, KEV: es[i].Signal()}
	}
	return out, nil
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
	var ecos []domain.Ecosystem
	for _, e := range usedEcosystems(res) {
		if slices.Contains(advisoryEcosystems, e) {
			ecos = append(ecos, e)
		}
	}
	if len(ecos) == 0 {
		out.db.Status = dbNotNeeded
		for _, n := range res.Graph.Nodes() {
			out.notMatched = append(out.notMatched, n.Package)
		}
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
		// The release index feeds the cooldown, which judges its
		// freshness itself; a scan without cooldown does not need it.
		if strings.HasPrefix(s.Source, dbupdate.ReleaseSourcePrefix) {
			continue
		}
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

	mopts := matching.Options{Ecosystems: ecos}
	if _, ok, err := st.KEVCatalog(ctx); err != nil {
		return nil, err
	} else if ok {
		mopts.KEV = kevAdapter{st}
		out.db.KEVAvailable = true
	}
	m, err := matching.Match(ctx, st, res.Graph, res.Requirements, mopts)
	if err != nil {
		return nil, err
	}
	out.result = m
	out.notMatched = m.NotMatched
	out.reasons = append(out.reasons, m.ExitReasons()...)
	return out, a.scanCooldown(ctx, res, out, st)
}

// scanFinding is the JSON form of a finding.
type scanFinding struct {
	ID            string       `json:"id"`
	Kind          string       `json:"kind"`
	AdvisoryID    string       `json:"advisory_id"`
	Aliases       []string     `json:"aliases"`
	Package       scanPackage  `json:"package"`
	Location      scanLocation `json:"location"`
	FixedVersions []string     `json:"fixed_versions"`
	// FixCommits are source code commits, not versions to install.
	FixCommits []scanFixCommit `json:"fix_commits"`
	Paths      [][]string      `json:"paths"`
	Evidence   []scanEvidence  `json:"evidence"`
	Confidence scanConfidence  `json:"confidence"`
	Risk       scanRisk        `json:"risk"`
	// Policy is absent where no policy is evaluated ("antguard explain").
	Policy *scanVerdict `json:"policy,omitempty"`
}

// scanFixCommit is a commit that fixes a vulnerability in the source code.
type scanFixCommit struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
}

func fixCommitsJSON(cs []domain.FixCommit) []scanFixCommit {
	out := make([]scanFixCommit, len(cs))
	for i, c := range cs {
		out[i] = scanFixCommit(c)
	}
	return out
}

// maxShownCommits is how many fixing commits one line of text names.
const maxShownCommits = 3

// fixCommitsText names the fixing commits and says that they are not
// released versions; empty without commits.
func (a *app) fixCommitsText(cs []scanFixCommit) string {
	if len(cs) == 0 {
		return ""
	}
	var parts []string
	for _, c := range cs[:min(len(cs), maxShownCommits)] {
		parts = append(parts, quote(strings.TrimSpace(c.Repo+" "+c.Commit)))
	}
	text := a.loc.T("scan_finding_fix_commits", map[string]any{"Commits": strings.Join(parts, ", ")})
	if rest := len(cs) - len(parts); rest > 0 {
		text += " " + a.loc.T("scan_finding_fix_commits_more", map[string]any{"Count": rest})
	}
	return text
}

// scanRisk is the risk assessment of a finding.
type scanRisk struct {
	Level       domain.RiskLevel `json:"level"`
	Model       string           `json:"model"`
	Rules       []string         `json:"rules"`
	Rating      domain.Rating    `json:"cvss_rating"`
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

// scanNotMatched is a package of an ecosystem without advisory data.
type scanNotMatched struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Path      string `json:"path,omitempty"`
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

// addMatch adds the database and matching results to the report. pol is
// nil when no policy was evaluated.
func (rep *scanReport) addMatch(mo *matchOutcome, pol *policyOutcome) {
	rep.Database = mo.db
	rep.Findings = []scanFinding{}
	rep.Undetermined = []scanUndetermined{}
	rep.NotChecked = []scanNotChecked{}
	rep.NotMatched = []scanNotMatched{}
	rep.Summary.ByRisk = map[string]int{}
	for _, p := range mo.notMatched {
		nm := scanNotMatched{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version, PURL: p.PURL.ToString()}
		if len(p.Locations) > 0 {
			nm.Path = p.Locations[0].Path
		}
		rep.NotMatched = append(rep.NotMatched, nm)
	}
	rep.Summary.NotMatched = len(rep.NotMatched)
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
			FixCommits:    fixCommitsJSON(f.FixCommits),
			Paths:         append([][]string{}, f.Paths...),
			Evidence:      []scanEvidence{},
			Confidence: scanConfidence{
				PackageIdentification: f.Confidence.PackageIdentification,
				VulnerabilityMatch:    f.Confidence.VulnerabilityMatch,
				AffectedVersion:       f.Confidence.AffectedVersion,
				Reachability:          f.Confidence.Reachability,
				Remediation:           f.Confidence.Remediation,
			},
			Risk: scanRisk{
				Level: f.Risk.Level, Model: f.Risk.Model, Rules: append([]string{}, f.Risk.Rules...),
				Rating: f.Risk.Signals.Rating, Malicious: f.Risk.Signals.Malicious,
				FixAvail: f.Risk.Signals.FixAvailable, EvaluatedAt: f.Risk.EvaluatedAt,
			},
		}
		if pol != nil {
			sf.Policy = pol.verdict(f.ID)
		}
		if k := f.Risk.Signals.KEV; k != nil {
			sf.Risk.KEV = &scanKEV{
				DateAdded: k.DateAdded.UTC().Format(time.DateOnly), DueDate: k.DueDate.UTC().Format(time.DateOnly),
				RansomwareUse: string(k.RansomwareUse),
			}
		}
		rep.Summary.ByRisk[f.Risk.Level.String()]++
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
func (a *app) databaseText(db scanDatabase, notMatched int) string {
	switch db.Status {
	case dbNotNeeded:
		if notMatched > 0 {
			return a.loc.T("scan_db_not_needed_unmatched")
		}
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
	fetched := ""
	for _, s := range db.Sources {
		if time.Duration(s.AgeSeconds)*time.Second == oldest {
			fetched = s.FetchedAt.UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	text := a.loc.T("scan_db_fresh", map[string]any{"Count": len(db.Sources), "Fetched": fetched, "Age": formatAge(oldest)})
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
			head := fmt.Sprintf("  %s %s  %s %s (%s)", a.riskTag(f.Risk.Level), f.AdvisoryID, quote(f.Package.Name), quote(f.Package.Version), f.Package.Ecosystem)
			if k := f.Risk.KEV; k != nil {
				key := "scan_finding_kev"
				if k.RansomwareUse == string(domain.RansomwareKnown) {
					key = "scan_finding_kev_ransomware"
				}
				head += "  " + a.loc.T(key, map[string]any{"Added": k.DateAdded})
			}
			if f.Kind == string(domain.FindingMalicious) {
				head += "  " + a.alert(a.loc.T("scan_finding_malicious"))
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
			if text := a.fixCommitsText(f.FixCommits); text != "" {
				b.WriteString("      " + text + "\n")
			}
			b.WriteString("      " + a.loc.T("scan_finding_risk", map[string]any{
				"Rating": a.loc.T(ratingKeys[f.Risk.Rating]), "Model": f.Risk.Model,
				"Rules": strings.Join(f.Risk.Rules, ", "),
			}) + "\n")
			b.WriteString(a.verdictText(f.Policy))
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
	if len(rep.NotMatched) > 0 {
		b.WriteString("\n" + a.loc.T("scan_not_matched_heading") + "\n")
		n := limit(len(rep.NotMatched))
		for _, p := range rep.NotMatched[:n] {
			fmt.Fprintf(b, "  %s %s (%s) %s\n", quote(p.Name), quote(p.Version), p.Ecosystem, quote(p.Path))
		}
		more(len(rep.NotMatched) - n)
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

// matchVerdict is the closing line about what vulnerability matching did
// not find or not decide; empty when the findings say it all. It never
// claims that packages are safe.
func (a *app) matchVerdict(rep scanReport) string {
	s := rep.Summary
	switch rep.Database.Status {
	case dbNotNeeded:
		if s.NotMatched > 0 {
			return a.loc.T("scan_verdict_only_unmatched", map[string]any{"Count": s.NotMatched})
		}
		return a.loc.T("scan_verdict_no_packages")
	case dbMissing:
		return a.loc.T("scan_verdict_no_database")
	}
	if s.Undetermined > 0 {
		return a.loc.T("scan_verdict_undetermined", map[string]any{"Count": s.Undetermined})
	}
	if m := rep.Database.MissingEcosystems; len(m) > 0 {
		return a.loc.T("scan_verdict_no_data", map[string]any{"Ecosystems": strings.Join(m, ", ")})
	}
	if s.Findings > 0 {
		return ""
	}
	return a.loc.T("scan_verdict_none", map[string]any{"Packages": s.Compared})
}

// riskKeys and ratingKeys name the message of each level.
var (
	riskKeys = map[domain.RiskLevel]string{
		domain.RiskCritical: "scan_risk_critical", domain.RiskHigh: "scan_risk_high",
		domain.RiskMedium: "scan_risk_medium", domain.RiskLow: "scan_risk_low",
		domain.RiskInformational: "scan_risk_informational", domain.RiskUnknown: "scan_risk_unknown",
	}
	ratingKeys = map[domain.Rating]string{
		domain.RatingCritical: "scan_rating_critical", domain.RatingHigh: "scan_rating_high",
		domain.RatingMedium: "scan_rating_medium", domain.RatingLow: "scan_rating_low",
		domain.RatingNone: "scan_rating_none", domain.RatingUnknown: "scan_rating_unknown",
	}
)
