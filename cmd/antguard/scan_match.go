// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/engine/remediation"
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
	// Path is left out of the JSON report: it usually names a home
	// directory.
	Path string `json:"-"`
	// needed are the ecosystems of the project that need advisory data.
	needed []domain.Ecosystem
	// hasAdvisories is true when the database has advisory data for at
	// least one ecosystem of the project.
	hasAdvisories bool
	// Sources are the sources the scan relied on, with their freshness.
	Sources []scanDBSource `json:"sources"`
	// Licenses are the licenses of the data of those sources, with the
	// attribution to show.
	Licenses []licenseJSON `json:"licenses"`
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
	// remediation is the advice for the packages with findings.
	remediation []remediation.Advice
	// archives says what the package hashes were compared with; nil when they
	// were not.
	archives *archiveCounts
	// sources judges where the packages come from.
	sources *lockintegrity.Sources
}

// advisoryEcosystems are the ecosystems whose packages are matched with the
// advisories of the vulnerability database. Packages of any other
// ecosystem are listed as not matched: no advisories exist for container
// image references. GitHub Actions are included although many of them have
// no version to compare: only with the data is it known which of those have
// advisories.
var advisoryEcosystems = []domain.Ecosystem{
	domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemCratesIO,
	domain.EcosystemPackagist, domain.EcosystemMaven, domain.EcosystemNuGet,
	domain.EcosystemRubyGems, domain.EcosystemPub, domain.EcosystemGitHubActions,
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
		Licenses:          []licenseJSON{},
		MissingEcosystems: []string{},
		Enforced:          policy.Enforced(),
		MaxAgeOverride:    a.cfg.DB.MaxAgeText,
	}}
	var err error
	if out.sources, err = a.packageSources(res); err != nil {
		return nil, err
	}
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
	out.db.needed = ecos
	st, err := storage.Open(ctx, file, storage.Options{ReadOnly: true})
	if errors.Is(err, storage.ErrMissing) {
		out.db.Status = dbMissing
		out.reasons = append(out.reasons, domain.ExitReason{Code: domain.ReasonDBMissing, Subject: filepath.Base(file)})
		return out, nil
	}
	if errors.Is(err, storage.ErrSchemaVersion) {
		return nil, exitcode.New(domain.ReasonDBUnverified, fmt.Errorf("%s", a.updateText("scan_err_db_schema", map[string]any{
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
	for _, l := range meta.Licenses {
		if slices.ContainsFunc(relevant, func(s storage.SourceFreshness) bool { return s.Source == l.Source }) {
			out.db.Licenses = append(out.db.Licenses, licenseJSON(l))
		}
	}
	for _, e := range ecos {
		if !have[e] {
			out.db.MissingEcosystems = append(out.db.MissingEcosystems, string(e))
			out.reasons = append(out.reasons, domain.ExitReason{Code: domain.ReasonDBMissing, Subject: string(e)})
		}
	}
	out.db.hasAdvisories = len(have) > 0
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

	mopts := matching.Options{Ecosystems: ecos, Sources: out.sources, Archives: st}
	if out.archives, err = newArchiveCounts(ctx, st); err != nil {
		return nil, err
	}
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
	if err := a.scanCooldown(ctx, res, out, st); err != nil {
		return nil, err
	}
	return out, planRemediation(ctx, out, st)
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

// scanNotMatched is a package of an ecosystem that is not matched.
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

type scanUndetermined struct {
	AdvisoryID string      `json:"advisory_id"`
	Aliases    []string    `json:"aliases"`
	Package    scanPackage `json:"package"`
	Issues     []string    `json:"issues"`
}

// scanSetAside names the advisories of a package whose git ranges were not
// evaluated because their release ranges decided.
type scanSetAside struct {
	Package    scanPackage `json:"package"`
	Advisories []string    `json:"advisories"`
}

type scanNotChecked struct {
	Ecosystem  string   `json:"ecosystem"`
	Name       string   `json:"name"`
	Declared   string   `json:"declared,omitempty"`
	Path       string   `json:"path,omitempty"`
	Line       int      `json:"line,omitempty"`
	Advisories []string `json:"advisories"`
	// RefKind says what Declared, the git ref of a GitHub action, is known
	// to be; see [scanInventoryPackage].
	RefKind string `json:"ref_kind,omitempty"`
	// VersionComment is what the comment next to a pinned commit says. It
	// is not verified and decides nothing.
	VersionComment string `json:"version_comment,omitempty"`
	// SourceKind and Source are set when Declared is a known version outside
	// of the affected ranges, but of a package that does not come from the
	// public registry.
	SourceKind string `json:"source_kind,omitempty"`
	Source     string `json:"source,omitempty"`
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

// addMatch adds the database and matching results to the report, except the
// findings.
func (rep *scanReport) addMatch(mo *matchOutcome) {
	rep.Database = mo.db
	rep.Undetermined = []scanUndetermined{}
	rep.SetAside = []scanSetAside{}
	rep.NotChecked = []scanNotChecked{}
	rep.NotMatched = []scanNotMatched{}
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
	for _, u := range m.Undetermined {
		p := u.Package
		rep.Undetermined = append(rep.Undetermined, scanUndetermined{
			AdvisoryID: string(u.AdvisoryID), Aliases: ids(u.Aliases), Package: packageJSON(&p),
			Issues: append([]string{}, u.Issues...),
		})
	}
	for i := range m.SetAside {
		s := &m.SetAside[i]
		rep.SetAside = append(rep.SetAside, scanSetAside{Package: packageJSON(&s.Package), Advisories: ids(s.Advisories)})
		rep.Summary.SetAside += len(s.Advisories)
	}
	for _, n := range m.NotChecked {
		if len(n.Advisories) == 0 {
			continue
		}
		nc := scanNotChecked{
			Ecosystem: string(n.Ecosystem), Name: n.Name, Declared: n.Declared,
			Path: n.Location.Path, Line: n.Location.Line, Advisories: ids(n.Advisories),
			VersionComment: n.VersionComment, SourceKind: string(n.Source.Kind), Source: n.Source.Shown,
		}
		if n.Ecosystem == domain.EcosystemGitHubActions {
			nc.RefKind = string(domain.ClassifyGitRef(n.Declared))
		}
		rep.NotChecked = append(rep.NotChecked, nc)
	}
	for _, n := range m.NotChecked {
		// Without the data nothing can be said about their advisories.
		if n.Ecosystem == domain.EcosystemGitHubActions && len(n.Advisories) == 0 &&
			!slices.Contains(mo.db.MissingEcosystems, string(n.Ecosystem)) {
			rep.unnamedActions++
		}
	}
	rep.Summary.Undetermined = len(rep.Undetermined)
	rep.Summary.NotChecked = len(rep.NotChecked)
}

// updateText returns the message id, which tells the user how to bring new
// data into the database. In air-gapped mode, where "db update" is refused,
// it is the variant that names "db import".
func (a *app) updateText(id string, data ...map[string]any) string {
	if a.cfg.DB.Airgapped() {
		id += "_airgapped"
	}
	return a.loc.T(id, data...)
}

// updateCommand is the command that imports the advisories of ecos, ready
// to be pasted into a shell.
func updateCommand(ecos []domain.Ecosystem) string {
	cmd := "antguard db update --source osv-direct"
	for _, e := range ecos {
		name := string(e)
		if strings.Contains(name, " ") {
			name = `"` + name + `"`
		}
		cmd += " --ecosystem " + name
	}
	return cmd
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
		return a.updateText("scan_db_missing", map[string]any{"Path": quote(db.Path), "Command": updateCommand(db.needed)})
	case dbIncomplete:
		var missing []domain.Ecosystem
		for _, e := range db.MissingEcosystems {
			missing = append(missing, domain.Ecosystem(e))
		}
		return a.updateText("scan_db_incomplete", map[string]any{
			"Ecosystems": strings.Join(db.MissingEcosystems, ", "), "Command": updateCommand(missing),
		})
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
		data := map[string]any{"Sources": strings.Join(stale, ", ")}
		if db.Enforced {
			text = a.updateText("scan_db_stale", data)
		} else {
			text = a.loc.T("scan_db_stale_warning", data)
		}
	}
	if db.MaxAgeOverride != "" {
		key := "scan_db_max_age"
		if a.freshnessPolicy().Relaxed() {
			key = "scan_db_max_age_relaxed"
		}
		text += " " + a.loc.T(key, map[string]any{"MaxAge": db.MaxAgeOverride})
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
	if findings := rep.findingsOf(checkAdvisory); len(findings) > 0 {
		b.WriteString("\n" + a.loc.T("scan_findings_heading", map[string]any{"Count": len(findings)}) + "\n")
		n := limit(len(findings))
		for _, f := range findings[:n] {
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
			b.WriteString("      " + a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)}) + a.inFileText(f) + "\n")
			if len(f.Aliases) > 0 {
				b.WriteString("      " + a.loc.T("scan_finding_aliases", map[string]any{"Aliases": strings.Join(f.Aliases, ", ")}) + "\n")
			}
			byHash := a.archiveEvidenceText(f.Evidence)
			for _, text := range byHash {
				b.WriteString("      " + text + "\n")
			}
			switch {
			case len(byHash) > 0:
				// The advisory says nothing about versions of this package.
			case len(f.FixedVersions) > 0:
				b.WriteString("      " + a.loc.T("scan_finding_fixed", map[string]any{"Versions": quote(strings.Join(f.FixedVersions, ", "))}) + "\n")
			default:
				b.WriteString("      " + a.loc.T("scan_finding_no_fix") + "\n")
			}
			if text := a.fixCommitsText(f.FixCommits); text != "" {
				b.WriteString("      " + text + "\n")
			}
			riskKey := "scan_finding_risk"
			if f.Risk.Publisher != domain.RatingUnknown {
				riskKey = "scan_finding_risk_publisher"
			}
			b.WriteString("      " + a.loc.T(riskKey, map[string]any{
				"Rating": a.loc.T(ratingKeys[f.Risk.Rating]), "Publisher": a.loc.T(ratingKeys[f.Risk.Publisher]),
				"Model": f.Risk.Model, "Rules": strings.Join(f.Risk.Rules, ", "),
			}) + "\n")
			b.WriteString(a.verdictText(f.Policy))
			if len(f.Paths) > 0 && len(f.Paths[0]) > 1 {
				b.WriteString("      " + a.loc.T("scan_finding_path", map[string]any{"Path": quote(strings.Join(f.Paths[0], " > "))}) + "\n")
			}
		}
		more(len(findings) - n)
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
	unknown, foreign := splitNotChecked(rep.NotChecked)
	for i, list := range [][]scanNotChecked{unknown, foreign} {
		if len(list) == 0 {
			continue
		}
		b.WriteString("\n" + a.loc.T([]string{"scan_not_checked_heading", "scan_other_source_heading"}[i]) + "\n")
		n := limit(len(list))
		for _, c := range list[:n] {
			where := c.Path
			if c.Line > 0 {
				where += ":" + strconv.Itoa(c.Line)
			}
			shown := c.Advisories
			if len(shown) > 3 {
				shown = shown[:3]
			}
			names := strings.Join(shown, ", ")
			if len(c.Advisories) > 3 {
				names += ", ..."
			}
			fmt.Fprintf(b, "  %s %s (%s): %s\n", quote(c.Name), quote(c.Declared), quote(where),
				a.loc.T("scan_not_checked_value", map[string]any{"Count": len(c.Advisories), "IDs": names}))
			if text := a.refText(c); text != "" {
				b.WriteString("      " + text + "\n")
			}
		}
		more(len(list) - n)
	}
	a.writeSetAsideText(b, rep)
	if n := rep.unnamedActions; n > 0 {
		b.WriteString("\n" + a.loc.T("scan_actions_not_compared", map[string]any{"Count": n}) + "\n")
	}
}

// writeSetAsideText says in one line how many git ranges were set aside. Old
// Python advisories often have one, so the packages are only listed with --verbose.
func (a *app) writeSetAsideText(b *strings.Builder, rep scanReport) {
	if len(rep.SetAside) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("scan_git_ranges_set_aside", map[string]any{
		"Count": rep.Summary.SetAside, "Packages": len(rep.SetAside),
	}) + "\n")
	if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
		return
	}
	for _, s := range rep.SetAside {
		fmt.Fprintf(b, "  %s %s (%s): %s\n", quote(s.Package.Name), quote(s.Package.Version), s.Package.Ecosystem,
			quote(strings.Join(s.Advisories, ", ")))
	}
}

// splitNotChecked separates the dependencies without a known version from
// those that do not come from the public registry.
func splitNotChecked(list []scanNotChecked) (unknown, foreign []scanNotChecked) {
	for _, c := range list {
		if c.SourceKind != "" {
			foreign = append(foreign, c)
		} else {
			unknown = append(unknown, c)
		}
	}
	return unknown, foreign
}

// refText says why the version of a GitHub action is not known, or where a
// package comes from that is not the published one; empty for other
// dependencies.
func (a *app) refText(c scanNotChecked) string {
	if c.SourceKind != "" {
		return a.sourceText(c.SourceKind, c.Source)
	}
	switch domain.GitRefKind(c.RefKind) {
	case "":
		return ""
	case domain.GitRefCommit:
		if c.VersionComment != "" {
			return a.loc.T("scan_not_checked_commit_comment", map[string]any{"Comment": quote(c.VersionComment)})
		}
		return a.loc.T("scan_not_checked_commit")
	}
	return a.loc.T("scan_not_checked_ref")
}

// sourceText names a source that is not the public registry.
func (a *app) sourceText(kind, source string) string {
	return a.loc.T(map[string]string{
		string(lockintegrity.SourceVCS): "scan_source_vcs", string(lockintegrity.SourceOtherHost): "scan_source_other_host",
		string(lockintegrity.SourceLocal): "scan_source_local", string(lockintegrity.SourceUnreadable): "scan_source_unreadable",
	}[kind], map[string]any{"Source": quote(source)})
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
	if len(rep.findingsOf(checkAdvisory)) > 0 {
		return ""
	}
	if s.Compared == 0 {
		return a.loc.T("scan_verdict_none_compared")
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
