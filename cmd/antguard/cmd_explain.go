// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/engine/risk"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/version"
)

// Answers of "antguard explain", from the most to the least important:
// with several packages the report has the first one that applies.
const (
	// explainAffected: at least one package is affected.
	explainAffected = "affected"
	// explainUndetermined: the advisory names an installed package, but
	// its ranges cannot be evaluated for the installed version.
	explainUndetermined = "undetermined"
	// explainNotChecked: the advisory names a dependency whose version the
	// scanned files do not determine, or that does not come from the public
	// registry.
	explainNotChecked = "not_checked"
	// explainNoDatabase: there is no vulnerability database to look in.
	explainNoDatabase = "no_database"
	// explainUnknown: neither the database nor the project knows the ID.
	explainUnknown = "unknown"
	// explainWithdrawn: the advisory was withdrawn by its publisher.
	explainWithdrawn = "withdrawn"
	// explainNotAffected: the installed versions are outside the affected
	// ranges.
	explainNotAffected = "not_affected"
	// explainAbsent: no scanned file names a package of the advisory.
	explainAbsent = "package_absent"
)

const (
	queryAdvisory = "advisory"
	queryFinding  = "finding"
	queryRule     = "rule"
)

// unavailableData names the parts of an explanation for which antguard has
// no data yet, so a consumer does not read their absence as "none".
var unavailableData = []string{"epss", "reachability", "provenance"}

func registerExplainCmd(a *app, root *cobra.Command) {
	var output, dbFile string
	cmd := &cobra.Command{
		Use:   "explain <id> [path]",
		Short: a.loc.T("explain_short"),
		Long:  a.loc.T("explain_long"),
		Example: "  antguard explain CVE-2025-29927\n  antguard explain GHSA-f82v-jwr5-mffw ./project\n" +
			"  antguard explain agf1-0123456789abcdef0123456789abcdef --output json\n" +
			"  antguard explain AG-LOCK-006",
		Args: a.lookupArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.checkOutput(cmd.CommandPath(), output); err != nil {
				return err
			}
			q, err := parseExplainQuery(args[0])
			if err != nil {
				return newUsageError(cmd.CommandPath(), a.loc.T("explain_err_id", map[string]any{"Value": prose(args[0])}))
			}
			if q.Kind == queryRule {
				return a.runExplainRule(cmd.Context(), cmd.OutOrStdout(), cmd.CommandPath(), q, lookupTarget(args), dbFile, output)
			}
			return a.runExplain(cmd.Context(), cmd.OutOrStdout(), cmd.CommandPath(), q, lookupTarget(args), dbFile, output)
		},
	}
	a.addOutputFlag(cmd, &output)
	cmd.Flags().StringVar(&dbFile, "db-path", "", a.loc.T("db_flag_db_path"))
	root.AddCommand(cmd)
}

// explainQuery is the identifier argument of "antguard explain".
type explainQuery struct {
	Input string `json:"input"`
	// Kind is advisory, finding or rule.
	Kind string `json:"kind"`
	// ID is the normalized identifier.
	ID string `json:"id"`
}

func parseExplainQuery(s string) (explainQuery, error) {
	s = strings.TrimSpace(s)
	q := explainQuery{Input: s, Kind: queryAdvisory}
	if lower := strings.ToLower(s); strings.HasPrefix(lower, "agf1-") {
		id, err := domain.ParseFindingID(lower)
		q.Kind, q.ID = queryFinding, string(id)
		return q, err
	}
	if upper := strings.ToUpper(s); isRuleID(upper) {
		if _, ok := explainRules[upper]; !ok {
			return q, fmt.Errorf("unknown rule %q", s)
		}
		q.Kind, q.ID = queryRule, upper
		return q, nil
	}
	id, err := domain.ParseAdvisoryID(s)
	q.ID = string(id)
	return q, err
}

// matches reports whether an advisory group has the queried identifier.
func (q explainQuery) matches(id domain.AdvisoryID, aliases []domain.AdvisoryID) bool {
	return q.Kind == queryAdvisory && (string(id) == q.ID || slices.Contains(aliases, domain.AdvisoryID(q.ID)))
}

// explainReport is the JSON form of "antguard explain". The
// published schema in api/ describes every field; a change here needs the
// same change there.
type explainReport struct {
	Tool   scanTool     `json:"tool"`
	Target string       `json:"target"`
	Query  explainQuery `json:"query"`
	// ConfigWarnings are as in the scan report.
	ConfigWarnings []configWarning `json:"config_warnings,omitempty"`
	// Status is the answer; see the explain* constants.
	Status string `json:"status"`
	// Advisories are the database records with the queried identifier.
	Advisories []explainAdvisory `json:"advisories"`
	// KEV are the CISA KEV entries of the identifier.
	KEV []explainKEV `json:"kev"`
	// KEVAvailable is false when the database has no KEV catalog.
	KEVAvailable bool `json:"kev_available"`
	// Findings explain every affected package.
	Findings []explainFinding `json:"findings"`
	// Remediations suggest an upgrade for the packages of the findings. An
	// upgrade is judged by all advisories, not only the queried one.
	Remediations []scanRemediation `json:"remediations"`
	// Undetermined, NotChecked and NotAffected list the packages the
	// advisory names that are in the project but are not findings.
	Undetermined []scanUndetermined      `json:"undetermined"`
	NotChecked   []scanNotChecked        `json:"not_checked"`
	NotAffected  []explainNotAffectedPkg `json:"not_affected"`
	// Unnamed counts declared dependencies without a name, which could not
	// be compared with the advisory.
	Unnamed int `json:"unnamed_dependencies"`
	// Compromise is what to do about a malicious package; absent for other
	// advisories.
	Compromise *scanCompromise `json:"compromise,omitempty"`
	// Cooldown, Integrity, Confusion and Hardening say what the check of a
	// rule examined. Only the one of the queried rule is present.
	Cooldown     *scanCooldownReport  `json:"release_cooldown,omitempty"`
	Integrity    *scanIntegrity       `json:"lockfile_integrity,omitempty"`
	Confusion    *scanConfusion       `json:"dependency_confusion,omitempty"`
	Hardening    *scanHardening       `json:"ci_hardening,omitempty"`
	NotAvailable []string             `json:"not_available"`
	Database     scanDatabase         `json:"database"`
	Coverage     lookupCoverage       `json:"coverage"`
	Exit         exitcode.Summary     `json:"exit"`
	Attribution  attribution.Metadata `json:"attribution"`
}

type explainAdvisory struct {
	ID        string               `json:"id"`
	Aliases   []string             `json:"aliases"`
	Summary   string               `json:"summary,omitempty"`
	Malicious bool                 `json:"malicious"`
	Published *time.Time           `json:"published,omitempty"`
	Modified  *time.Time           `json:"modified,omitempty"`
	Withdrawn *time.Time           `json:"withdrawn,omitempty"`
	Source    string               `json:"source,omitempty"`
	URL       string               `json:"url,omitempty"`
	FetchedAt *time.Time           `json:"fetched_at,omitempty"`
	License   string               `json:"license,omitempty"`
	Affected  []explainAffectedPkg `json:"affected"`
}

// explainAffectedPkg is a package named by an advisory.
type explainAffectedPkg struct {
	Ecosystem     string   `json:"ecosystem"`
	Name          string   `json:"name"`
	FixedVersions []string `json:"fixed_versions"`
	// FixCommits are source code commits, not versions to install.
	FixCommits []scanFixCommit `json:"fix_commits"`
}

type explainKEV struct {
	CVE string `json:"cve"`
	scanKEV
}

type explainFinding struct {
	scanFinding
	// MinimumFixed is the lowest published fixed version above the
	// installed one that no advisory record of the finding lists as
	// affected; empty when there is none or versions cannot be ordered.
	MinimumFixed string `json:"minimum_fixed_version,omitempty"`
	Depth        int    `json:"depth"`
	// PathsTotal counts the dependency paths, see [lookupPaths].
	PathsTotal      int  `json:"paths_total"`
	PathsTotalExact bool `json:"paths_total_exact"`
}

type explainNotAffectedPkg struct {
	Package   scanPackage    `json:"package"`
	Locations []scanLocation `json:"locations"`
	// UpperBounds are the ranges that contain the version as published, and
	// the bound outside of the range that excludes it.
	UpperBounds []explainUpperBound `json:"upper_bounds"`
	// SameFile are the records with the hash of a malicious package file that a
	// scanned file also has for this package.
	SameFile []string `json:"same_package_file"`
	// SetAside are the records with a git range that was not evaluated,
	// because their release ranges decided.
	SetAside []string `json:"git_ranges_set_aside"`
}

// explainUpperBound is an upper bound that an advisory states outside of its
// range.
type explainUpperBound struct {
	AdvisoryID string `json:"advisory_id"`
	Source     string `json:"source"`
	Range      string `json:"range"`
	UpperBound string `json:"upper_bound"`
	// Field is where the advisory states the bound.
	Field string `json:"field"`
}

// advisoryStore finds advisory records by any of their identifiers.
type advisoryStore struct {
	st    *storage.Store
	cache map[domain.AdvisoryID][]*domain.Advisory
}

// byID returns the records named id, one per source, and those that list it
// as an alias.
func (s *advisoryStore) byID(ctx context.Context, id domain.AdvisoryID) ([]*domain.Advisory, error) {
	if advs, ok := s.cache[id]; ok {
		return advs, nil
	}
	out, err := s.st.AdvisoryRecords(ctx, id)
	if err != nil {
		return nil, err
	}
	byAlias, err := s.st.AdvisoriesByAlias(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, adv := range byAlias {
		if adv.ID != id {
			out = append(out, adv)
		}
	}
	s.cache[id] = out
	return out, nil
}

// byIDs returns the records with any of the identifiers, without
// duplicates.
func (s *advisoryStore) byIDs(ctx context.Context, ids []domain.AdvisoryID) ([]*domain.Advisory, error) {
	type record struct {
		source string
		id     domain.AdvisoryID
	}
	seen := map[record]bool{}
	var out []*domain.Advisory
	for _, id := range ids {
		advs, err := s.byID(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, adv := range advs {
			if r := (record{adv.Provenance.Source, adv.ID}); !seen[r] {
				seen[r] = true
				out = append(out, adv)
			}
		}
	}
	return out, nil
}

// openStore opens the vulnerability database for lookups. It returns nil
// when the file does not exist.
func (a *app) openStore(ctx context.Context, file string) (*storage.Store, error) {
	st, err := storage.Open(ctx, file, storage.Options{ReadOnly: true})
	switch {
	case errors.Is(err, storage.ErrMissing):
		return nil, nil
	case errors.Is(err, storage.ErrSchemaVersion):
		return nil, exitcode.New(domain.ReasonDBUnverified, fmt.Errorf("%s", a.updateText("scan_err_db_schema", map[string]any{
			"Error": err.Error(),
		})))
	}
	return st, err
}

// explanation is the answer in domain types.
type explanation struct {
	status       string
	records      []*domain.Advisory
	kev          []storage.KEVEntry
	kevAvailable bool
	findings     []domain.Finding
	minimumFixed map[domain.FindingID]string
	undetermined []matching.Undetermined
	notChecked   []matching.NotChecked
	notAffected  []graph.Node
}

// explain selects what the scan and the database say about the query.
// st is nil without a database. The query's identifier is replaced when the
// database knows it under another letter case.
func explain(ctx context.Context, st *storage.Store, q *explainQuery, g *graph.Graph, m *matching.Result, sources *lockintegrity.Sources) (*explanation, error) {
	e := &explanation{minimumFixed: map[domain.FindingID]string{}}
	if m == nil {
		m = &matching.Result{}
	}
	var store *advisoryStore
	if st != nil {
		store = &advisoryStore{st: st, cache: map[domain.AdvisoryID][]*domain.Advisory{}}
		var err error
		if _, e.kevAvailable, err = st.KEVCatalog(ctx); err != nil {
			return nil, err
		}
	}

	if store != nil && q.Kind == queryAdvisory {
		ids := []string{q.ID}
		// Identifiers such as PYSEC-..., GO-... and RUSTSEC-... are
		// published in upper case.
		if upper := strings.ToUpper(q.ID); upper != q.ID && domain.AdvisoryID(q.ID).Kind() == domain.IDKindOther {
			ids = append(ids, upper)
		}
		for _, id := range ids {
			var err error
			if e.records, err = store.byID(ctx, domain.AdvisoryID(id)); err != nil {
				return nil, err
			}
			if len(e.records) > 0 {
				q.ID = id
				break
			}
		}
	}

	for _, f := range m.Findings {
		if string(f.ID) == q.ID || q.matches(f.AdvisoryID, f.Aliases) {
			e.findings = append(e.findings, f)
		}
	}
	inGroup := map[string]bool{}
	for _, f := range e.findings {
		inGroup[f.Package.Key()] = true
	}
	for _, u := range m.Undetermined {
		if q.matches(u.AdvisoryID, u.Aliases) {
			e.undetermined = append(e.undetermined, u)
			inGroup[u.Package.Key()] = true
		}
	}
	if q.Kind == queryFinding && len(e.findings) > 0 && store != nil {
		var err error
		if e.records, err = store.byID(ctx, e.findings[0].AdvisoryID); err != nil {
			return nil, err
		}
	}
	if store != nil {
		for i := range e.findings {
			f := &e.findings[i]
			advs, err := store.byIDs(ctx, append([]domain.AdvisoryID{f.AdvisoryID}, f.Aliases...))
			if err != nil {
				return nil, err
			}
			if v := minimumFixed(f.Package, f.FixedVersions, advs); v != "" {
				e.minimumFixed[f.ID] = v
			}
		}
		kevID := domain.AdvisoryID(q.ID)
		if q.Kind == queryFinding && len(e.findings) > 0 {
			kevID = e.findings[0].AdvisoryID
		}
		var err error
		if e.kev, err = st.KEVForAdvisory(ctx, kevID); err != nil {
			return nil, err
		}
	}

	var active []*domain.Advisory
	for _, r := range e.records {
		if !r.IsWithdrawn() {
			active = append(active, r)
		}
	}
	if q.Kind == queryAdvisory {
		for _, n := range m.NotChecked {
			if slices.ContainsFunc(active, func(r *domain.Advisory) bool { return slices.Contains(n.Advisories, r.ID) }) {
				e.notChecked = append(e.notChecked, n)
			}
		}
		// The matcher decided every other resolved package an active record
		// names, and found it outside of the affected ranges.
		for _, n := range g.Nodes() {
			if !slices.Contains(advisoryEcosystems, n.Package.Ecosystem) {
				continue // Nothing was matched, so nothing was found unaffected.
			}
			if len(matching.ForeignSources(sources, &n.Package)) > 0 {
				continue // Not the published package: the matcher lists it as not checked.
			}
			if matching.Comparable(&n.Package) && !inGroup[n.Key] && slices.ContainsFunc(active, func(r *domain.Advisory) bool {
				return namesPackage(r, &n.Package)
			}) {
				e.notAffected = append(e.notAffected, n)
			}
		}
	}

	switch {
	case len(e.findings) > 0:
		e.status = explainAffected
	case len(e.undetermined) > 0:
		e.status = explainUndetermined
	case len(e.notChecked) > 0:
		e.status = explainNotChecked
	case st == nil:
		e.status = explainNoDatabase
	case len(e.records) == 0:
		e.status = explainUnknown
	case len(active) == 0:
		e.status = explainWithdrawn
	case len(e.notAffected) > 0:
		e.status = explainNotAffected
	default:
		e.status = explainAbsent
	}
	return e, nil
}

// namesPackage reports whether an entry of adv is about p. An entry about
// one action of a repository is not about a project that uses only others.
func namesPackage(adv *domain.Advisory, p *domain.Package) bool {
	return slices.ContainsFunc(adv.Affected, func(af domain.Affected) bool { return matching.Applies(&af, p) })
}

// minimumFixed returns the lowest of the published fixed versions that is
// above the installed version and that no record lists as affected, or ""
// when there is none or the versions cannot be ordered.
func minimumFixed(p *domain.Package, fixed []string, records []*domain.Advisory) string {
	c, err := version.ForEcosystem(p.Ecosystem)
	if err != nil {
		return ""
	}
	best := ""
	for _, v := range fixed {
		if d, err := c.Compare(v, p.Version); err != nil || d <= 0 {
			continue
		}
		if best != "" {
			if d, err := c.Compare(v, best); err != nil || d >= 0 {
				continue
			}
		}
		candidate := *p
		candidate.Version = v
		if !matching.AnyAffects(records, &candidate) {
			best = v
		}
	}
	return best
}

// reasons returns why the answer is not complete: everything that makes
// the scan itself incomplete, plus what is undecided about this advisory.
// Findings are the subject of the question and not a policy verdict, and
// advisories that were not asked about do not matter here.
func (e *explanation) reasons(res *scanner.Result, mo *matchOutcome, q explainQuery, dbFile string, now time.Time) []domain.ExitReason {
	out := res.ExitReasons(now)
	for _, r := range mo.reasons {
		if r.Code != domain.ReasonMatchIncomplete {
			out = append(out, r)
		}
	}
	for _, u := range e.undetermined {
		out = append(out, domain.ExitReason{
			Code: domain.ReasonMatchIncomplete, Subject: string(u.AdvisoryID) + " " + u.Package.PURL.ToString(),
		})
	}
	for _, n := range e.notChecked {
		out = append(out, domain.ExitReason{
			Code: domain.ReasonMatchIncomplete, Subject: q.ID + " " + string(n.Ecosystem) + " " + n.Name,
		})
	}
	switch e.status {
	case explainNoDatabase:
		out = append(out, domain.ExitReason{Code: domain.ReasonDBMissing, Subject: filepath.Base(dbFile)})
	case explainUnknown:
		out = append(out, domain.ExitReason{Code: domain.ReasonLookupNotFound, Subject: q.ID})
	}
	return domain.SortExitReasons(out)
}

func (a *app) runExplain(ctx context.Context, w io.Writer, cmdPath string, q explainQuery, target, dbFlag, output string) error {
	progress := a.startProgress(ctx)
	defer a.status.Stop() // Before any error is printed.
	res, err := a.scanTarget(ctx, cmdPath, target, scanner.Options{Progress: &progress.files})
	if err != nil {
		return err
	}
	progress.packages.Store(int64(res.Graph.Len()))
	mo, err := a.matchScan(ctx, res, dbFlag)
	if err != nil {
		return err
	}
	progress.checking.Store(true)
	file, err := dbPath(dbFlag)
	if err != nil {
		return err
	}
	st, err := a.openStore(ctx, file)
	if err != nil {
		return err
	}
	if st != nil {
		defer st.Close()
	}
	e, err := explain(ctx, st, &q, res.Graph, mo.result, mo.sources)
	if err != nil {
		return err
	}

	now := clock()
	reasons := e.reasons(res, mo, q, file, now)
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	if err := a.setCommands(target, res, mo.remediation); err != nil {
		return err
	}
	rep := newExplainReport(q, target, e, res, mo, &exit, now)
	rep.ConfigWarnings = a.configWarnings()
	if rep.Compromise, err = a.explainCompromise(ctx, target, res, st, e); err != nil {
		return err
	}
	a.status.Stop() // The report may go to the same terminal.
	if output == outputJSON {
		rep.Target = a.reportTarget(target)
		hideCompromisePaths(rep.Compromise, a.targetDir(target), file)
		err = writeSafeJSON(w, rep)
	} else {
		err = a.writeExplainText(w, &rep, res.Graph)
	}
	if err != nil {
		return err
	}
	return a.lookupError(reasons)
}

func newExplainReport(q explainQuery, target string, e *explanation, res *scanner.Result, mo *matchOutcome,
	exit *exitcode.Result, now time.Time) explainReport {
	// The scan report converts the parts that both commands share.
	base := newScanReport(target, res, exit, nil, now)
	base.addMatch(&matchOutcome{db: mo.db, result: &matching.Result{
		Undetermined: e.undetermined, NotChecked: e.notChecked,
	}})
	rep := explainReport{
		Tool: base.Tool, Target: target, Query: q, Status: e.status,
		Advisories: []explainAdvisory{}, KEV: []explainKEV{}, KEVAvailable: e.kevAvailable,
		Findings: []explainFinding{}, Undetermined: base.Undetermined, NotChecked: base.NotChecked,
		NotAffected: []explainNotAffectedPkg{}, NotAvailable: unavailableData,
		Database: base.Database, Coverage: newLookupCoverage(&base), Exit: base.Exit, Attribution: base.Attribution,
	}
	for _, r := range e.records {
		rep.Advisories = append(rep.Advisories, advisoryJSON(r))
	}
	for i := range e.kev {
		k := &e.kev[i]
		rep.KEV = append(rep.KEV, explainKEV{CVE: string(k.CVE), scanKEV: scanKEV{
			DateAdded: k.DateAdded.UTC().Format(time.DateOnly), DueDate: k.DueDate.UTC().Format(time.DateOnly),
			RansomwareUse: string(k.RansomwareUse),
		}})
	}
	counted := map[string]lookupPaths{}
	for i := range e.findings {
		key := e.findings[i].Package.Key()
		lp, ok := counted[key]
		if !ok {
			lp = newLookupPaths(res.Graph, key, matching.MaxPaths)
			counted[key] = lp
		}
		depth, _ := res.Graph.Depth(key)
		rep.Findings = append(rep.Findings, explainFinding{
			scanFinding: findingJSON(checkAdvisory, &e.findings[i], res.Graph, nil), MinimumFixed: e.minimumFixed[e.findings[i].ID], Depth: depth,
			PathsTotal: lp.PathsTotal, PathsTotalExact: lp.PathsTotalExact,
		})
	}
	rep.Remediations = remediationsJSON(mo, e.findings)
	for _, n := range e.notAffected {
		p := explainNotAffectedPkg{Package: packageJSON(&n.Package), Locations: []scanLocation{}, UpperBounds: []explainUpperBound{}, SetAside: []string{}, SameFile: []string{}}
		for _, u := range matching.BoundedOut(e.records, &n.Package) {
			p.UpperBounds = append(p.UpperBounds, explainUpperBound{
				AdvisoryID: string(u.AdvisoryID), Source: u.Source, Range: u.Range, UpperBound: u.UpperBound,
				Field: matching.UpperBoundSource,
			})
		}
		if mo.result != nil {
			p.SetAside = setAsideOf(mo.result.SetAside, n.Key, e.records)
			p.SameFile = append(p.SameFile, sameFileOf(mo.result.Archives, n.Key, e.records)...)
		}
		for _, l := range n.Package.Locations {
			p.Locations = append(p.Locations, scanLocation{Path: l.Path, Line: l.Line})
		}
		rep.NotAffected = append(rep.NotAffected, p)
	}
	for _, r := range res.Unresolved() {
		if r.Name == "" && slices.ContainsFunc(e.records, func(adv *domain.Advisory) bool {
			return slices.ContainsFunc(adv.Affected, func(af domain.Affected) bool { return af.Ecosystem == r.Ecosystem })
		}) {
			rep.Unnamed++
		}
	}
	return rep
}

// sameFileOf returns the identifiers of the records for whose package file the
// project has the hash in the package with the key.
func sameFileOf(r *matching.Archives, key string, records []*domain.Advisory) []string {
	var out []string
	if r == nil {
		return nil
	}
	for i := range r.Matches {
		m := &r.Matches[i]
		id := string(m.Recorded.Advisory.ID)
		if m.Package.Key() == key && !slices.Contains(out, id) &&
			slices.ContainsFunc(records, func(r *domain.Advisory) bool { return string(r.ID) == id }) {
			out = append(out, id)
		}
	}
	return out
}

// setAsideOf returns the identifiers of the records whose git range was set
// aside for the package with the key.
func setAsideOf(list []matching.SetAside, key string, records []*domain.Advisory) []string {
	out := []string{}
	for i := range list {
		if list[i].Package.Key() != key {
			continue
		}
		for _, id := range list[i].Advisories {
			if slices.ContainsFunc(records, func(r *domain.Advisory) bool { return r.ID == id }) {
				out = append(out, string(id))
			}
		}
	}
	return out
}

func advisoryJSON(r *domain.Advisory) explainAdvisory {
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	out := explainAdvisory{
		ID: string(r.ID), Aliases: ids(r.Aliases), Summary: r.Summary, Malicious: r.IsMalicious(),
		Published: at(r.Published), Modified: at(r.Modified), Withdrawn: at(r.Withdrawn),
		Source: r.Provenance.Source, URL: r.Provenance.URL, FetchedAt: at(r.Provenance.FetchedAt),
		License: r.DataLicense, Affected: []explainAffectedPkg{},
	}
	// A record often has one affected entry per release line of a package.
	index := map[string]int{}
	for i := range r.Affected {
		af := &r.Affected[i]
		key := string(af.Ecosystem) + "\x00" + af.Name
		j, ok := index[key]
		if !ok {
			j = len(out.Affected)
			index[key] = j
			out.Affected = append(out.Affected, explainAffectedPkg{
				Ecosystem: string(af.Ecosystem), Name: af.Name, FixedVersions: []string{}, FixCommits: []scanFixCommit{},
			})
		}
		for _, v := range af.FixedVersions() {
			if !slices.Contains(out.Affected[j].FixedVersions, v) {
				out.Affected[j].FixedVersions = append(out.Affected[j].FixedVersions, v)
			}
		}
		for _, c := range fixCommitsJSON(af.FixCommits()) {
			if !slices.Contains(out.Affected[j].FixCommits, c) {
				out.Affected[j].FixCommits = append(out.Affected[j].FixCommits, c)
			}
		}
	}
	return out
}

var (
	explainStatusKeys = map[string]string{
		explainAffected:     "explain_result_affected",
		explainUndetermined: "explain_result_undetermined",
		explainNotChecked:   "explain_result_not_checked",
		explainNoDatabase:   "explain_result_no_database",
		explainUnknown:      "explain_result_unknown",
		explainWithdrawn:    "explain_result_withdrawn",
		explainNotAffected:  "explain_result_not_affected",
		explainAbsent:       "explain_result_package_absent",
	}
	confidenceKeys = map[domain.ConfidenceLevel]string{
		domain.ConfidenceNotAvailable: "explain_confidence_not_available",
		domain.ConfidenceLow:          "explain_confidence_low",
		domain.ConfidenceMedium:       "explain_confidence_medium",
		domain.ConfidenceHigh:         "explain_confidence_high",
	}
)

func (a *app) writeExplainText(w io.Writer, rep *explainReport, g *graph.Graph) error {
	var b strings.Builder
	b.WriteString(a.loc.T("explain_title", map[string]any{"ID": quote(rep.Query.ID)}) + "\n\n")
	fields := []textField{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		a.coverageField(rep.Coverage),
	}
	if rep.Database.Status != dbNotNeeded {
		fields = append(fields, textField{a.loc.T("scan_label_database"), a.databaseText(rep.Database, 0)})
	}
	writeFields(&b, "", fields)

	a.writeAdvisories(&b, rep)

	// The same package in several files differs only by file and finding ID.
	var groups [][]*explainFinding
	index := map[string]int{}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		key := f.AdvisoryID + " " + f.Package.PURL
		j, ok := index[key]
		if !ok {
			j = len(groups)
			index[key] = j
			groups = append(groups, nil)
		}
		groups[j] = append(groups[j], f)
	}
	n := a.listLimit(len(groups))
	for _, grp := range groups[:n] {
		a.writeExplainFinding(&b, rep, grp, g)
	}
	a.writeMore(&b, "", len(groups)-n)
	a.writeRemediationText(&b, rep.Remediations, a.cfg.MinimumReleaseAge.Text)
	a.writeOtherPackages(&b, rep)
	a.writeCompromiseText(&b, rep.Compromise, true)
	a.writeGaps(&b, rep.Coverage)

	b.WriteString("\n")
	key := explainStatusKeys[rep.Status]
	if rep.Status == explainUnknown && rep.Query.Kind == queryFinding {
		key = "explain_result_unknown_finding"
	}
	if unknown, _ := splitNotChecked(rep.NotChecked); rep.Status == explainNotChecked && len(unknown) == 0 {
		key = "explain_result_other_source"
	}
	text := a.loc.T
	if key == "explain_result_no_database" {
		text = a.updateText
	}
	result := text(key, map[string]any{"ID": quote(rep.Query.ID), "Count": len(groups)})
	if a.colorOut && rep.Status == explainAffected {
		result = console.Red(result)
	}
	b.WriteString(result + "\n")
	if rep.Coverage.Files == 0 {
		b.WriteString(a.warn(a.loc.T("lookup_nothing_scanned")) + "\n")
	}
	if rep.Unnamed > 0 {
		b.WriteString(a.warn(a.loc.T("lookup_unnamed", map[string]any{"Count": rep.Unnamed})) + "\n")
	}
	a.writeExcludedNote(&b, rep.Coverage)
	var coverage, database bool
	for _, r := range rep.Exit.Reasons {
		switch r.Code {
		case domain.ReasonMatchIncomplete, domain.ReasonLookupNotFound:
		case domain.ReasonDBMissing, domain.ReasonDBStale:
			database = true
		default:
			coverage = true
		}
	}
	if coverage {
		b.WriteString(a.warn(a.loc.T("lookup_incomplete_coverage")) + "\n")
	}
	if rep.Status != explainNoDatabase && (database || rep.Database.Status == dbStale) {
		b.WriteString(a.warn(a.updateText("explain_incomplete_database")) + "\n")
	}
	return a.finishText(w, &b)
}

// writeAdvisories describes the database records of the identifier.
func (a *app) writeAdvisories(b *strings.Builder, rep *explainReport) {
	n := a.listLimit(len(rep.Advisories))
	for _, adv := range rep.Advisories[:n] {
		head := a.loc.T("explain_advisory", map[string]any{"ID": quote(adv.ID)})
		if len(adv.Aliases) > 0 {
			head += " (" + a.loc.T("scan_finding_aliases", map[string]any{"Aliases": quote(strings.Join(adv.Aliases, ", "))}) + ")"
		}
		b.WriteString("\n" + head + "\n")
		var fields []textField
		if adv.Summary != "" {
			fields = append(fields, textField{a.loc.T("explain_label_summary"), prose(adv.Summary)})
		}
		if adv.Withdrawn != nil {
			fields = append(fields, textField{a.loc.T("explain_label_withdrawn"), adv.Withdrawn.Format(time.DateOnly)})
		}
		source := quote(cmp.Or(adv.Source, a.loc.T("lookup_scope_unknown")))
		if adv.FetchedAt != nil {
			source += " " + a.loc.T("explain_fetched", map[string]any{"Time": adv.FetchedAt.Format("2006-01-02 15:04") + " UTC"})
		}
		fields = append(fields, textField{a.loc.T("explain_label_source"), source})
		writeFields(b, "  ", fields)
		// The packages are in the findings when the project is affected.
		if len(rep.Findings) > 0 {
			continue
		}
		b.WriteString("  " + a.loc.T("explain_affects_heading") + "\n")
		m := a.listLimit(len(adv.Affected))
		for _, af := range adv.Affected[:m] {
			fixed := a.loc.T("scan_finding_no_fix")
			if len(af.FixedVersions) > 0 {
				fixed = a.loc.T("scan_finding_fixed", map[string]any{"Versions": quote(strings.Join(af.FixedVersions, ", "))})
			}
			fmt.Fprintf(b, "    %s (%s), %s\n", quote(af.Name), quote(af.Ecosystem), fixed)
			if text := a.fixCommitsText(af.FixCommits); text != "" {
				b.WriteString("      " + text + "\n")
			}
		}
		a.writeMore(b, "    ", len(adv.Affected)-m)
	}
	a.writeMore(b, "", len(rep.Advisories)-n)
	if len(rep.Findings) == 0 && len(rep.KEV) > 0 {
		b.WriteString("\n")
		for _, k := range rep.KEV {
			writeFields(b, "", []textField{{"CISA KEV", quote(k.CVE) + ", " + a.kevText(&k.scanKEV)}})
		}
	}
}

func (a *app) kevText(k *scanKEV) string {
	key := a.loc.T("explain_kev_ransomware_unknown")
	if k.RansomwareUse == string(domain.RansomwareKnown) {
		key = a.loc.T("explain_kev_ransomware_known")
	}
	return a.loc.T("explain_kev_listed", map[string]any{"Added": k.DateAdded, "Due": k.DueDate}) + "; " + key
}

// writeOtherPackages lists the packages of the project that the advisory
// names and that are not findings.
func (a *app) writeOtherPackages(b *strings.Builder, rep *explainReport) {
	if len(rep.Undetermined) > 0 {
		b.WriteString("\n" + a.loc.T("scan_undetermined_heading") + "\n")
		n := a.listLimit(len(rep.Undetermined))
		for _, u := range rep.Undetermined[:n] {
			fmt.Fprintf(b, "  %s %s (%s)\n", quote(u.Package.Name), quote(u.Package.Version), u.Package.Ecosystem)
			for _, is := range u.Issues {
				b.WriteString("    " + prose(is) + "\n")
			}
		}
		a.writeMore(b, "  ", len(rep.Undetermined)-n)
	}
	unknown, foreign := splitNotChecked(rep.NotChecked)
	for i, list := range [][]scanNotChecked{unknown, foreign} {
		if len(list) == 0 {
			continue
		}
		b.WriteString("\n" + a.loc.T([]string{"explain_not_checked_heading", "explain_other_source_heading"}[i]) + "\n")
		n := a.listLimit(len(list))
		for _, c := range list[:n] {
			fmt.Fprintf(b, "  %s (%s) %s\n", quote(strings.TrimSpace(c.Name+" "+c.Declared)), c.Ecosystem, location(c.Path, c.Line))
			if text := a.refText(c); text != "" {
				b.WriteString("    " + text + "\n")
			}
		}
		a.writeMore(b, "  ", len(list)-n)
	}
	if len(rep.NotAffected) > 0 {
		b.WriteString("\n" + a.loc.T("explain_not_affected_heading") + "\n")
		n := a.listLimit(len(rep.NotAffected))
		for _, p := range rep.NotAffected[:n] {
			var files []string
			for _, l := range p.Locations {
				files = append(files, location(l.Path, l.Line))
			}
			m := a.listLimit(len(files))
			fmt.Fprintf(b, "  %s %s (%s) %s\n", quote(p.Package.Name), quote(p.Package.Version), p.Package.Ecosystem, strings.Join(files[:m], ", "))
			a.writeMore(b, "    ", len(files)-m)
			for _, u := range p.UpperBounds {
				b.WriteString("    " + a.warn(a.loc.T("explain_upper_bound", map[string]any{
					"Advisory": quote(u.AdvisoryID), "Source": quote(u.Source), "Range": prose(rangeText(u.Range)),
					"Bound": quote(u.UpperBound), "Field": u.Field,
				})) + "\n")
			}
			if len(p.SameFile) > 0 {
				b.WriteString("    " + a.warn(a.loc.T("archives_explain_same_file", map[string]any{
					"Advisories": quote(strings.Join(p.SameFile, ", ")),
				})) + "\n")
			}
			if len(p.SetAside) > 0 {
				b.WriteString("    " + a.loc.T("explain_git_ranges_set_aside", map[string]any{
					"Advisories": quote(strings.Join(p.SetAside, ", ")),
				}) + "\n")
			}
		}
		a.writeMore(b, "  ", len(rep.NotAffected)-n)
	}
}

// writeExplainFinding explains one affected package; grp holds its
// findings, one per file.
func (a *app) writeExplainFinding(b *strings.Builder, rep *explainReport, grp []*explainFinding, g *graph.Graph) {
	f := grp[0]
	fmt.Fprintf(b, "\n%s %s %s (%s)\n", a.riskTag(f.Risk.Level), quote(f.Package.Name), quote(f.Package.Version), f.Package.Ecosystem)
	if f.Risk.Malicious {
		b.WriteString("  " + a.warn(a.loc.T("scan_finding_malicious")) + "\n")
	}
	vuln := quote(f.AdvisoryID)
	if len(f.Aliases) > 0 {
		vuln += " (" + a.loc.T("scan_finding_aliases", map[string]any{"Aliases": quote(strings.Join(f.Aliases, ", "))}) + ")"
	}
	fixed := a.loc.T("scan_finding_no_fix")
	if len(f.FixedVersions) > 0 {
		all := quote(strings.Join(f.FixedVersions, ", "))
		if f.MinimumFixed != "" {
			fixed = a.loc.T("explain_fixed_minimum", map[string]any{"Minimum": quote(f.MinimumFixed), "Versions": all})
		} else {
			fixed = a.loc.T("explain_fixed_unordered", map[string]any{"Versions": all})
		}
	}
	writeFields(b, "  ", []textField{
		{a.loc.T("explain_label_vulnerability"), vuln},
		{a.loc.T("lookup_label_purl"), quote(f.Package.PURL)},
		{a.loc.T("lookup_label_relationship"), a.relationshipText(domain.Relationship(f.Package.Relationship), domain.Scope(f.Package.Scope), f.Depth)},
		{a.loc.T("explain_label_fixed"), fixed},
	})
	if text := a.fixCommitsText(f.FixCommits); text != "" {
		b.WriteString("  " + text + "\n")
	}

	b.WriteString("\n  " + a.loc.T("explain_why_heading") + "\n")
	for _, line := range append(a.archiveEvidenceText(f.Evidence), a.evidenceText(f)...) {
		b.WriteString("    ✓ " + line + "\n")
	}
	n := a.listLimit(len(grp))
	perFile := slices.ContainsFunc(grp, func(x *explainFinding) bool { return x.Relationship != f.Package.Relationship })
	for _, x := range grp[:n] {
		key := "explain_evidence_origin"
		if f.Package.Ecosystem == string(domain.EcosystemGitHubActions) {
			key = "explain_evidence_origin_tag"
		}
		if len(a.archiveEvidenceText(x.Evidence)) > 0 {
			key = "archives_explain_origin"
		}
		b.WriteString("    ✓ " + a.loc.T(key, map[string]any{
			"File": location(x.Location.Path, x.Location.Line), "Finding": x.ID,
		}) + "\n")
		if perFile {
			b.WriteString("      " + a.loc.T("lookup_rel_in_file", map[string]any{
				"Relationship": a.loc.T(relationshipKeys[domain.Relationship(x.Relationship)]),
			}) + "\n")
		}
		for _, e := range x.Evidence {
			if kind := e.Facts["source_kind"]; domain.EvidenceKind(e.Kind) == domain.EvidenceVersionOrigin && kind != "" {
				b.WriteString("      " + a.warn(a.loc.T("explain_other_source", map[string]any{"Source": a.sourceText(kind, e.Facts["source"])})) + "\n")
			}
		}
	}
	a.writeMore(b, "    ", len(grp)-n)

	b.WriteString("\n")
	a.writePaths(b, "  ", g, rep.Target, lookupPaths{Paths: f.Paths, PathsTotal: f.PathsTotal, PathsTotalExact: f.PathsTotalExact})
	a.writeRiskContext(b, f)

	b.WriteString("\n  " + a.loc.T("explain_confidence_heading") + "\n")
	conf := func(l domain.ConfidenceLevel) string { return a.loc.T(confidenceKeys[l]) }
	writeFields(b, "    ", []textField{
		{a.loc.T("explain_confidence_package"), conf(f.Confidence.PackageIdentification)},
		{a.loc.T("explain_confidence_match"), conf(f.Confidence.VulnerabilityMatch)},
		{a.loc.T("explain_confidence_version"), conf(f.Confidence.AffectedVersion)},
		{a.loc.T("explain_confidence_reachability"), conf(f.Confidence.Reachability)},
		{a.loc.T("explain_confidence_remediation"), conf(f.Confidence.Remediation)},
	})
}

// evidenceText renders the evidence that comes from the advisories: first
// the ranges, then the package identity, then the sources.
func (a *app) evidenceText(f *explainFinding) []string {
	var ranges, identity, sources []string
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, e := range f.Evidence {
		data := map[string]any{"Advisory": quote(e.Facts["advisory"])}
		switch domain.EvidenceKind(e.Kind) {
		case domain.EvidenceVersionInRange:
			data["Version"] = quote(e.Facts["installed"])
			build := ""
			if release := e.Facts["build_of"]; release != "" {
				data["Version"] = quote(release)
				build = "; " + a.loc.T("explain_evidence_build", map[string]any{"Version": quote(e.Facts["installed"]), "Release": quote(release)})
			}
			if e.Facts["range_type"] == "versions" {
				key := "explain_evidence_listed"
				if build != "" {
					key = "explain_evidence_listed_release"
				}
				add(&ranges, a.loc.T(key, data)+build)
				continue
			}
			data["Range"] = prose(rangeText(e.Facts["range"]))
			key := "explain_evidence_range"
			if build != "" {
				key = "explain_evidence_range_release"
			}
			line := a.loc.T(key, data) + build
			if bound := e.Facts["upper_bound"]; bound != "" {
				line += "; " + a.loc.T("explain_evidence_bound", map[string]any{"Bound": quote(bound), "Field": quote(e.Facts["upper_bound_source"])})
			}
			add(&ranges, line)
		case domain.EvidencePackageIdentity:
			data["Name"], data["Ecosystem"] = quote(e.Facts["name"]), quote(e.Facts["ecosystem"])
			add(&identity, a.loc.T("explain_evidence_identity", data))
		case domain.EvidenceAdvisorySource:
			data["Source"] = quote(e.Source)
			line := a.loc.T("explain_evidence_source", data)
			if e.ObservedAt != nil {
				line += " " + a.loc.T("explain_fetched", map[string]any{"Time": e.ObservedAt.Format("2006-01-02 15:04") + " UTC"})
			}
			add(&sources, line)
		}
	}
	return slices.Concat(ranges, identity, sources)
}

// rangeText turns the recorded events of a range, for example "introduced
// 1.0.0, fixed 1.2.8", into ">=1.0.0, <1.2.8". Several affected intervals
// are separated by "||". A range with other events is returned as recorded.
func rangeText(s string) string {
	var b strings.Builder
	for i, part := range strings.Split(s, ", ") {
		event, v, _ := strings.Cut(part, " ")
		op, sep := "", ", "
		switch event {
		case "introduced":
			op, sep = ">=", " || "
		case "fixed":
			op = "<"
		case "last_affected":
			op = "<="
		default:
			return s
		}
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(op + v)
	}
	return b.String()
}

// writeRiskContext shows the risk signals and says which are not
// available.
func (a *app) writeRiskContext(b *strings.Builder, f *explainFinding) {
	b.WriteString("\n  " + a.loc.T("explain_risk_heading") + "\n")
	fields := []textField{{a.loc.T("explain_label_level"), a.loc.T("explain_risk_level", map[string]any{
		"Level": a.loc.T(riskKeys[f.Risk.Level]), "Model": f.Risk.Model, "Rules": strings.Join(f.Risk.Rules, ", "),
	})}}
	scored := false
	var stated []textField
	for _, e := range f.Evidence {
		if domain.EvidenceKind(e.Kind) != domain.EvidenceSeverity {
			continue
		}
		if e.Facts["type"] == domain.SeverityTypePublisher {
			key := "explain_publisher_rating"
			if e.Facts["rating"] == domain.RatingUnknown.String() {
				key = "explain_publisher_rating_unknown"
			}
			stated = append(stated, textField{a.loc.T("explain_label_publisher"), a.loc.T(key, map[string]any{
				"Published": quote(e.Facts["published"]), "Advisory": quote(e.Facts["advisory"]),
			})})
			continue
		}
		scored = true
		data := map[string]any{
			"Score": quote(e.Facts["score"]), "Version": quote(cmp.Or(e.Facts["version"], e.Facts["type"])),
			"Vector": quote(e.Facts["vector"]), "Advisory": quote(e.Facts["advisory"]), "Error": prose(e.Facts["error"]),
		}
		var text string
		switch {
		case e.Facts["score"] == "":
			text = a.loc.T("explain_cvss_unscored", data)
		case e.Facts["computed"] == "true":
			text = a.loc.T("explain_cvss_computed", data)
		default:
			text = a.loc.T("explain_cvss_published", data)
		}
		fields = append(fields, textField{"CVSS", text})
	}
	if !scored {
		fields = append(fields, textField{"CVSS", a.loc.T("explain_cvss_none")})
	}
	fields = append(fields, stated...)
	kev := a.loc.T("explain_kev_not_listed")
	switch {
	case f.Risk.KEV != nil:
		kev = a.kevText(f.Risk.KEV)
	case slices.Contains(f.Risk.Rules, risk.RuleKEVUnavailable):
		kev = a.updateText("explain_kev_unavailable")
	}
	fields = append(fields,
		textField{"EPSS", a.loc.T("explain_epss_unavailable")},
		textField{"CISA KEV", kev},
		textField{a.loc.T("explain_label_reachability"), a.loc.T("explain_reachability_unavailable")},
		textField{a.loc.T("explain_label_provenance"), a.loc.T("explain_provenance_unavailable")},
	)
	writeFields(b, "    ", fields)
}
