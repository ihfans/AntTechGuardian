// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"slices"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// responseURL is the incident response guide named in the JSON report.
const responseURL = "https://github.com/ihfans/AntTechGuardian/blob/main/docs/incident-response.md"

// Where a list or an environment comes from.
const (
	basisGeneral    = "general"
	basisText       = compromise.BasisText
	basisRepository = "repository"
)

// Environments in which a malicious package may have run.
const (
	envDeveloper  = "developer_machines"
	envCI         = "ci_runners"
	envContainers = "container_images"
	envDeployed   = "deployed_systems"
)

// scanCompromise is the guidance for malicious packages. It only adds
// information: it never changes findings or the exit code.
type scanCompromise struct {
	Guides []scanGuide `json:"guides"`
	// GeneralSecrets are the kinds of secrets commonly within reach of
	// malware; general advice, not a statement about a package.
	GeneralSecrets []string   `json:"general_secrets"`
	Search         scanSearch `json:"search"`
	// InstalledSearch describes the search for installed copies.
	InstalledSearch scanInstalledSearch `json:"installed_search"`
	// RemovalIsEnough is always false.
	RemovalIsEnough bool   `json:"removal_is_enough"`
	ResponseURL     string `json:"response_url"`
	// Error is set when the advisory records could not be read, so the
	// guides hold general advice only.
	Error string `json:"error,omitempty"`
}

// scanSearch describes the search for indicators in the scan target.
type scanSearch struct {
	// Status is complete, incomplete or failed.
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	Files  int    `json:"files"`
	Hashed int    `json:"hashed"`
	Unread int    `json:"unread"`
	// ExcludedSearched is true when the search also covered paths that were
	// left out of the scan.
	ExcludedSearched bool `json:"excluded_searched,omitempty"`
}

const (
	searchComplete   = "complete"
	searchIncomplete = "incomplete"
	searchFailed     = "failed"
	searchNone       = "not_supported"
)

// scanInstalledSearch says where installed copies were searched for.
type scanInstalledSearch struct {
	// Status is complete, incomplete, failed, or not_supported when no
	// package is of an ecosystem for which copies are searched.
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	// NodeModules and SitePackages count directories, Packages the packages
	// in them.
	NodeModules  int `json:"node_modules"`
	SitePackages int `json:"site_packages"`
	Packages     int `json:"packages"`
	// Unread counts what may hold a copy but was not looked at. UnreadPaths
	// lists the first ones.
	Unread      int              `json:"unread"`
	UnreadPaths []scanUnreadPath `json:"unread_paths"`
	// Limit is set when the search ended early.
	Limit string `json:"limit,omitempty"`
}

type scanUnreadPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// scanInstalled holds the installed copies of the package of a guide.
type scanInstalled struct {
	// Searched is false when copies of such packages are not searched for or
	// the search failed.
	Searched bool       `json:"searched"`
	Copies   []scanCopy `json:"copies"`
	// CopiesOmitted counts the copies that a very long list leaves out.
	CopiesOmitted int `json:"copies_omitted,omitempty"`
}

type scanCopy struct {
	Path string `json:"path"`
	Name string `json:"name"`
	// Version is empty when it could not be read.
	Version string `json:"version"`
	Status  string `json:"status"`
	Basis   string `json:"basis"`
	// Advisory lists the version of a malicious copy.
	Advisory string `json:"advisory,omitempty"`
	// OtherName is the name in the package.json when it is not Name.
	OtherName string `json:"other_name,omitempty"`
}

// scanArchive compares the hash in a lockfile with the hashes of malicious
// package files in the advisory.
type scanArchive struct {
	Path      string `json:"path"`
	Status    string `json:"status"`
	Algorithm string `json:"algorithm,omitempty"`
	Digest    string `json:"digest,omitempty"`
	File      string `json:"file,omitempty"`
	Advisory  string `json:"advisory,omitempty"`
}

type scanGuide struct {
	Advisories []string `json:"advisories"`
	// Package is absent and FindingIDs empty when the scan did not find the
	// package.
	Package      *scanPackage      `json:"package,omitempty"`
	FindingIDs   []string          `json:"finding_ids"`
	Lockfiles    []scanExposure    `json:"lockfiles"`
	Environments []scanEnvironment `json:"environments"`
	Secrets      scanSecrets       `json:"secrets"`
	Behaviors    []scanStatement   `json:"behaviors"`
	Indicators   scanIndicators    `json:"indicators"`
	Installed    scanInstalled     `json:"installed"`
	// Archives has an entry for each of Lockfiles.
	Archives []scanArchive `json:"archives"`
}

type scanExposure struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Introduced is the oldest commit that added the version.
	Introduced    *scanCommit `json:"introduced,omitempty"`
	Introductions int         `json:"introductions"`
	LockfileAdded bool        `json:"lockfile_added"`
	// PresentBy is the oldest examined commit with the version when the
	// date of its introduction is unknown.
	PresentBy         *scanCommit `json:"present_by,omitempty"`
	HistoryIncomplete string      `json:"history_incomplete,omitempty"`
	CommitsExamined   int         `json:"commits_examined"`
}

type scanCommit struct {
	Commit      string    `json:"commit"`
	CommittedAt time.Time `json:"committed_at"`
	AuthoredAt  time.Time `json:"authored_at"`
}

type scanEnvironment struct {
	Kind string `json:"kind"`
	// Basis is repository when Files show the environment, else general.
	Basis string   `json:"basis"`
	Files []string `json:"files"`
}

type scanSecrets struct {
	// Basis is advisory_text when Items were concluded from the text of an
	// advisory, and general when the text names no kind of secret.
	Basis string          `json:"basis"`
	Items []scanStatement `json:"items"`
}

type scanStatement struct {
	Kind     string `json:"kind"`
	Advisory string `json:"advisory"`
	Excerpt  string `json:"excerpt"`
}

type scanIndicators struct {
	Checked []scanIndicator `json:"checked"`
	Matches []scanMatch     `json:"matches"`
	// NotCheckable are recorded indicators a directory cannot show.
	NotCheckable scanElsewhere `json:"not_checkable"`
	// RecordIncomplete is true when recorded indicators may be missing
	// from Checked.
	RecordIncomplete bool `json:"record_incomplete"`
}

type scanIndicator struct {
	Type      string `json:"type"`
	Algorithm string `json:"algorithm,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Path      string `json:"path,omitempty"`
	Basis     string `json:"basis"`
	Advisory  string `json:"advisory"`
	Source    string `json:"source,omitempty"`
}

type scanMatch struct {
	Path      string        `json:"path"`
	Indicator scanIndicator `json:"indicator"`
}

type scanElsewhere struct {
	HostPaths []string `json:"host_paths"`
	Domains   int      `json:"domains"`
	IPs       int      `json:"ips"`
	URLs      int      `json:"urls"`
}

func isMaliciousFinding(f domain.Finding) bool { return f.Kind == domain.FindingMalicious }

// scanCompromise returns the guidance for the malicious packages of a scan,
// or nil when there are none.
func (a *app) scanCompromise(ctx context.Context, target string, res *scanner.Result, mo *matchOutcome) (*scanCompromise, error) {
	if mo.result == nil || !slices.ContainsFunc(mo.result.Findings, isMaliciousFinding) {
		return nil, nil
	}
	st, err := a.openStore(ctx, mo.db.Path)
	if st != nil {
		defer st.Close()
	}
	return a.compromiseFor(ctx, target, res, st, err, mo.result.Findings, nil)
}

// explainCompromise returns the guidance for an explained advisory. It is
// also given when the project does not contain the package now, because it
// may have been installed before.
func (a *app) explainCompromise(ctx context.Context, target string, res *scanner.Result, st *storage.Store, e *explanation) (*scanCompromise, error) {
	var advisories []domain.AdvisoryID
	for _, r := range e.records {
		if r.IsMalicious() && !r.IsWithdrawn() {
			if !slices.Contains(advisories, r.ID) {
				advisories = append(advisories, r.ID)
			}
		}
	}
	if !slices.ContainsFunc(e.findings, isMaliciousFinding) && len(advisories) == 0 {
		return nil, nil
	}
	return a.compromiseFor(ctx, target, res, st, nil, e.findings, advisories)
}

// maliciousRecords returns the active malicious package records with one of
// the identifiers, and only those that name pkg or one of also when pkg is
// given.
func maliciousRecords(ctx context.Context, store *advisoryStore, ids []domain.AdvisoryID, pkg *domain.Package, also []compromise.Name) ([]compromise.Record, error) {
	advs, err := store.byIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	var out []compromise.Record
	for _, adv := range advs {
		if !adv.IsMalicious() || adv.IsWithdrawn() || pkg != nil && !namesPackage(adv, pkg) && !namesAny(adv, also) {
			continue
		}
		raw, err := store.st.RawAdvisory(ctx, adv.Provenance.Source, adv.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, compromise.Record{Advisory: adv, Raw: raw})
	}
	return out, nil
}

// namesAny reports whether an entry of adv is about one of the packages.
func namesAny(adv *domain.Advisory, names []compromise.Name) bool {
	return slices.ContainsFunc(adv.Affected, func(af domain.Affected) bool {
		return slices.ContainsFunc(names, func(n compromise.Name) bool { return n.Ecosystem == af.Ecosystem && n.Name == af.Name })
	})
}

// compromiseFor builds the guidance for the malicious findings and, when
// there are none, for the given advisory records alone. storeErr is the
// error of opening the database. The only error returned is that of a
// cancelled context.
func (a *app) compromiseFor(ctx context.Context, target string, scan *scanner.Result, st *storage.Store, storeErr error,
	findings []domain.Finding, advisories []domain.AdvisoryID) (*scanCompromise, error) {
	rep := &scanCompromise{
		Guides: []scanGuide{}, GeneralSecrets: compromise.GeneralSecrets, ResponseURL: responseURL,
	}
	var store *advisoryStore
	if st != nil {
		store = &advisoryStore{st: st, cache: map[domain.AdvisoryID][]*domain.Advisory{}}
	}
	load := func(ids []domain.AdvisoryID, pkg *domain.Package, also []compromise.Name) []compromise.Record {
		err := storeErr
		var recs []compromise.Record
		if store != nil {
			recs, err = maliciousRecords(ctx, store, ids, pkg, also)
		}
		if err != nil {
			rep.Error = err.Error()
			a.logger.Warn("advisory records for the guidance could not be read", "error", err)
		}
		return recs
	}

	var subjects []compromise.Subject
	index := map[string]int{}
	for i := range findings {
		f := &findings[i]
		if !isMaliciousFinding(*f) {
			continue
		}
		key := string(f.AdvisoryID) + " " + f.Package.PURL.ToString()
		j, ok := index[key]
		if !ok {
			j = len(subjects)
			index[key] = j
			all := append([]domain.AdvisoryID{f.AdvisoryID}, f.Aliases...)
			p := packageJSON(f.Package)
			also := recordedAs(f)
			subjects = append(subjects, compromise.Subject{Package: f.Package, Records: load(all, f.Package, also), RecordedAs: also})
			rep.Guides = append(rep.Guides, scanGuide{Advisories: ids(all), Package: &p})
		}
		rep.Guides[j].FindingIDs = append(rep.Guides[j].FindingIDs, string(f.ID))
		if !slices.Contains(subjects[j].Lockfiles, f.Location.Path) {
			subjects[j].Lockfiles = append(subjects[j].Lockfiles, f.Location.Path)
		}
	}
	if len(subjects) == 0 {
		subjects = append(subjects, compromise.Subject{Records: load(advisories, nil, nil)})
		rep.Guides = append(rep.Guides, scanGuide{Advisories: ids(advisories), FindingIDs: []string{}})
	}

	var excluded func(string) bool
	if len(scan.Exclusions) > 0 {
		excluded = scan.Excluded
	}
	res, err := compromise.Build(ctx, a.targetDir(target), subjects, excluded)
	if err != nil {
		return nil, err
	}
	rep.Search = searchJSON(res)
	rep.InstalledSearch = installedJSON(res)
	rep.Search.ExcludedSearched = res.Search != nil && scan.ExclusionsApplied()
	for i := range res.Guides {
		fillGuide(&rep.Guides[i], &res.Guides[i], subjects[i].Package, res.Search)
		rep.Guides[i].Installed.Searched = res.Installed != nil && subjects[i].CanBeInstalled()
		if len(subjects[i].Records) == 0 {
			rep.Guides[i].Indicators.RecordIncomplete = true
		}
	}
	return rep, nil
}

func searchJSON(res *compromise.Result) scanSearch {
	s := res.Search
	if s == nil {
		return scanSearch{Status: searchFailed, Error: res.SearchError}
	}
	out := scanSearch{Status: searchComplete, Files: s.Files, Hashed: s.Hashed, Unread: s.Unread}
	if s.Incomplete || s.Unread > 0 {
		out.Status = searchIncomplete
	}
	return out
}

func installedJSON(res *compromise.Result) scanInstalledSearch {
	out := scanInstalledSearch{Status: searchNone, UnreadPaths: []scanUnreadPath{}}
	s := res.Installed
	switch {
	case res.InstalledError != "":
		out.Status, out.Error = searchFailed, res.InstalledError
	case s != nil:
		out.Status = searchComplete
		if !s.Complete() {
			out.Status = searchIncomplete
		}
		out.NodeModules, out.SitePackages, out.Packages = s.NodeModules, s.Python, s.Packages
		out.Unread, out.Limit = s.UnreadCount, s.Limit
		for _, u := range s.Unread {
			out.UnreadPaths = append(out.UnreadPaths, scanUnreadPath{Path: u.Path, Reason: u.Reason})
		}
	}
	return out
}

func fillGuide(out *scanGuide, g *compromise.Guide, pkg *domain.Package, s *compromise.Search) {
	commit := func(c *compromise.CommitRef) *scanCommit {
		if c == nil {
			return nil
		}
		return &scanCommit{Commit: c.Commit, CommittedAt: c.Committed, AuthoredAt: c.Authored}
	}
	statements := func(list []compromise.Statement) []scanStatement {
		res := []scanStatement{}
		for _, x := range list {
			res = append(res, scanStatement{Kind: x.Kind, Advisory: string(x.Advisory), Excerpt: x.Excerpt})
		}
		return res
	}
	indicator := func(i compromise.Indicator) scanIndicator {
		return scanIndicator{
			Type: i.Type, Algorithm: i.Algorithm, Digest: i.Digest, Path: i.Path, Basis: i.Basis,
			Advisory: string(i.Advisory), Source: i.Source,
		}
	}
	out.Lockfiles = []scanExposure{}
	for _, e := range g.Exposure {
		out.Lockfiles = append(out.Lockfiles, scanExposure{
			Path: e.Path, Status: e.Status, Reason: e.Reason, Introduced: commit(e.Introduced),
			Introductions: e.Introductions, LockfileAdded: e.FileAdded, PresentBy: commit(e.Seen),
			HistoryIncomplete: e.Incomplete, CommitsExamined: e.Examined,
		})
	}
	out.Environments = environments(pkg, s)
	out.Secrets = scanSecrets{Basis: basisText, Items: statements(g.Secrets)}
	if len(g.Secrets) == 0 {
		out.Secrets.Basis = basisGeneral
	}
	out.Behaviors = statements(g.Behaviors)
	out.Indicators = scanIndicators{
		Checked: []scanIndicator{}, Matches: []scanMatch{}, RecordIncomplete: g.Unread,
		NotCheckable: scanElsewhere{
			HostPaths: append([]string{}, g.Elsewhere.HostPaths...),
			Domains:   g.Elsewhere.Domains, IPs: g.Elsewhere.IPs, URLs: g.Elsewhere.URLs,
		},
	}
	for _, i := range g.Indicators {
		out.Indicators.Checked = append(out.Indicators.Checked, indicator(i))
	}
	out.Installed = scanInstalled{Copies: []scanCopy{}, CopiesOmitted: g.MoreCopies}
	for _, c := range g.Copies {
		out.Installed.Copies = append(out.Installed.Copies, scanCopy{
			Path: c.Path, Name: c.Name, Version: c.Version, Status: c.Status, Basis: c.Basis,
			Advisory: string(c.Advisory), OtherName: c.OtherName,
		})
	}
	out.Archives = []scanArchive{}
	for _, a := range g.Archives {
		out.Archives = append(out.Archives, scanArchive{
			Path: a.Lockfile, Status: a.Status, Algorithm: a.Algorithm, Digest: a.Digest, File: a.File, Advisory: string(a.Advisory),
		})
	}
	for _, m := range g.Matches {
		out.Indicators.Matches = append(out.Indicators.Matches, scanMatch{Path: m.Path, Indicator: indicator(m.Indicator)})
	}
}

// environments lists where the package may have run. Only files of the
// repository are evidence; the rest is general advice.
func environments(pkg *domain.Package, s *compromise.Search) []scanEnvironment {
	env := func(kind string, files []string) scanEnvironment {
		e := scanEnvironment{Kind: kind, Basis: basisGeneral, Files: append([]string{}, files...)}
		if len(files) > 0 {
			e.Basis = basisRepository
		}
		return e
	}
	var ci, containers []string
	if s != nil {
		ci, containers = s.CI, s.Containers
	}
	out := []scanEnvironment{env(envDeveloper, nil), env(envCI, ci)}
	if len(containers) > 0 {
		out = append(out, env(envContainers, containers))
	}
	if pkg == nil || pkg.Scope != domain.ScopeDev {
		out = append(out, env(envDeployed, nil))
	}
	return out
}
