// SPDX-License-Identifier: AGPL-3.0-or-later

// Package matching matches the packages of a scanned project against the
// advisories of the local vulnerability database.
//
// # Selection
//
// A package is compared with every affected entry whose ecosystem equals
// the package's ecosystem and whose name has the same
// [domain.PackageNameKey] (PEP 503 for PyPI, the repository without letter
// case for GitHub Actions, exact otherwise); see [Applies]. Withdrawn
// advisories are ignored. The installed version is evaluated with
// package internal/version/osvrange, which has three outcomes: affected,
// not affected and not evaluable.
//
// # Aliases
//
// One vulnerability is often published by several databases that point at
// each other through aliases (for example PYSEC-..., GHSA-... and CVE-...).
// Advisory records that matched the package and share any identifier form
// one group, and a group yields at most one finding per location. The
// finding is named after the canonical record of the group (see
// [domain.CanonicalAdvisoryID]) and lists every other identifier as an
// alias; its evidence cites every record that found the version affected.
//
// Several sources can publish a record under the same ID, for example the
// OSV exports and the GitHub Advisory Database. Each is evaluated on its
// own, so an advisory counts as withdrawn only when every source that has it
// withdrew it, and the group is about a malicious package when any affected
// record is.
//
// # Fail-closed
//
// A group is decided by its records: affected when any record finds the
// version affected, not affected when every record evaluated all of its
// ranges of releases and none contains the version. Otherwise the group is
// undetermined: some record has a range that cannot be evaluated (a GIT range
// alone, an unknown range type, a version that does not parse), and no
// record of the group decided that the version is affected. Undetermined
// groups are reported in [Result.Undetermined] and make the scan incomplete
// (reason MATCH_INCOMPLETE, exit code 3). A record that is evaluable never
// overrides one that is not: an undetermined record keeps its group
// undetermined unless another record finds the version affected.
//
// A GIT range next to ranges of releases in the same entry is set aside when
// those could all be evaluated. Records that do not affect the version only
// with such a range set aside are listed in [Result.SetAside].
//
// # Upper bounds outside of the range
//
// Some entries of the GitHub Advisory Database have a range without an end
// and state the end next to it. That bound is applied as described at
// [osvrange.ApplyUpperBound], except in groups about a malicious package,
// where a wrong bound would hide malware. [BoundedOut] tells which entries no
// longer match a version because of it.
//
// # Packages from other sources
//
// Advisories are about the packages of the public registry. A package that a
// file obtains from git, another registry or a file (see [ForeignSources])
// has the same name, but it can be a fork, a build of its own or an unrelated
// package. A version that is affected is still a finding, with a lower
// confidence and the source in its evidence. A version that is not affected
// proves nothing, so the advisories are listed in [Result.NotChecked].
//
// # Hashes of package files
//
// The comparison by name cannot see a malicious package that was published
// again under another name. So every hash that the scanned files record is also
// compared with the package files that advisories about malicious packages
// record, whatever their name. The same file under another name is a finding.
// Under the same name it is only listed in [Archives], because the comparison
// by version already decides about that package.
//
// # Unresolved versions
//
// Packages whose version is not determined by the scanned files (a range
// declared in a manifest without a lockfile, a git or tarball reference)
// and unresolved requirements are never compared by version. They are
// listed in [Result.NotChecked] with the advisories that exist for their
// name, so the gap is visible. The same holds for GitHub Actions pinned to a
// commit (see [Comparable]) or to a name that moves, such as "v4". This is
// not an evaluation that failed, so it does not make the scan incomplete.
package matching

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/risk"
	"github.com/ihfans/AntTechGuardian/internal/engine/severity"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// Source provides advisories by package. *storage.Store implements it.
type Source interface {
	// AdvisoriesByPackage returns the advisories with an affected entry for
	// the package, withdrawn ones included. Names are compared by
	// [domain.PackageNameKey].
	AdvisoriesByPackage(ctx context.Context, ecosystem domain.Ecosystem, name string) ([]*domain.Advisory, error)
}

// EvidenceSourceScanner names the scanner as the producer of evidence
// about the installed version and the dependency paths.
const EvidenceSourceScanner = "antguard-scanner"

// MaxPaths bounds the dependency paths recorded per finding.
const MaxPaths = 5

// defaultConcurrency bounds the parallel database lookups.
const defaultConcurrency = 8

// KEVSource looks up CISA KEV entries. *storage.Store is adapted to it by
// the caller.
type KEVSource interface {
	// KEVFor returns the KEV entries listed under id, an advisory
	// identifier or a CVE ID, directly or through the advisory's CVE
	// aliases.
	KEVFor(ctx context.Context, id domain.AdvisoryID) ([]KEVEntry, error)
}

// KEVEntry is a KEV catalog entry for a CVE.
type KEVEntry struct {
	CVE domain.AdvisoryID
	KEV domain.KEV
}

// Options configures [Match].
type Options struct {
	// Concurrency is the number of packages looked up in parallel; zero or
	// less means a small default.
	Concurrency int
	// Ecosystems restricts matching to these ecosystems, the ones the
	// database has advisories for. Packages of other ecosystems are not
	// looked up and are listed in [Result.NotMatched]. Nil matches every
	// ecosystem.
	Ecosystems []domain.Ecosystem
	// KEV provides the CISA KEV catalog; nil when the database has none,
	// which the risk of every finding records.
	KEV KEVSource
	// Sources judges where packages come from; nil knows no declared
	// mirrors and no registries that files declare for all packages.
	Sources *lockintegrity.Sources
	// Archives looks up the hashes of malicious package files; nil leaves the
	// comparison of hashes out.
	Archives ArchiveSource
	// Now is the evaluation time of the risk model; nil means time.Now.
	Now func() time.Time
}

// Undetermined is an advisory group for which the scan could not decide
// whether the installed version is affected.
type Undetermined struct {
	// Package is the package that was evaluated.
	Package domain.Package
	// AdvisoryID is the canonical identifier of the group.
	AdvisoryID domain.AdvisoryID
	// Aliases are the other identifiers of the group.
	Aliases []domain.AdvisoryID
	// Issues explain why each undetermined record could not be evaluated,
	// one per record, for example "PYSEC-2023-74: range[0]:
	// git-range-unsupported: ...".
	Issues []string
}

// NotChecked is a dependency for which the advisories that exist for its name
// are open: its version is unknown, or it is not the published package (see
// Source).
type NotChecked struct {
	// Ecosystem and Name identify the package.
	Ecosystem domain.Ecosystem
	Name      string
	// Declared is the version, range or reference as declared.
	Declared string
	// Location is where the dependency is declared.
	Location domain.Location
	// VersionComment is what a comment next to a pinned commit claims the
	// version to be. It is information only: nothing verified it.
	VersionComment string
	// Source is set when the version is known and outside of the affected
	// ranges, but the package does not come from the public registry.
	Source lockintegrity.Source
	// Advisories lists the identifiers of the advisories (not withdrawn)
	// that exist for the name, sorted. Empty when there are none. With a
	// Source, those that yielded a finding or could not be evaluated are
	// left out.
	Advisories []domain.AdvisoryID
}

// SetAside names the records that do not affect a package version by their
// ranges of releases and that also have a GIT range, which was not evaluated.
type SetAside struct {
	// Package is the package that was evaluated.
	Package domain.Package
	// Advisories are the identifiers of the records, sorted.
	Advisories []domain.AdvisoryID
}

// Result is the outcome of [Match].
type Result struct {
	// Findings are the matched findings, sorted by ID, each with its ID
	// assigned.
	Findings []domain.Finding
	// Undetermined lists the groups that could not be decided, sorted by
	// package key and advisory.
	Undetermined []Undetermined
	// SetAside lists the packages for which GIT ranges were set aside, sorted
	// by package key.
	SetAside []SetAside
	// NotChecked lists dependencies with unknown versions, sorted by
	// location and name.
	NotChecked []NotChecked
	// NotMatched lists the packages of ecosystems without an advisory
	// source, sorted by key. They were not compared with anything.
	NotMatched []domain.Package
	// Packages is the number of packages compared by version.
	Packages int
	// Advisories is the number of distinct advisory records that were
	// looked at for the compared packages, withdrawn ones excluded.
	Advisories int
	// Archives is the comparison of package hashes; nil when it was left out.
	Archives *Archives
}

// ExitReasons returns one MATCH_INCOMPLETE reason per undetermined group.
func (r *Result) ExitReasons() []domain.ExitReason {
	var out []domain.ExitReason
	for _, u := range r.Undetermined {
		out = append(out, domain.ExitReason{
			Code:    domain.ReasonMatchIncomplete,
			Subject: string(u.AdvisoryID) + " " + u.Package.PURL.ToString(),
		})
	}
	return domain.SortExitReasons(out)
}

// Match compares the packages of g, and the unresolved requirements, with
// the advisories of src.
func Match(ctx context.Context, src Source, g *graph.Graph, requirements []domain.Requirement, opts Options) (*Result, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	now := opts.Now()
	l := &lookup{src: src, cache: map[lookupKey]*lookupEntry{}}

	nodes := g.Nodes()
	type outcome struct {
		findings     []domain.Finding
		undetermined []Undetermined
		setAside     []domain.AdvisoryID
		notChecked   []NotChecked
		notMatched   *domain.Package
		compared     bool
		ids          []domain.AdvisoryID
		err          error
	}
	outs := make([]outcome, len(nodes))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(opts.Concurrency, max(len(nodes), 1)) {
		wg.Go(func() {
			for i := range jobs {
				o := &outs[i]
				n := nodes[i]
				if opts.Ecosystems != nil && !slices.Contains(opts.Ecosystems, n.Package.Ecosystem) {
					p := n.Package
					o.notMatched = &p
					continue
				}
				advs, err := l.get(ctx, n.Package.Ecosystem, n.Package.Name)
				if err != nil {
					o.err = fmt.Errorf("look up %s: %w", n.Key, err)
					continue
				}
				if !Comparable(&n.Package) {
					o.notChecked = []NotChecked{*notCheckedPackage(n, advs)}
					continue
				}
				o.compared = true
				for _, a := range advs {
					o.ids = append(o.ids, a.ID)
				}
				var clear []domain.AdvisoryID
				o.findings, o.undetermined, clear, o.setAside, o.err = matchPackage(ctx, n, advs, g, opts, now)
				if len(clear) == 0 {
					continue
				}
				for _, f := range ForeignSources(opts.Sources, &n.Package) {
					o.notChecked = append(o.notChecked, NotChecked{
						Ecosystem: n.Package.Ecosystem, Name: n.Package.Name, Declared: n.Package.Version,
						Location: f.Location, Source: f.Source, Advisories: clear,
					})
				}
			}
		})
	}
feed:
	for i := range nodes {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	res := &Result{Findings: []domain.Finding{}}
	seen := map[domain.AdvisoryID]bool{}
	var errs []error
	for i, o := range outs {
		if o.err != nil {
			errs = append(errs, o.err)
			continue
		}
		res.Findings = append(res.Findings, o.findings...)
		res.Undetermined = append(res.Undetermined, o.undetermined...)
		if len(o.setAside) > 0 {
			res.SetAside = append(res.SetAside, SetAside{Package: nodes[i].Package, Advisories: o.setAside})
		}
		res.NotChecked = append(res.NotChecked, o.notChecked...)
		if o.notMatched != nil {
			res.NotMatched = append(res.NotMatched, *o.notMatched)
		}
		if o.compared {
			res.Packages++
		}
		for _, id := range o.ids {
			seen[id] = true
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	res.Advisories = len(seen)

	// Unresolved requirements have no version to compare, whatever their
	// source (registry range, VCS, URL or path); the advisories that exist
	// for the name are still shown.
	for _, q := range requirements {
		if q.Resolved() || q.Name == "" {
			continue
		}
		if opts.Ecosystems != nil && !slices.Contains(opts.Ecosystems, q.Ecosystem) {
			continue
		}
		nc, err := l.notCheckedRequirement(ctx, q)
		if err != nil {
			return nil, err
		}
		res.NotChecked = append(res.NotChecked, nc)
	}

	if opts.Archives != nil {
		if err := matchArchives(ctx, res, nodes, requirements, g, opts, now); err != nil {
			return nil, err
		}
	}

	slices.SortFunc(res.Findings, func(a, b domain.Finding) int { return strings.Compare(string(a.ID), string(b.ID)) })
	res.Findings = slices.CompactFunc(res.Findings, func(a, b domain.Finding) bool { return a.ID == b.ID })
	// Most urgent first, then by ID.
	domain.SortFindings(res.Findings)
	slices.SortFunc(res.Undetermined, func(a, b Undetermined) int {
		return cmp.Or(strings.Compare(a.Package.Key(), b.Package.Key()), strings.Compare(string(a.AdvisoryID), string(b.AdvisoryID)))
	})
	slices.SortFunc(res.SetAside, func(a, b SetAside) int { return strings.Compare(a.Package.Key(), b.Package.Key()) })
	slices.SortFunc(res.NotChecked, func(a, b NotChecked) int {
		return cmp.Or(strings.Compare(a.Location.Path, b.Location.Path), cmp.Compare(a.Location.Line, b.Location.Line),
			strings.Compare(a.Name, b.Name), strings.Compare(a.Declared, b.Declared))
	})
	return res, nil
}

// record is the evaluation of one advisory record against one package.
type record struct {
	adv *domain.Advisory
	// status is the combined status of the record's matching entries.
	status osvrange.Status
	// hits are the evaluations of the matching entries that found the
	// version affected.
	hits []hit
	// issues explain an undetermined record.
	issues []string
	// setAside is set when a GIT range of a matching entry was left out.
	setAside bool
	// fixed lists the fixed versions of the matching entries, commits
	// their fixing commits.
	fixed   []string
	commits []domain.FixCommit
}

type hit struct {
	af  domain.Affected // as published
	res osvrange.Result
	// bounded is set when the range that contains the version was closed by
	// the bound af.LastKnownAffected.
	bounded bool
}

// evaluate decides one advisory record for the package. ok is false when no
// affected entry names the package. With bounds, upper bounds published
// outside of the ranges are applied.
func evaluate(adv *domain.Advisory, p *domain.Package, bounds bool) (record, bool) {
	rec := record{adv: adv, status: osvrange.NotAffected}
	matched := false
	undetermined := false
	for _, af := range adv.Affected {
		if !Applies(&af, p) {
			continue
		}
		matched = true
		rec.fixed = append(rec.fixed, af.FixedVersions()...)
		rec.commits = append(rec.commits, af.FixCommits()...)
		ranges, closed := af, -1
		if bounds {
			ranges, closed, _ = osvrange.ApplyUpperBound(af)
		}
		r := osvrange.Evaluate(ranges, p.Version)
		switch r.Status {
		case osvrange.Affected:
			rec.hits = append(rec.hits, hit{af: af, res: r, bounded: closed >= 0 && r.Range == closed})
		case osvrange.NotEvaluable:
			undetermined = true
			if err := r.Err(); err != nil {
				rec.issues = append(rec.issues, string(adv.ID)+": "+oneLine(err.Error()))
			}
		case osvrange.NotAffected:
			rec.setAside = rec.setAside || len(r.SetAside) > 0
		}
	}
	switch {
	case len(rec.hits) > 0:
		rec.status = osvrange.Affected
	case undetermined:
		rec.status = osvrange.NotEvaluable
	}
	return rec, matched
}

// evaluateGroups evaluates the active advisories that name the package and
// returns their records by alias group. Upper bounds published outside of
// the ranges are not used in a group about a malicious package.
func evaluateGroups(advs []*domain.Advisory, p *domain.Package) [][]record {
	var recs []record
	for _, a := range advs {
		if a.IsWithdrawn() {
			continue
		}
		if rec, ok := evaluate(a, p, true); ok {
			recs = append(recs, rec)
		}
	}
	groups := groupByAlias(recs)
	for _, grp := range groups {
		if !slices.ContainsFunc(grp, func(r record) bool { return r.adv.IsMalicious() }) {
			continue
		}
		for i := range grp {
			grp[i], _ = evaluate(grp[i].adv, p, false)
		}
	}
	return groups
}

// matchPackage evaluates the advisories of one resolved package. clear lists
// the records that do not affect its version, setAside those of them with a
// GIT range that was set aside.
func matchPackage(ctx context.Context, n graph.Node, advs []*domain.Advisory, g *graph.Graph, opts Options, now time.Time) (findings []domain.Finding, undetermined []Undetermined, clear, setAside []domain.AdvisoryID, _ error) {
	p := n.Package
	for _, grp := range evaluateGroups(advs, &p) {
		ids := groupIDs(grp)
		var affected, open []record
		for _, r := range grp {
			switch r.status {
			case osvrange.Affected:
				affected = append(affected, r)
			case osvrange.NotEvaluable:
				open = append(open, r)
			}
		}
		switch {
		case len(affected) > 0:
			var kevs []KEVEntry
			if opts.KEV != nil {
				var err error
				if kevs, err = lookupKEV(ctx, opts.KEV, ids); err != nil {
					return nil, nil, nil, nil, err
				}
			}
			fs, err := buildFindings(n, affected, ids, g, opts, kevs, now)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			findings = append(findings, fs...)
		case len(open) > 0:
			canonical := canonicalRecordID(open)
			u := Undetermined{Package: p, AdvisoryID: canonical, Aliases: without(ids, canonical)}
			for _, r := range open {
				for _, issue := range r.issues {
					// Several sources can publish the same record.
					if !slices.Contains(u.Issues, issue) {
						u.Issues = append(u.Issues, issue)
					}
				}
			}
			undetermined = append(undetermined, u)
		default:
			for _, r := range grp {
				clear = append(clear, r.adv.ID)
				if r.setAside {
					setAside = append(setAside, r.adv.ID)
				}
			}
		}
	}
	return findings, undetermined, domain.SortAdvisoryIDs(clear), domain.SortAdvisoryIDs(setAside), nil
}

// groupByAlias partitions records into groups of records that share an
// identifier, directly or through other records. The order of groups and
// of records within a group follows the input order.
func groupByAlias(recs []record) [][]record {
	parent := make([]int, len(recs))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[domain.AdvisoryID]int{}
	for i, r := range recs {
		for _, id := range r.adv.AllIDs() {
			if j, ok := owner[id]; ok {
				a, b := find(i), find(j)
				if a != b {
					parent[max(a, b)] = min(a, b)
				}
			} else {
				owner[id] = i
			}
		}
	}
	idx := map[int]int{}
	var out [][]record
	for i, r := range recs {
		root := find(i)
		k, ok := idx[root]
		if !ok {
			k = len(out)
			idx[root] = k
			out = append(out, nil)
		}
		out[k] = append(out[k], r)
	}
	return out
}

// groupIDs returns every identifier of the group, sorted and deduplicated.
func groupIDs(grp []record) []domain.AdvisoryID {
	var ids []domain.AdvisoryID
	for _, r := range grp {
		ids = append(ids, r.adv.AllIDs()...)
	}
	return domain.SortAdvisoryIDs(ids)
}

// canonicalRecordID returns the canonical identifier among the record IDs,
// so a finding is always named after a record that is in the database.
func canonicalRecordID(recs []record) domain.AdvisoryID {
	ids := make([]domain.AdvisoryID, len(recs))
	for i, r := range recs {
		ids[i] = r.adv.ID
	}
	return domain.CanonicalAdvisoryID(ids...)
}

func without(ids []domain.AdvisoryID, drop domain.AdvisoryID) []domain.AdvisoryID {
	out := make([]domain.AdvisoryID, 0, len(ids))
	for _, id := range ids {
		if id != drop {
			out = append(out, id)
		}
	}
	return out
}

// buildFindings creates one finding per location of the package for an
// affected group.
func buildFindings(n graph.Node, affected []record, ids []domain.AdvisoryID, g *graph.Graph,
	opts Options, kevs []KEVEntry, now time.Time) ([]domain.Finding, error) {
	p := n.Package
	canonical := canonicalRecordID(affected)
	kind := domain.FindingVulnerability
	var fixed []string
	var commits []domain.FixCommit
	var evidence []domain.Evidence
	var scored []severity.Scored
	stated := domain.RatingUnknown
	for _, r := range affected {
		if r.adv.IsMalicious() {
			kind = domain.FindingMalicious
		}
		for _, v := range r.fixed {
			if !slices.Contains(fixed, v) {
				fixed = append(fixed, v)
			}
		}
		for _, c := range r.commits {
			if !slices.Contains(commits, c) {
				commits = append(commits, c)
			}
		}
		evidence = append(evidence, recordEvidence(r, &p)...)
		for _, sv := range r.adv.Severity {
			sc := severity.Score(sv)
			scored = append(scored, sc)
			evidence = append(evidence, severityEvidence(r.adv, sc))
		}
		if rating, ok := severity.PublisherRating(r.adv); ok {
			stated = max(stated, rating)
			evidence = append(evidence, publisherRatingEvidence(r.adv, rating))
		}
	}
	in := risk.Input{
		Rating:          severity.Highest(scored),
		PublisherRating: stated,
		Malicious:       kind == domain.FindingMalicious,
		KEVKnown:        opts.KEV != nil,
		FixAvailable:    len(fixed) > 0,
	}
	if k := strongestKEV(kevs); k != nil {
		in.KEV = &k.KEV
		evidence = append(evidence, domain.Evidence{
			Kind:   domain.EvidenceExploitation,
			Source: "cisa-kev",
			Facts: map[string]string{
				"signal":     "kev",
				"cve":        string(k.CVE),
				"kev_added":  k.KEV.DateAdded.UTC().Format(time.DateOnly),
				"due_date":   k.KEV.DueDate.UTC().Format(time.DateOnly),
				"ransomware": string(k.KEV.RansomwareUse),
			},
		})
	}
	riskResult := risk.Evaluate(in, now)
	paths := g.Paths(n.Key, MaxPaths)
	foreign := ForeignSources(opts.Sources, &p)

	var out []domain.Finding
	seenPath := map[string]bool{}
	for _, loc := range affectedLocations(&p, affected) {
		if seenPath[loc.Path] {
			continue
		}
		seenPath[loc.Path] = true
		pkg := p
		pkg.Locations = slices.Clone(p.Locations)
		ev := slices.Clone(evidence)
		l := loc
		origin := map[string]string{"certainty": "exact", "version": p.Version}
		identity, version := domain.ConfidenceHigh, domain.ConfidenceHigh
		if p.Ecosystem == domain.EcosystemGitHubActions {
			// The version is the name of a tag, which can be moved to
			// other code. Nothing here looked at the code.
			origin["ref_kind"] = string(domain.ClassifyGitRef(p.Version))
			version = domain.ConfidenceMedium
		}
		if i := slices.IndexFunc(foreign, func(f ForeignSource) bool { return f.Location.Path == loc.Path }); i >= 0 {
			identity, version = foreign[i].confidence()
			origin["source_kind"], origin["source"] = string(foreign[i].Kind), foreign[i].Shown
		} else if m := mirrorOf(opts.Sources, &p, loc.Path); m != "" {
			origin["mirror"] = m
		}
		ev = append(ev, domain.Evidence{
			Kind:     domain.EvidenceVersionOrigin,
			Source:   EvidenceSourceScanner,
			Location: &l,
			Facts:    origin,
		})
		ev = append(ev, pathEvidence(paths)...)
		f := domain.Finding{
			Kind:          kind,
			Package:       &pkg,
			AdvisoryID:    canonical,
			Aliases:       without(ids, canonical),
			Location:      domain.Location{Path: loc.Path, Line: loc.Line},
			Paths:         clonePaths(paths),
			FixedVersions: slices.Clone(fixed),
			FixCommits:    slices.Clone(commits),
			Evidence:      ev,
			Risk:          riskResult,
			Confidence: domain.Confidence{
				// The version comes from a lockfile or an exact pin, and
				// the advisory names this ecosystem and package. Whether
				// it is that package depends on its source.
				PackageIdentification: identity,
				VulnerabilityMatch:    domain.ConfidenceHigh,
				// The version was evaluated against the published ranges.
				AffectedVersion: version,
				// Reachability and remediation are not analyzed yet.
				Reachability: domain.ConfidenceNotAvailable,
				Remediation:  domain.ConfidenceNotAvailable,
			},
		}
		if err := f.AssignID(); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, fmt.Errorf("finding %s %s: %w", canonical, n.Key, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// recordEvidence explains why one record applies to the package.
func recordEvidence(r record, p *domain.Package) []domain.Evidence {
	src := r.adv.Provenance.Source
	if src == "" {
		src = "unknown"
	}
	var out []domain.Evidence
	for _, h := range r.hits {
		out = append(out, domain.Evidence{
			Kind:   domain.EvidencePackageIdentity,
			Source: src,
			Facts: map[string]string{
				"advisory":  string(r.adv.ID),
				"ecosystem": string(h.af.Ecosystem),
				"name":      h.af.Name,
				"purl":      p.PURL.ToString(),
			},
		})
		facts := map[string]string{"advisory": string(r.adv.ID), "installed": p.Version}
		switch h.res.Reason {
		case osvrange.ReasonListed:
			facts["range_type"] = "versions"
			facts["range"] = "listed version " + cmp.Or(h.res.Release, p.Version)
		default:
			rg := h.af.Ranges[h.res.Range]
			facts["range_type"] = string(rg.Type)
			facts["range"] = describeRange(rg)
			if h.bounded {
				facts["upper_bound"] = h.af.LastKnownAffected
				facts["upper_bound_source"] = UpperBoundSource
			}
		}
		if h.res.Release != "" {
			facts["build_of"] = h.res.Release
		}
		out = append(out, domain.Evidence{Kind: domain.EvidenceVersionInRange, Source: src, Facts: facts})
	}
	return append(out, sourceEvidence(r.adv))
}

// sourceEvidence says who published a record.
func sourceEvidence(adv *domain.Advisory) domain.Evidence {
	src := cmp.Or(adv.Provenance.Source, "unknown")
	facts := map[string]string{"source": src, "advisory": string(adv.ID)}
	if adv.Provenance.URL != "" {
		facts["url"] = adv.Provenance.URL
	}
	if adv.DataLicense != "" {
		facts["license"] = adv.DataLicense
	}
	return domain.Evidence{
		Kind:       domain.EvidenceAdvisorySource,
		Source:     src,
		Facts:      facts,
		ObservedAt: adv.Provenance.FetchedAt,
	}
}

// pathEvidence says how a package enters the project; none when that is not
// known.
func pathEvidence(paths [][]string) []domain.Evidence {
	if len(paths) == 0 {
		return nil
	}
	return []domain.Evidence{{
		Kind:   domain.EvidenceDependencyPath,
		Source: EvidenceSourceScanner,
		Facts: map[string]string{
			"path":  strings.Join(paths[0], " > "),
			"depth": strconv.Itoa(len(paths[0])),
			"paths": strconv.Itoa(len(paths)),
		},
	}}
}

// describeRange renders the events of a range as published, for example
// "introduced 0, fixed 1.2.8".
func describeRange(r domain.Range) string {
	parts := make([]string, 0, len(r.Events))
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			parts = append(parts, "introduced "+e.Introduced)
		case e.Fixed != "":
			parts = append(parts, "fixed "+e.Fixed)
		case e.LastAffected != "":
			parts = append(parts, "last_affected "+e.LastAffected)
		case e.Limit != "":
			parts = append(parts, "limit "+e.Limit)
		}
	}
	return strings.Join(parts, ", ")
}

func clonePaths(paths [][]string) [][]string {
	out := make([][]string, len(paths))
	for i, p := range paths {
		out[i] = slices.Clone(p)
	}
	return out
}

// oneLine keeps diagnostics on one line and bounded.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func notCheckedPackage(n graph.Node, advs []*domain.Advisory) *NotChecked {
	p := &n.Package
	nc := &NotChecked{Ecosystem: p.Ecosystem, Name: p.Name, Declared: p.Version}
	var named []domain.Affected
	nc.Advisories = activeIDs(advs, func(af *domain.Affected) bool {
		if !Applies(af, p) {
			return false
		}
		named = append(named, *af)
		return true
	})
	if len(p.Locations) > 0 {
		nc.Location = p.Locations[0]
	}
	if p.Ecosystem == domain.EcosystemGitHubActions {
		if len(named) == 0 { // no advisory: describe the first use
			named = []domain.Affected{{Ecosystem: p.Ecosystem, Name: p.Name}}
		}
		if os := affectedOrigins(p, named); len(os) > 0 {
			nc.Location, nc.VersionComment = os[0].Location, os[0].VersionComment
		}
	}
	return nc
}

func (l *lookup) notCheckedRequirement(ctx context.Context, q domain.Requirement) (NotChecked, error) {
	advs, err := l.get(ctx, q.Ecosystem, q.Name)
	if err != nil {
		return NotChecked{}, fmt.Errorf("look up %s %s: %w", q.Ecosystem, q.Name, err)
	}
	declared := q.Specifier
	if q.Kind != domain.RequirementRegistry && q.Source != "" {
		declared = q.Source
	}
	return NotChecked{
		Ecosystem: q.Ecosystem,
		Name:      q.Name,
		Declared:  declared,
		Location:  q.Location,
		Advisories: activeIDs(advs, func(af *domain.Affected) bool {
			return af.Ecosystem == q.Ecosystem &&
				domain.PackageNameKey(af.Ecosystem, af.Name) == domain.PackageNameKey(q.Ecosystem, q.Name)
		}),
	}, nil
}

// activeIDs returns the IDs of the advisories that are not withdrawn and
// have an entry for which names returns true. names is called for every
// entry.
func activeIDs(advs []*domain.Advisory, names func(*domain.Affected) bool) []domain.AdvisoryID {
	var out []domain.AdvisoryID
	for _, a := range advs {
		if a.IsWithdrawn() {
			continue
		}
		for i := range a.Affected {
			if names(&a.Affected[i]) {
				out = append(out, a.ID)
			}
		}
	}
	return domain.SortAdvisoryIDs(out)
}

// lookup caches database lookups by ecosystem and name key, so a package
// that appears in several files or versions is read once.
type lookup struct {
	src   Source
	mu    sync.Mutex
	cache map[lookupKey]*lookupEntry
}

type lookupKey struct {
	eco domain.Ecosystem
	key string
}

type lookupEntry struct {
	once sync.Once
	advs []*domain.Advisory
	err  error
}

func (l *lookup) get(ctx context.Context, eco domain.Ecosystem, name string) ([]*domain.Advisory, error) {
	k := lookupKey{eco, domain.PackageNameKey(eco, name)}
	l.mu.Lock()
	e, ok := l.cache[k]
	if !ok {
		e = &lookupEntry{}
		l.cache[k] = e
	}
	l.mu.Unlock()
	e.once.Do(func() { e.advs, e.err = l.src.AdvisoriesByPackage(ctx, eco, name) })
	return e.advs, e.err
}

// severityEvidence records one severity entry of a record.
func severityEvidence(adv *domain.Advisory, sc severity.Scored) domain.Evidence {
	src := adv.Provenance.Source
	if src == "" {
		src = "unknown"
	}
	facts := map[string]string{
		"advisory": string(adv.ID),
		"type":     string(sc.Severity.Type),
		"vector":   sc.Severity.Vector,
		"rating":   sc.Rating.String(),
	}
	if sc.Severity.Source != "" {
		facts["source"] = sc.Severity.Source
	}
	if sc.Version != "" {
		facts["version"] = sc.Version
	}
	if sc.Score != nil {
		facts["score"] = strconv.FormatFloat(*sc.Score, 'f', 1, 64)
		facts["computed"] = strconv.FormatBool(sc.Computed)
	}
	if sc.Err != nil {
		facts["error"] = oneLine(sc.Err.Error())
	}
	return domain.Evidence{Kind: domain.EvidenceSeverity, Source: src, Facts: facts}
}

// publisherRatingEvidence records the rating that a record without a CVSS
// vector states in words. It has no score, computed or published.
func publisherRatingEvidence(adv *domain.Advisory, rating domain.Rating) domain.Evidence {
	src := adv.Provenance.Source
	if src == "" {
		src = "unknown"
	}
	return domain.Evidence{Kind: domain.EvidenceSeverity, Source: src, Facts: map[string]string{
		"advisory":  string(adv.ID),
		"type":      domain.SeverityTypePublisher,
		"published": oneLine(adv.PublisherRating),
		"rating":    rating.String(),
	}}
}

// lookupKEV returns the KEV entries of the identifiers of a group,
// deduplicated by CVE and sorted.
func lookupKEV(ctx context.Context, src KEVSource, ids []domain.AdvisoryID) ([]KEVEntry, error) {
	seen := map[domain.AdvisoryID]bool{}
	var out []KEVEntry
	for _, id := range ids {
		es, err := src.KEVFor(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("KEV lookup %s: %w", id, err)
		}
		for _, e := range es {
			if !seen[e.CVE] {
				seen[e.CVE] = true
				out = append(out, e)
			}
		}
	}
	slices.SortFunc(out, func(a, b KEVEntry) int { return strings.Compare(string(a.CVE), string(b.CVE)) })
	return out, nil
}

// strongestKEV picks the entry that weighs most: known ransomware use
// first, then the earliest addition to the catalog.
func strongestKEV(es []KEVEntry) *KEVEntry {
	var best *KEVEntry
	for i := range es {
		e := &es[i]
		switch {
		case best == nil:
			best = e
		case (e.KEV.RansomwareUse == domain.RansomwareKnown) != (best.KEV.RansomwareUse == domain.RansomwareKnown):
			if e.KEV.RansomwareUse == domain.RansomwareKnown {
				best = e
			}
		case e.KEV.DateAdded.Before(best.KEV.DateAdded):
			best = e
		}
	}
	return best
}
