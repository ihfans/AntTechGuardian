// SPDX-License-Identifier: AGPL-3.0-or-later

// Package compromise assembles what to do after a malicious package was
// found in a project: since when its version has been in the lockfile, which
// secrets to rotate, and whether recorded traces of the malware are in the
// scanned directory.
//
// It keeps three things apart: facts recorded in the advisory or the
// repository, conclusions drawn from the wording of an advisory
// ([Statement], with the text they are based on), and general advice
// ([GeneralSecrets]). It never reads or reports the content of a secret, and
// it only adds information: a check that fails is reported as such and does
// not affect the finding.
package compromise

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Subject is a malicious package to build a [Guide] for.
type Subject struct {
	// Package is the installed package; nil when the scan found none, for
	// guidance about an advisory alone.
	Package *domain.Package
	// Lockfiles are the files the package was found in, relative to the
	// scan target.
	Lockfiles []string
	// Records are the malicious package advisories that apply.
	Records []Record
	// RecordedAs is set when the advisories are about other packages, and
	// Package is malicious because it is the same package file as theirs.
	RecordedAs []Name
}

// Name names a package.
type Name struct {
	Ecosystem domain.Ecosystem
	Name      string
}

// Guide is the guidance for one [Subject].
type Guide struct {
	// Exposure says per lockfile since when the version is there.
	Exposure []Exposure
	// Secrets are the kinds the advisory text suggests to rotate. It is
	// empty when the text names none; [GeneralSecrets] apply then.
	Secrets []Statement
	// Behaviors are other properties that change the response.
	Behaviors []Statement
	// Indicators are the traces that were searched for, Matches the files
	// that correspond to them. No match does not show that there was no
	// compromise.
	Indicators []Indicator
	Matches    []Match
	Elsewhere  Elsewhere
	// Copies are the installed copies of the package in the scan target, in
	// any version, the malicious ones first. MoreCopies counts those that are
	// left out of a very long list.
	Copies     []Copy
	MoreCopies int
	// Archives compares the hashes in the lockfiles with those of the
	// malicious package files, one entry for each of Subject.Lockfiles.
	Archives []Archive
	// Unread is true when recorded indicators may be missing because the
	// record is not stored or has an unexpected layout.
	Unread bool
}

// Result is the guidance for all subjects of a scan.
type Result struct {
	Guides []Guide
	// Search describes the walk of the scan target; nil when it failed,
	// with the reason in SearchError.
	Search      *Search
	SearchError string
	// Installed describes the search for installed copies; nil when it failed,
	// with the reason in InstalledError, or when no package is of an ecosystem
	// for which copies are searched.
	Installed      *Installed
	InstalledError string
}

// Build creates the guidance for the subjects found in the directory dir.
// The paths for which excluded returns true were left out of the scan: they
// do not affect how older revisions of the lockfiles are read and are no
// evidence of where the package ran, but they are searched for traces of
// the malware. excluded may be nil.
// Problems with the repository or its files are part of the result. The
// only error is that of a cancelled ctx.
func Build(ctx context.Context, dir string, subjects []Subject, excluded func(string) bool) (*Result, error) {
	res := &Result{Guides: make([]Guide, len(subjects))}
	var all []Indicator
	for i, s := range subjects {
		g := &res.Guides[i]
		c := collect(s.Records, s.Package, s.RecordedAs...)
		g.Indicators, g.Elsewhere, g.Unread = c.indicators, c.elsewhere, c.unread
		if s.Package != nil {
			for _, l := range s.Lockfiles {
				g.Archives = append(g.Archives, compareArchives(s.Package, l, c.archives))
			}
		}
		all = append(all, c.indicators...)
		for j, r := range s.Records {
			sents := sentences(r.Advisory.Summary + "\n\n" + r.Advisory.Details)
			if j == 0 {
				for _, n := range c.notes {
					sents = append(sents, sentences(n)...)
				}
			}
			g.Secrets = addStatements(g.Secrets, applyRules(secretRules, r.Advisory.ID, sents))
			g.Behaviors = addStatements(g.Behaviors, applyRules(behaviorRules, r.Advisory.ID, sents))
		}
		for _, l := range s.Lockfiles {
			g.Exposure = append(g.Exposure, Exposure{Path: l, Status: HistoryUnknown, Reason: ReasonFailed})
		}
	}

	if err := guard(func() error { return history(ctx, dir, subjects, res.Guides, excluded) }); ctx.Err() != nil {
		return nil, ctx.Err()
	} else if err != nil {
		for i := range res.Guides {
			for j := range res.Guides[i].Exposure {
				e := &res.Guides[i].Exposure[j]
				*e = Exposure{Path: e.Path, Status: HistoryUnknown, Reason: ReasonFailed}
			}
		}
	}

	if err := guard(func() (err error) {
		res.Installed, err = installed(ctx, dir, subjects, res.Guides)
		return err
	}); ctx.Err() != nil {
		return nil, ctx.Err()
	} else if err != nil {
		res.Installed, res.InstalledError = nil, err.Error()
	}

	err := guard(func() (err error) {
		res.Search, err = search(ctx, dir, all)
		return err
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// Reported in the result: the guidance never fails a scan.
		res.Search, res.SearchError = nil, err.Error()
		return res, nil //nolint:nilerr // see above
	}
	if excluded != nil {
		res.Search.CI = slices.DeleteFunc(res.Search.CI, excluded)
		res.Search.Containers = slices.DeleteFunc(res.Search.Containers, excluded)
	}
	for i := range res.Guides {
		res.Guides[i].Matches = res.Search.matches(res.Guides[i].Indicators)
	}
	return res, nil
}

// guard turns a panic into an error: a defect here must not hide the
// finding that the guidance is about.
func guard(f func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("internal error: %v", v)
		}
	}()
	return f()
}

// history fills the exposures of the guides.
func history(ctx context.Context, dir string, subjects []Subject, guides []Guide, excluded func(string) bool) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return err
	}
	repos := map[string][]*query{}
	queries := map[string]*query{}
	for i, s := range subjects {
		if s.Package == nil {
			continue
		}
		for j := range guides[i].Exposure {
			e := &guides[i].Exposure[j]
			q := queries[e.Path]
			if q == nil {
				root, file, err := workTree(abs, e.Path)
				if err != nil {
					e.Reason = historyReason(err)
					continue
				}
				q = &query{path: file}
				if excluded != nil {
					q.excluded = func(name string) bool {
						rel, err := filepath.Rel(abs, filepath.Join(root, filepath.FromSlash(name)))
						return err == nil && excluded(filepath.ToSlash(rel))
					}
				}
				queries[e.Path] = q
				repos[root] = append(repos[root], q)
			}
			q.targets = append(q.targets, target{
				eco: s.Package.Ecosystem, version: s.Package.Version,
				nameKey: domain.PackageNameKey(s.Package.Ecosystem, s.Package.Name),
			})
			q.out = append(q.out, e)
		}
	}
	return traceAll(ctx, repos)
}
