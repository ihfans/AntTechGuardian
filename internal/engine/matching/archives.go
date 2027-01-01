// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/risk"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// ArchiveSource looks up the hashes of malicious package files.
// *storage.Store implements it.
type ArchiveSource interface {
	// ArchivesByDigest returns the package files with one of the digests that
	// advisories about malicious packages record. Withdrawn advisories are
	// left out.
	ArchivesByDigest(ctx context.Context, digests []archivehash.Digest) ([]archivehash.Record, error)
}

// Archives is the outcome of comparing the hashes that the scanned files
// record with those of malicious package files.
type Archives struct {
	// Hashes counts the distinct hashes that were looked up.
	Hashes int
	// Packages counts the packages with a hash that was looked up, NoHash
	// those for which the files record none that can be compared.
	Packages, NoHash int
	// Matches are the equal hashes, one for each file, package and recorded
	// package file, sorted by location.
	Matches []ArchiveMatch
}

// ArchiveMatch is a package for which a scanned file records the hash of a
// malicious package file.
type ArchiveMatch struct {
	Package  domain.Package
	Location domain.Location
	// Recorded is the package file in the advisory, with the strongest of the
	// equal hashes.
	Recorded archivehash.Record
	// SameName is set when the advisory records the file for this package. It
	// is then no finding of its own.
	SameName bool
}

// hasArchives reports whether files for the ecosystem can record hashes of
// package files. Go records hashes of the unpacked files, and container images
// and actions are no packages with a file.
func hasArchives(eco domain.Ecosystem) bool {
	switch eco {
	case domain.EcosystemGo, domain.EcosystemContainerImage, domain.EcosystemGitHubActions:
		return false
	}
	return true
}

// hashed is a package with the hashes of one record of a scanned file.
type hashed struct {
	node    *graph.Node
	loc     domain.Location
	digests []archivehash.Digest
}

// matchArchives compares the hashes of the packages and of the unresolved
// requirements with src, and adds the findings to res.
func matchArchives(ctx context.Context, res *Result, nodes []graph.Node, requirements []domain.Requirement,
	g *graph.Graph, opts Options, now time.Time) error {
	out := &Archives{}
	res.Archives = out
	var all []hashed
	var digests []archivehash.Digest
	known := map[archivehash.Digest]bool{}
	add := func(n *graph.Node, loc domain.Location, ds []archivehash.Digest) bool {
		if len(ds) == 0 {
			return false
		}
		all = append(all, hashed{n, loc, ds})
		for _, d := range ds {
			if !known[d] {
				known[d] = true
				digests = append(digests, d)
			}
		}
		return true
	}
	for i := range nodes {
		n := &nodes[i]
		if !hasArchives(n.Package.Ecosystem) {
			continue
		}
		some := false
		for j := range n.Package.Origins {
			o := &n.Package.Origins[j]
			some = add(n, o.Location, archivehash.OfOrigin(o)) || some
		}
		if some {
			out.Packages++
		} else {
			out.NoHash++
		}
	}
	declared := map[string]*graph.Node{}
	for i := range requirements {
		r := &requirements[i]
		if r.Resolved() || !hasArchives(r.Ecosystem) {
			continue
		}
		origin := r.Origin()
		ds := archivehash.OfOrigin(&origin)
		if len(ds) == 0 {
			continue // Its package is listed as unresolved.
		}
		p, err := r.AsPackage()
		if err != nil {
			return fmt.Errorf("requirement in %s: %w", r.Location.Path, err)
		}
		n := declared[p.Key()]
		if n == nil {
			n = &graph.Node{Key: p.Key(), Package: *p}
			declared[n.Key] = n
			out.Packages++
		} else {
			n.Package.Origins = append(n.Package.Origins, origin)
			n.Package.Locations = append(n.Package.Locations, r.Location)
		}
		add(n, r.Location, ds)
	}
	out.Hashes = len(digests)
	if len(digests) == 0 {
		return nil
	}

	records, err := opts.Archives.ArchivesByDigest(ctx, digests)
	if err != nil {
		return fmt.Errorf("look up package hashes: %w", err)
	}
	if len(records) == 0 {
		return nil
	}
	byDigest := map[archivehash.Digest][]archivehash.Record{}
	for _, r := range records {
		if r.Advisory == nil {
			return errors.New("look up package hashes: a record without an advisory")
		}
		byDigest[r.Digest] = append(byDigest[r.Digest], r)
	}
	out.Matches = archiveMatches(all, byDigest)
	return addArchiveFindings(res, g, opts, now)
}

// archiveMatches returns the equal hashes. A file that is recorded with
// several hashes matches once.
func archiveMatches(all []hashed, byDigest map[archivehash.Digest][]archivehash.Record) []ArchiveMatch {
	type key struct {
		pkg, path string
		source    string
		advisory  domain.AdvisoryID
		file      archivehash.File
	}
	index := map[key]int{}
	var out []ArchiveMatch
	for _, h := range all {
		for _, d := range h.digests {
			for _, r := range byDigest[d] {
				k := key{h.node.Key, h.loc.Path, r.Advisory.Provenance.Source, r.Advisory.ID, r.File}
				if i, ok := index[k]; ok {
					if strength(d) < strength(out[i].Recorded.Digest) {
						out[i].Recorded = r
					}
					continue
				}
				index[k] = len(out)
				p := &h.node.Package
				out = append(out, ArchiveMatch{
					Package: *p, Location: h.loc, Recorded: r,
					SameName: r.Ecosystem == p.Ecosystem &&
						domain.PackageNameKey(r.Ecosystem, r.Package) == domain.PackageNameKey(p.Ecosystem, p.Name),
				})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b ArchiveMatch) int {
		return cmp.Or(strings.Compare(a.Location.Path, b.Location.Path), cmp.Compare(a.Location.Line, b.Location.Line),
			strings.Compare(a.Package.Key(), b.Package.Key()), strings.Compare(string(a.Recorded.Advisory.ID), string(b.Recorded.Advisory.ID)),
			strings.Compare(a.Recorded.Advisory.Provenance.Source, b.Recorded.Advisory.Provenance.Source),
			strings.Compare(a.Recorded.Package, b.Recorded.Package), strings.Compare(a.Recorded.Name, b.Recorded.Name))
	})
	return out
}

// strength is lower for a stronger algorithm.
func strength(d archivehash.Digest) int { return slices.Index(archivehash.Algorithms, d.Algorithm) }

// addArchiveFindings adds a finding for each package, file and advisory group
// with a match under another name.
func addArchiveFindings(res *Result, g *graph.Graph, opts Options, now time.Time) error {
	type key struct{ pkg, path string }
	groups := map[key][]ArchiveMatch{}
	var order []key
	for _, m := range res.Archives.Matches {
		if m.SameName {
			continue
		}
		k := key{m.Package.Key(), m.Location.Path}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], m)
	}
	have := map[domain.FindingID]bool{}
	for i := range res.Findings {
		have[res.Findings[i].ID] = true
	}
	for _, k := range order {
		ms := groups[k]
		var recs []record
		for _, m := range ms {
			if !slices.ContainsFunc(recs, func(r record) bool { return r.adv == m.Recorded.Advisory }) {
				recs = append(recs, record{adv: m.Recorded.Advisory})
			}
		}
		for _, grp := range groupByAlias(recs) {
			f, err := archiveFinding(ms, grp, g, opts, now)
			if err != nil {
				return err
			}
			// An advisory can name both packages, and then it may have matched
			// this one by its version.
			if !have[f.ID] {
				have[f.ID] = true
				res.Findings = append(res.Findings, *f)
			}
		}
	}
	return nil
}

// archiveFinding returns the finding for the matches ms of one package in one
// file with the advisories of grp.
func archiveFinding(ms []ArchiveMatch, grp []record, g *graph.Graph, opts Options, now time.Time) (*domain.Finding, error) {
	pkg := ms[0].Package
	loc := ms[0].Location
	ids, canonical := groupIDs(grp), canonicalRecordID(grp)
	paths := g.Paths(pkg.Key(), MaxPaths)
	var evidence []domain.Evidence
	for _, r := range grp {
		src := cmp.Or(r.adv.Provenance.Source, "unknown")
		for _, m := range ms {
			rec := m.Recorded
			if rec.Advisory != r.adv {
				continue
			}
			facts := map[string]string{
				"advisory": string(r.adv.ID), "algorithm": rec.Digest.Algorithm, "digest": rec.Digest.Hex,
				"ecosystem": string(rec.Ecosystem), "name": rec.Package,
			}
			if rec.Name != "" {
				facts["file"] = rec.Name
			}
			l := m.Location
			evidence = append(evidence, domain.Evidence{Kind: domain.EvidenceArchiveHash, Source: src, Location: &l, Facts: facts})
		}
		evidence = append(evidence, sourceEvidence(r.adv))
	}
	f := &domain.Finding{
		Kind: domain.FindingMalicious, Package: &pkg, AdvisoryID: canonical, Aliases: without(ids, canonical),
		Location: loc, Paths: clonePaths(paths), Evidence: append(evidence, pathEvidence(paths)...),
		Risk: risk.Evaluate(risk.Input{Malicious: true, KEVKnown: opts.KEV != nil}, now),
		Confidence: domain.Confidence{
			// The scanned file names the package, and the hash the very file
			// that the advisory is about, whatever its name and version.
			PackageIdentification: domain.ConfidenceHigh,
			VulnerabilityMatch:    domain.ConfidenceHigh,
			AffectedVersion:       domain.ConfidenceHigh,
		},
	}
	if err := f.AssignID(); err != nil {
		return nil, err
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("finding %s %s: %w", canonical, pkg.Key(), err)
	}
	return f, nil
}
