// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/severity"
	"github.com/ihfans/AntTechGuardian/internal/version"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// Fix is an advisory group that affected earlier versions of a package
// and no longer affects the evaluated version.
type Fix struct {
	// AdvisoryID is the canonical identifier of the group and Aliases are
	// its other identifiers.
	AdvisoryID domain.AdvisoryID
	Aliases    []domain.AdvisoryID
	// FixedIn is the highest published fixed version that is not higher
	// than the evaluated version, as written in the advisory.
	FixedIn string
	// Rating is the most severe CVSS rating of the group's records.
	Rating domain.Rating
	// KEV is the CISA KEV entry of the group, nil when it is not listed or
	// no catalog is available.
	KEV *KEVEntry
}

// Fixes returns the vulnerabilities that p's version fixes according to
// the published ranges, sorted by identifier. A group counts only when
// every one of its records was evaluated and finds the version not
// affected, and a range of a record ends with a fixed version at or below
// it. Groups about malicious packages, records that only name the last
// affected version (the fixed version is then unknown) and versions that
// cannot be compared yield nothing.
func Fixes(ctx context.Context, src Source, kev KEVSource, p domain.Package) ([]Fix, error) {
	if !Comparable(&p) {
		return nil, nil
	}
	cmp, _ := version.ForEcosystem(p.Ecosystem)
	if cmp == nil {
		return nil, nil // no ordering, so no fix can be established
	}
	advs, err := src.AdvisoriesByPackage(ctx, p.Ecosystem, p.Name)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", p.Key(), err)
	}
	var recs []record
	for _, a := range advs {
		if a.IsWithdrawn() {
			continue
		}
		// An upper bound outside of the ranges is weaker than a published
		// fix, so it does not help to establish one.
		if rec, ok := evaluate(a, &p, false); ok {
			recs = append(recs, rec)
		}
	}
	var out []Fix
	for _, grp := range groupByAlias(recs) {
		if slices.ContainsFunc(grp, func(r record) bool {
			return r.status != osvrange.NotAffected || r.adv.IsMalicious()
		}) {
			continue
		}
		fixedIn := ""
		var scored []severity.Scored
		for _, r := range grp {
			for _, s := range r.adv.Severity {
				scored = append(scored, severity.Score(s))
			}
			for _, af := range r.adv.Affected {
				if !Applies(&af, &p) {
					continue
				}
				for _, rg := range af.Ranges {
					f := closingFix(cmp, rg, p.Version)
					if f == "" {
						continue
					}
					if c, err := cmp.Compare(f, fixedIn); fixedIn == "" || (err == nil && c > 0) {
						fixedIn = f
					}
				}
			}
		}
		if fixedIn == "" {
			continue
		}
		ids := groupIDs(grp)
		fix := Fix{AdvisoryID: canonicalRecordID(grp), FixedIn: fixedIn, Rating: severity.Highest(scored)}
		fix.Aliases = without(ids, fix.AdvisoryID)
		if kev != nil {
			entries, err := lookupKEV(ctx, kev, ids)
			if err != nil {
				return nil, err
			}
			fix.KEV = strongestKEV(entries)
		}
		out = append(out, fix)
	}
	slices.SortFunc(out, func(a, b Fix) int { return strings.Compare(string(a.AdvisoryID), string(b.AdvisoryID)) })
	return out, nil
}

// closingFix returns the highest fixed version of r that is at or below v
// and ends an interval of affected versions, or "" when there is none or
// the versions cannot be compared.
func closingFix(cmp domain.VersionComparator, r domain.Range, v string) string {
	if r.Type != domain.RangeSemver && r.Type != domain.RangeEcosystem {
		return ""
	}
	best := ""
	for _, e := range r.Events {
		if e.Fixed == "" {
			continue
		}
		c, err := cmp.Compare(e.Fixed, v)
		if err != nil {
			return ""
		}
		if c > 0 {
			continue
		}
		if best != "" {
			if c, err := cmp.Compare(e.Fixed, best); err != nil || c <= 0 {
				continue
			}
		}
		// Some earlier version must have been affected.
		if slices.ContainsFunc(r.Events, func(i domain.RangeEvent) bool {
			if i.Introduced == "" {
				return false
			}
			if i.Introduced == "0" {
				return true
			}
			c, err := cmp.Compare(i.Introduced, e.Fixed)
			return err == nil && c < 0
		}) {
			best = e.Fixed
		}
	}
	return best
}
