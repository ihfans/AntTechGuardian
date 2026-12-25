// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// UpperBoundSource names the field of the GitHub Advisory Database that
// upper bounds outside of the ranges come from.
const UpperBoundSource = "database_specific.last_known_affected_version_range"

// Bounded is an advisory entry whose range, as published, contains a version
// that the upper bound next to the range excludes.
type Bounded struct {
	AdvisoryID domain.AdvisoryID
	// Source is the intelligence provider of the record.
	Source string
	// Range is the range as published and UpperBound the bound, for example
	// "introduced 2.26.11" and "< 3.0.0".
	Range      string
	UpperBound string
}

// BoundedOut returns the entries of the active records that do not match p
// only because of an upper bound outside of their range, in the order of the
// records. The records must be all that [Match] considers for p, or those of
// one alias group.
func BoundedOut(records []*domain.Advisory, p *domain.Package) []Bounded {
	if !Comparable(p) {
		return nil
	}
	var out []Bounded
	for _, grp := range evaluateGroups(records, p) {
		if slices.ContainsFunc(grp, func(r record) bool { return r.adv.IsMalicious() }) {
			continue
		}
		for _, r := range grp {
			for _, af := range r.adv.Affected {
				if !Applies(&af, p) {
					continue
				}
				closed, i, ok := osvrange.ApplyUpperBound(af)
				if !ok || osvrange.Evaluate(af, p.Version).Status != osvrange.Affected ||
					osvrange.Evaluate(closed, p.Version).Status == osvrange.Affected {
					continue
				}
				out = append(out, Bounded{
					AdvisoryID: r.adv.ID, Source: r.adv.Provenance.Source,
					Range: describeRange(af.Ranges[i]), UpperBound: af.LastKnownAffected,
				})
			}
		}
	}
	return out
}

// AnyAffects reports whether one of the active records of an alias group finds
// p affected, by the rules of [Match].
func AnyAffects(records []*domain.Advisory, p *domain.Package) bool {
	return slices.ContainsFunc(evaluateGroups(records, p), func(grp []record) bool {
		return slices.ContainsFunc(grp, func(r record) bool { return r.status == osvrange.Affected })
	})
}
