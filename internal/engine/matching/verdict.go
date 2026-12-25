// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// Verdict is what a set of advisories says about one package version. An
// advisory group (see the package documentation) is in at most one list,
// under the identifier [Match] would use. A group in no list was evaluated
// completely and does not affect the version.
type Verdict struct {
	// Malicious are the groups that call the version malicious, Affected
	// the other groups that affect it.
	Malicious, Affected []domain.AdvisoryID
	// Undetermined are the groups that could not be decided.
	Undetermined []domain.AdvisoryID
}

// Clear reports whether every group was evaluated and none affects the
// version.
func (v *Verdict) Clear() bool {
	return len(v.Malicious) == 0 && len(v.Affected) == 0 && len(v.Undetermined) == 0
}

// Judge decides every advisory of advs for p with the rules of [Match]. It
// is meant for versions that are not in the graph, such as the target of an
// upgrade. Withdrawn advisories and those about other packages are ignored.
// p must be [Comparable].
func Judge(advs []*domain.Advisory, p *domain.Package) Verdict {
	var v Verdict
	for _, grp := range evaluateGroups(advs, p) {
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
		case slices.ContainsFunc(affected, func(r record) bool { return r.adv.IsMalicious() }):
			v.Malicious = append(v.Malicious, canonicalRecordID(affected))
		case len(affected) > 0:
			v.Affected = append(v.Affected, canonicalRecordID(affected))
		case len(open) > 0:
			v.Undetermined = append(v.Undetermined, canonicalRecordID(open))
		}
	}
	for _, ids := range []*[]domain.AdvisoryID{&v.Malicious, &v.Affected, &v.Undetermined} {
		*ids = domain.SortAdvisoryIDs(*ids)
	}
	return v
}
