// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version"
)

// maxBound bounds the text of an upper bound that is parsed.
const maxBound = 256

// ApplyUpperBound closes the open range of af with the upper bound that the
// publisher states outside of the range
// ([domain.Affected.LastKnownAffected]). It returns a copy of af with a
// limit event, the index of the range that was closed, and true; or af
// unchanged, -1 and false.
//
// The bound can only make fewer versions affected, so it is used only when
// nothing about it is open to interpretation:
//
//   - af has exactly one version range, which has one event, "introduced";
//     a range with any other event keeps the end it was published with;
//   - the bound is "< " and one version, the only form that occurs on open
//     ranges. "<= 1.2.3" there would say which versions were known to be
//     affected, not that a later one is safe;
//   - the version parses, is not a form of zero, and is above the introduced
//     one.
//
// It is a limit and not a fixed version, because the publisher does not say
// that the version contains a fix. Listed versions stay affected.
func ApplyUpperBound(af domain.Affected) (domain.Affected, int, bool) {
	bound, ok := parseUpperBound(af.LastKnownAffected)
	if !ok {
		return af, -1, false
	}
	idx := -1
	for i, r := range af.Ranges {
		if r.Type == domain.RangeGit {
			continue // evaluated on its own, never by version
		}
		if idx >= 0 {
			return af, -1, false // which range the bound is about is not known
		}
		idx = i
	}
	if idx < 0 || len(af.Ranges[idx].Events) != 1 || af.Ranges[idx].Validate() != nil {
		return af, -1, false
	}
	r := af.Ranges[idx]
	cmp, cmpErr := version.ForEcosystem(af.Ecosystem)
	ord, issue := orderingFor(af.Ecosystem, r.Type, cmp, cmpErr)
	if issue != nil {
		return af, -1, false
	}
	upper, err := ord.parse(bound)
	if err != nil {
		return af, -1, false
	}
	if intro := r.Events[0].Introduced; intro != "0" {
		lower, err := ord.parse(intro)
		if err != nil || ord.cmp(lower, upper) >= 0 {
			return af, -1, false
		}
	}
	r.Events = []domain.RangeEvent{r.Events[0], {Limit: bound}}
	af.Ranges = slices.Clone(af.Ranges)
	af.Ranges[idx] = r
	return af, idx, true
}

// parseUpperBound returns the version of an exclusive upper bound such as
// "< 3.0.0".
func parseUpperBound(s string) (string, bool) {
	v, ok := strings.CutPrefix(strings.TrimSpace(s), "<")
	v = strings.TrimSpace(v)
	if !ok || len(v) > maxBound || strings.ContainsAny(v, "<>=!~^|,* \t\r\n") || !strings.ContainsAny(v, "123456789") {
		return "", false
	}
	return v, true
}
