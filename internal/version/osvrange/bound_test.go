// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestApplyUpperBound(t *testing.T) {
	const (
		npm     = domain.EcosystemNPM
		golang  = domain.EcosystemGo
		pypi    = domain.EcosystemPyPI
		actions = domain.EcosystemGitHubActions
		semver  = domain.RangeSemver
		eco     = domain.RangeEcosystem
	)
	git := domain.Range{Type: domain.RangeGit, Repo: "https://example.invalid/r", Events: []domain.RangeEvent{intro("0")}}
	for _, tt := range []struct {
		name  string
		af    domain.Affected
		bound string
		v     string
		want  Status
		used  bool
	}{
		{"above", entry(npm, rng(semver, intro("0"))), "< 2.0.4", "2.0.5", NotAffected, true},
		{"at the bound", entry(npm, rng(semver, intro("0"))), "< 2.0.4", "2.0.4", NotAffected, true},
		{"below", entry(npm, rng(semver, intro("0"))), "< 2.0.4", "2.0.3", Affected, true},
		{"pre-release of the bound", entry(npm, rng(semver, intro("0"))), "< 2.0.4", "2.0.4-rc.1", Affected, true},
		{"no space", entry(npm, rng(semver, intro("0"))), "<2.0.4", "2.0.5", NotAffected, true},
		{"before introduced", entry(npm, rng(semver, intro("1.0.0"))), "< 2.0.4", "0.9.0", NotAffected, true},
		{"pypi", entry(pypi, rng(eco, intro("21.12.0"))), "< 26.2.0", "26.2.0.post1", NotAffected, true},
		{"action", entry(actions, rng(eco, intro("2.26.11"))), "< 3.0.0", "v4.39.7", NotAffected, true},
		{"go pseudo-version", entry(golang, rng(semver, intro("0"))), "< 0.0.0-20260407035653-2f416e5253f1",
			"v0.0.0-20260407035652-000000000000", Affected, true},
		{"git range next to it", entry(actions, rng(eco, intro("0")), git), "< 2.0.0", "v2.0.0", NotEvaluable, true},

		// Everything else leaves the range open.
		{"no bound", entry(npm, rng(semver, intro("0"))), "", "9.0.0", Affected, false},
		{"last known", entry(npm, rng(semver, intro("0"))), "<= 1.2.3", "9.0.0", Affected, false},
		{"exact", entry(npm, rng(semver, intro("0"))), "= 1.2.3", "9.0.0", Affected, false},
		{"lower bound", entry(npm, rng(semver, intro("0"))), "> 1.2.3", "9.0.0", Affected, false},
		{"two conditions", entry(npm, rng(semver, intro("0"))), ">= 1.0.0, < 1.2.3", "9.0.0", Affected, false},
		{"two bounds", entry(npm, rng(semver, intro("0"))), "< 1.0.0, < 1.2.3", "9.0.0", Affected, false},
		{"alternatives", entry(npm, rng(semver, intro("0"))), "< 1.0.0 || < 1.2.3", "9.0.0", Affected, false},
		{"not a version", entry(npm, rng(semver, intro("0"))), "< next", "9.0.0", Affected, false},
		{"not a version of the ecosystem", entry(npm, rng(semver, intro("0"))), "< 1.0", "9.0.0", Affected, false},
		{"wildcard", entry(npm, rng(semver, intro("0"))), "< 1.*", "9.0.0", Affected, false},
		{"zero", entry(npm, rng(semver, intro("0"))), "< 0.0.0", "9.0.0", Affected, false},
		{"empty", entry(npm, rng(semver, intro("0"))), "<", "9.0.0", Affected, false},
		{"too long", entry(npm, rng(semver, intro("0"))), "< 1.0.0-" + strings.Repeat("a", maxBound), "9.0.0", Affected, false},
		{"below introduced", entry(npm, rng(semver, intro("3.0.0"))), "< 2.0.0", "9.0.0", Affected, false},
		{"equal to introduced", entry(npm, rng(semver, intro("3.0.0"))), "< 3.0.0", "9.0.0", Affected, false},
		{"range has an end", entry(npm, rng(semver, intro("0"), fixed("8.0.0"))), "< 2.0.0", "5.0.0", Affected, false},
		{"range has a last version", entry(npm, rng(semver, intro("0"), last("8.0.0"))), "< 2.0.0", "5.0.0", Affected, false},
		{"reopened range", entry(npm, rng(semver, intro("0"), fixed("1.0.0"), intro("3.0.0"))), "< 4.0.0", "5.0.0", Affected, false},
		{"two version ranges", entry(npm, rng(semver, intro("0")), rng(semver, intro("3.0.0"))), "< 4.0.0", "5.0.0", Affected, false},
		{"no comparator", entry("Debian:12", rng(eco, intro("0"))), "< 4.0.0", "5.0.0", NotEvaluable, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.af.LastKnownAffected = tt.bound
			events := slices.Clone(tt.af.Ranges[0].Events)
			got, i, used := ApplyUpperBound(tt.af)
			if r := Evaluate(got, tt.v); r.Status != tt.want || used != tt.used || used != (i == 0) {
				t.Errorf("%s: %s, used %v (range %d); want %s, %v", tt.v, r.Status, used, i, tt.want, tt.used)
			}
			if !slices.Equal(events, tt.af.Ranges[0].Events) {
				t.Error("the published range was changed")
			}
			if len(got.FixedVersions()) != len(tt.af.FixedVersions()) {
				t.Error("the bound became a fixed version")
			}
		})
	}

	// A listed version is published as affected, whatever the bound says.
	af := entry(npm, rng(semver, intro("0")))
	af.LastKnownAffected, af.Versions = "< 2.0.0", []string{"2.1.0"}
	closed, _, _ := ApplyUpperBound(af)
	expect(t, closed, check{"2.1.0", Affected}, check{"2.0.0", NotAffected})
}
