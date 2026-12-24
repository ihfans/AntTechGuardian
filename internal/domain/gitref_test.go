// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"strings"
	"testing"
)

func TestClassifyGitRef(t *testing.T) {
	sha := "11bd71901bbe5b1630ceea73d27597364c9af683"
	for ref, want := range map[string]GitRefKind{
		sha:                           GitRefCommit,
		strings.ToUpper(sha):          GitRefCommit,
		strings.Repeat("1", 40):       GitRefCommit,
		sha[:39]:                      GitRefPossibleShortCommit,
		sha[:7]:                       GitRefPossibleShortCommit,
		"deadbeef":                    GitRefPossibleShortCommit,
		sha[:6]:                       GitRefTagOrBranch,
		sha + "0":                     GitRefTagOrBranch,
		strings.Repeat("a", 64):       GitRefTagOrBranch,
		"20231201":                    GitRefTagOrBranch, // a date, not a SHA
		"v4":                          GitRefTagOrBranch,
		"v4.1.1":                      GitRefTagOrBranch,
		"main":                        GitRefTagOrBranch,
		"releases/v1":                 GitRefTagOrBranch,
		"refs/tags/v1":                GitRefTag,
		"refs/heads/main":             GitRefBranch,
		"refs/pull/1/head":            GitRefOther,
		"refs/heads/" + sha:           GitRefBranch,
		"":                            GitRefTagOrBranch,
		"v" + sha[:39]:                GitRefTagOrBranch,
		"g" + strings.Repeat("a", 39): GitRefTagOrBranch,
	} {
		if got := ClassifyGitRef(ref); got != want {
			t.Errorf("ClassifyGitRef(%q) = %q, want %q", ref, got, want)
		}
	}
}
