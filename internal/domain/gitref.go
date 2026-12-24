// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "strings"

// GitRefKind says what can be known about a git reference from its text
// alone, without asking the repository.
type GitRefKind string

// Git reference kinds.
const (
	// GitRefCommit: a full commit SHA (40 hexadecimal characters). GitHub
	// refuses branches and tags with such a name, so it is a commit.
	GitRefCommit GitRefKind = "commit"
	// GitRefPossibleShortCommit: 7 to 39 hexadecimal characters, with at
	// least one letter. It has the form of an abbreviated commit SHA, but a
	// tag or a branch can have such a name too.
	GitRefPossibleShortCommit GitRefKind = "possible_short_commit"
	// GitRefTag: a tag, because the reference says so ("refs/tags/...").
	GitRefTag GitRefKind = "tag"
	// GitRefBranch: a branch, because the reference says so
	// ("refs/heads/...").
	GitRefBranch GitRefKind = "branch"
	// GitRefTagOrBranch: a name such as "v4" or "main". Only the repository
	// knows whether it is a tag or a branch.
	GitRefTagOrBranch GitRefKind = "tag_or_branch"
	// GitRefOther: another fully qualified reference, such as
	// "refs/pull/1/head".
	GitRefOther GitRefKind = "other"
)

const (
	gitSHALength      = 40
	gitShortSHALength = 7
)

// ClassifyGitRef returns the kind of a git reference. It never guesses: a
// name that looks like a version is not taken for a tag, and one that looks
// like a default branch is not taken for a branch.
func ClassifyGitRef(ref string) GitRefKind {
	switch {
	case strings.HasPrefix(ref, "refs/tags/"):
		return GitRefTag
	case strings.HasPrefix(ref, "refs/heads/"):
		return GitRefBranch
	case strings.HasPrefix(ref, "refs/"):
		return GitRefOther
	case strings.Trim(ref, "0123456789abcdefABCDEF") != "":
		return GitRefTagOrBranch
	case len(ref) == gitSHALength:
		return GitRefCommit
	case len(ref) >= gitShortSHALength && len(ref) < gitSHALength && strings.Trim(ref, "0123456789") != "":
		return GitRefPossibleShortCommit
	}
	return GitRefTagOrBranch
}
