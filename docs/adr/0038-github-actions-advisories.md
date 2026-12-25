<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0038: Matching GitHub Actions with advisories

- Status: Accepted
- Date: 2026-12-25

This replaces the section "Matching" of [ADR-0030](0030-github-actions-references.md) and the last consequence of [ADR-0031](0031-github-advisory-database.md).

## Context

A workflow names an action and a git ref, an advisory names a repository and version ranges. OSV defines the ecosystem `GitHub Actions` but no order for its versions, and api.osv.dev answers only for versions that an advisory lists: it reports nothing for `tj-actions/changed-files` 45.0.7, which the published range (before 46.0.1) contains.

All 66 advisories of the ecosystem were read on 2026-12-25 (one withdrawn). They have these forms:

| Form | Records |
| --- | --- |
| Range of versions without the `v` of the tags | All but one |
| Shortened bounds (`41`, `6`, `3`) | 9 entries |
| One listed version, `1`, that is a moving tag (`reviewdog/action-setup@v1`) | 1 |
| Git range next to the version range | 12 records, 5 repositories |
| Name in mixed case (`Azure/setup-kubectl`) | 9 records |
| Name with a path (`super-linter/super-linter/slim`) | 1 |
| Name that is a URL, with a path (`https://github.com/pytorch/pytorch/.github/actions/...`) | 1 |
| No upper bound although GitHub shows one elsewhere | 2 |

## Decision

**What is compared.** Only an action used by a complete version number: `v45.0.7`, `45.0.7` or `refs/tags/v45.0.7`. It becomes a finding like any other package, with the same policy and exit codes.

**What is not checked.** These are listed under `not_checked` with their advisories. They are not findings, not failed evaluations, and do not change the exit code of a scan:

- An action pinned to a commit. Only the repository knows which release a commit is. The version in the comment next to it is shown as information and never decides: nobody verifies it.
- A tag or branch that can move (`v4`, `v4.1`, `main`), also when every release of the series is affected.

Pinning to a commit is the recommended practice, so failing on it would punish the safest form. Actions that are not compared and that no advisory names are counted in the text, and `packages[].compared` is `false` for each of them.

**Names.** The package is the repository, so the lookup key is `owner/repo` in lower case, without `https://github.com/` and without a path. A migration computes it for stored advisories. An advisory with a path applies only where the project uses that path, compared with the references in the files. One without a path applies to every action of the repository.

**Versions.** One or more numbers, optionally with `refs/tags/`, `v`, a pre-release and build metadata; missing numbers are zero; order as in Semantic Versioning. So `41` as a fixed version is 41.0.0. As a listed or last affected version a short number is ambiguous: `1` can be the release 1.0.0 or every release that the tag `v1` pointed to. For the other versions of that series the answer is "cannot be decided".

**Fail closed.** For a complete version, an advisory that cannot be decided is `MATCH_INCOMPLETE` (exit code 3), as in every ecosystem ([ADR-0013](0013-vulnerability-matching.md)). That covers the ambiguous numbers above and versions outside the version range of an advisory that also has a git range. (The latter are decided by the version range since [ADR-0059](0059-git-ranges-next-to-release-ranges.md).)

**Data.** A project that uses an action needs a current `osv-direct` export of `GitHub Actions`. Without it the scan ends with `DB_MISSING` (exit code 3) and prints the command that imports it. This also holds when every action is pinned to a commit, because only the data tells which of them have advisories. Data from `--source ghsa` is used in addition and does not replace the export, as for every ecosystem.

**Confidence.** The affected version of a finding is `medium`, not `high`: a tag can be moved to other code. In the attack on `tj-actions/changed-files`, old release tags were moved to the malicious commit.

**explain** uses the same rules. It lists commits and moving names as not compared, never as unaffected. Because it answers a question about one advisory, it keeps exit code 3 when that answer is open, as for any dependency without a known version.

## Consequences

- Every project with a workflow that uses an action needs one more import, about 0.1 MiB. Until then its scans fail with exit code 3, also where they passed before. The database must be migrated once by any `antguard db update`.
- Some fixed versions stay undecided: `pypa/gh-action-pypi-publish@v1.14.3` is the fixed release, but the advisory also has a git range (decided since [ADR-0059](0059-git-ranges-next-to-release-ranges.md)). The same holds for `reviewdog/action-setup@v1.5.0` because of the listed version `1`.
- GHSA-vqf5-2xx6-9wfm has an entry for `github/codeql-action` from 2.26.11 without an upper bound in the range; GitHub states "< 3.0.0" next to it. [ADR-0039](0039-upper-bound-outside-the-range.md) applies that bound, so newer versions such as `v4.39.7` are not reported.
- An attack that moves a release tag is not visible: `v46.0.1` is judged by its name.
- On 18,702 tags of the 50 repositories with advisories, the verdicts were the same as those of a separate evaluator written in Python for this check: 25,615 pairs of advisory and version, no difference.

## Alternatives considered

- **Use the version comment of a pinned commit**, with low confidence. It is a claim that anyone can write; the same commit is found with different comments. A wrong comment would hide an advisory or invent a finding.
- **Fail on a moving name when an advisory exists.** A moving name usually points to the newest release, which most advisories no longer affect. Such a rule would fail every project that uses `actions/download-artifact@v4`, for a flaw fixed in 4.1.3.
- **Scan without the data and say so.** Projects would keep passing, but the gap would look like a result. No other ecosystem works like that.
- **Ask the GitHub API which release a commit is.** A scan never uses the network.
- **Store the full name with its path as key.** Finding the advisories of a repository would need a prefix search in every consumer.
