<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0059: Git ranges next to release ranges

- Status: Accepted
- Date: 2026-12-26
- Amends: [ADR-0013](0013-vulnerability-matching.md), "Strict fail-closed"

## Context

An affected entry of an OSV record can describe the same vulnerability twice: as a range of releases (`SEMVER` or `ECOSYSTEM`) and as a range of git commits (`GIT`). `antguard` has no commit graph and cannot evaluate the second. [ADR-0013](0013-vulnerability-matching.md) therefore left such an entry undecided for every version outside the release range (`MATCH_INCOMPLETE`, exit code 3), because the scanner cannot verify that the two agree.

Measurements showed what that means in practice:

- In the OSV data of 2026-12-25, 1,520 of the 1,532 active PyPI entries with a git range also have a release range, and so do all 11 of GitHub Actions. No record about a malicious package has a git range.
- In the [accuracy benchmark](../benchmarks/phase1.md), 412 of 428 undecided cases had this cause. For all of them `api.osv.dev` said "not affected".
- 10 of the 11 benchmark repositories with compared Python packages could not finish with a complete answer. An exit code that is always 3 is ignored, and then it hides the real gaps.

## Decision

**The release range decides.** When every release range of an entry can be evaluated and none contains the installed version, the entry does not affect it, and a git range in the same entry is set aside. The release range is the publisher's statement about the versions of the package that is installed. A git range describes the source repository.

**Everything else stays undecided** and ends with exit code 3:

- An entry with a git range and no release range, also when it lists versions and the installed one is not among them.
- An entry in which any release range cannot be read: an unknown type, an invalid version, no comparator for the ecosystem. The other ranges can still find the version affected, but not unaffected.
- A listed version that can mean a whole series ([ADR-0038](0038-github-actions-advisories.md)).
- A record with one entry of each kind. Only a release range in the same entry counts.

**Another record never decides.** If one record of an alias group is undecided and no other finds the version affected, the group is undecided, even if a record with a release range says "not affected".

**One rule everywhere.** Scan, `explain`, GitHub Actions, the check of upgrade targets and the search for fixes in the release cooldown use the same evaluation. It also holds for records about malicious packages. An upper bound that is stated outside of the range ([ADR-0039](0039-upper-bound-outside-the-range.md)) closes the release range before it decides, as in any other entry.

**It is visible.** The JSON report lists the records per package version in `git_ranges_set_aside`, with the total in `summary`. The text report has one line with the count, and the list with `--verbose`: a Python project can have hundreds of them, and none asks for an action. `explain` names the records next to the version that is not affected. Only records that did not affect the version because of this rule are listed. For a finding, the evidence names the range that contains the version.

## Consequences

- If the release range of a record is wrong and only its git range is right, an affected version is missed. `antguard` cannot detect such a difference; the list shows where it could exist.
- Python projects with current versions of common packages can finish with a complete answer. In the benchmark the undecided cases fell from 428 to 16, without a finding added or lost. No exit code changed there, because the same repositories also have unsupported or unreadable files.
- Fixed versions that were rejected as upgrade targets because of a git range can be suggested now.
- `pypa/gh-action-pypi-publish@v1.14.3`, the fixed release, is no longer undecided.

## Alternatives considered

- **Keep the strict rule.** Safe on paper. In 412 measured cases it found nothing and made the exit code useless for Python projects.
- **Let an alias decide.** The GitHub record of the same vulnerability often has only a release range. But records of different publishers disagree often enough that one must not silence another.
- **Evaluate the commits.** It needs a copy of each repository or a service on the network, and a trustworthy link between a release and a commit. A scan never uses the network.
- **A setting that accepts undecided advisories.** It would also accept the ranges that really cannot be read.
- **A note on every finding or package.** Hundreds of lines without an action hide the lines that need one.
