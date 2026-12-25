<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0057: Upgrade suggestions per file, and whether the version exists

- Status: Accepted
- Date: 2026-12-25

This extends [ADR-0042](0042-upgrade-suggestions.md).

## Context

The dependency graph merges all files of a project, and a package that one file declares counts as direct everywhere. A repository with several projects can have the same version as a direct dependency in one lockfile and as a transitive one in another. The second file then got the command for a direct dependency, or a wrong reason why there is none.

The report also said of every suggested version that nobody checked whether the registry has it, although the release index ([ADR-0021](0021-release-index.md), [ADR-0025](0025-crates-io-release-index.md)) sometimes knows.

## Decision

1. **The graph keeps the relationship per file** next to the merged one. It follows the same rules, applied to the result of one file: declared packages are direct, what they lead to is transitive, and otherwise the adapter's own statement holds. The merged relationship, scopes, depths and finding IDs do not change.
2. **Commands use the relationship in the file of the suggestion.** This also holds for the direct dependencies that are named as the origin of a transitive package, and for the search for other declared versions. If the file does not say, there is no command, even when another file declares the package.
3. **Existence comes from the release index only.** crates.io has a full list: a version on it exists, and one that is missing is rejected as `not_listed`, now also when the cooldown is turned off. The lists for Go and PyPI hold recent releases only, so a version on them exists and any other is `not_checked` with a reason. The report gives the time of that knowledge. For a file that uses another registry nothing is concluded.
4. **Yanked versions are `not_checked`.** The database does not record them. The field is in the report so that the gap is visible.

## Consequences

- `remediations[]` has a new field `relationship`, and `checks` has `exists`, `exists_as_of`, `exists_reason` and `yanked`.
- Some suggestions lose a command that did not fit their file.
- A version that was removed after the index was built still counts as existing.
- An advisory naming a version as the fix is not taken as proof that it was published.
- The database dump of crates.io has a column for yanked versions. Storing it needs a change of the database and its update.

## Alternatives considered

- **Change the relationship of the package to the one in the file.** Rejected: the same object describes the package in findings, where it stands for the project.
- **Treat a version that is missing in a list of recent releases as existing**, because it must be older. Rejected: a version that never existed is missing too.
- **Ask the registry.** Rejected: a scan never uses the network.
