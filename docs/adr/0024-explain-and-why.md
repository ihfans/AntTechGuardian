# ADR-0024: The explain and why commands

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`antguard scan` lists findings with their evidence, but a user who reads about a vulnerability asks a different question: "does CVE-X concern this project, and why?". A related question is "why is this package here at all?". Both have answers that are easy to get wrong in a dangerous direction: a bare "no match" can mean that the installed version is fixed, that the version is unknown, that the advisory cannot be evaluated, that a lockfile was not read, or that the local database never heard of the identifier.

## Decision

1. **Same engine as the scan.** `explain <id> [path]` and `why <package> [path]` scan the project exactly like `scan` (same adapters, limits and acknowledged gaps). `explain` uses the result of the same matcher and never decides on its own whether a version is affected, so the two commands cannot disagree.
2. **Lookup.** `explain` accepts any identifier of an advisory record, including aliases, and the stable ID of a finding. CVE, GHSA, EUVD and MAL identifiers are accepted in any letter case; others are tried as given and then in upper case. `why` accepts a name, `name@version` or a Package URL. A name is compared in every ecosystem with that ecosystem's name key, and a Package URL only in its own. Qualifiers of a Package URL are ignored. `explain` also accepts the rules of antguard (`AG-LOCK-*`, `AG-CI-*`, `AG-DEPCONF-*`, `AG-REL-001`) in any letter case: it runs the check of that rule only and answers `rule_findings` or `rule_no_findings` with what the rule could not check. Any other identifier with such a prefix is a usage error. Only `AG-CI-002` and `AG-REL-001` read the database; when it is missing, or stale under the enforced freshness policy, the exit code is 3. Problems with data that the rule does not use do not count. A rule that had nothing to compare, such as `AG-DEPCONF-001` without `internal_packages`, says so.
3. **Named answers.** The `status` of `explain` is one of `affected`, `undetermined`, `not_checked` (the version is not known), `no_database`, `unknown` (identifier not in the database), `withdrawn`, `not_affected` and `package_absent`. With several packages, the first that applies in this order wins, and every package is listed. The status of `why` is `found`, `other_versions`, `declared_only` or `not_found`. No answer is phrased as "safe", and `unknown` states that the vulnerability may still exist.
4. **Exit codes.** An explanation is not a policy verdict, so exit code 1 is never used:

   | Outcome | Exit code |
   | --- | --- |
   | The question was answered: affected, not affected, withdrawn, package absent; for `why` also when the package is not in the project | 0 |
   | Invalid identifier, package, path or flag | 2 |
   | A file was not read, or a walk limit was hit (as in `scan`) | 3 |
   | Database missing, without data for an ecosystem in use, or stale under the enforced freshness policy (`explain` only) | 3 |
   | The advisory names a package of the project whose version cannot be decided or is not known (`MATCH_INCOMPLETE`) | 3 |
   | The identifier is neither in the database nor among the findings (`LOOKUP_NOT_FOUND`, a new reason code) | 3 |

   What `scan` could not decide about other advisories does not affect the answer. An unpinned dependency does not fail a scan by itself, but here it is the subject of the question, so it does. Coverage gaps count also when a match was found, because the list of affected packages may be longer; they can be accepted with `scope.acknowledge_unsupported`, and there is no `--allow-partial`.
5. **Nothing invented.** EPSS, reachability, provenance and the upgrade command are shown as not available and listed in `not_available` in JSON. The minimum fixed version is the lowest *published* fixed version that is above the installed one and that no record of the same vulnerability lists as affected; when versions cannot be ordered none is named. Commits named by GIT ranges are not shown as fixed versions. `why` makes no suggestions when nothing matches.
6. **Paths.** Paths are shown as one tree, the shortest first: at most 5 per finding (the number the matcher records) and 10 for `why`. The number left out is counted by a walk with a fixed budget, since a graph can have exponentially many paths; when the budget is not enough the count is given as "at least". A package without a recorded path (for example an indirect Go module) says so.
7. **Untrusted text.** Advisory summaries, names, versions and arguments are printed with every character that is not printable replaced by an escape such as `\u202e`: control characters, ANSI sequences, bidirectional controls and zero-width characters. The JSON output uses the same escapes, which leaves the data unchanged for a parser.

## Consequences

- Scripts can tell the reasons for "no match" apart by `status`, and an exit code of 0 always comes with a complete answer.
- `explain` returns 0 for a project that is affected. Builds must be gated with `scan`.
- The dependency graph is merged over all files of the project, so in a repository with several lockfiles a path can combine edges from different files, and the scope shown for a package is its scope over all paths.
- `explain` reads the database twice (matching, then lookup), which costs milliseconds because the lookups use indexes.

## Alternatives considered

- **Exit code 1 when affected.** Rejected: it would duplicate the policy decision of `scan` and later diverge from configurable policies.
- **Exit code 0 or 2 for an unknown identifier.** Zero would let a typing error or an old database read as "not concerned"; 2 would blame the arguments when the database may be the cause.
- **Counting only gaps of the ecosystems concerned.** More convenient, but it relies on the ecosystem of a file that could not be read, and it would differ from `scan`.
- **Looking up only the matcher's findings.** Simpler, but could not distinguish the reasons for "no match".
