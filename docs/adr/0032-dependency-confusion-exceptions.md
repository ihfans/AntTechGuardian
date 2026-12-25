# ADR-0032: Exceptions for dependency confusion

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The rules `AG-DEPCONF-001` and `AG-DEPCONF-002` ([ADR-0027](0027-dependency-confusion.md)) fail a scan at once, and moving a package to another index takes time. The only ways out were to remove the name from `internal_packages`, which switches the check off for every version and for good, or `fail_severity: critical`, which weakens the gate for all packages. The policy already has exceptions for the release cooldown ([ADR-0026](0026-built-in-policy.md)).

## Decision

1. **Same mechanism.** `policy.exceptions` accepts the two rule IDs as `rule`, next to `release-cooldown`. `reason`, `expires`, the limit of 90 days, the meaning of dates, `POLICY_INVALID` for mistakes and the statuses `applied`, `expired` and `unused` are the same. The package of a `release-cooldown` entry is checked by the same code (decision 6), with Go modules as an additional ecosystem. An entry that could never apply, such as `pkg:npm/acme-*@1.0.0`, was only listed as `unused` before and is now `POLICY_INVALID`.
2. **One rule per entry.** `AG-DEPCONF-*` or a common name is not accepted. That a version was checked and may come from the public registry (`001`) does not say that it may be looked up in several indexes (`002`).
3. **One exact version.** The purpose of the attack is to publish a higher version, so an exception without a version would accept the attack. As a result an unpinned requirement cannot have an exception: pin it first.
4. **Only these findings.** The exception replaces the verdict of `severity-threshold` for the finding of that rule. Advisories, KEV entries, malware, `AG-LOCK-*` and the cooldown for the same version are judged as before. A finding without a risk level is never accepted.
5. **`not_checked` stays.** Entries whose registry is not known are not findings, so an exception for them is `unused` and they remain listed.
6. **Strict package.** The Package URL must name a valid package of npm, PyPI or crates.io and a valid version of that ecosystem. A scope, a prefix, a range, a tag, qualifiers or another ecosystem are errors, since such an entry would never apply. It is then brought into the form that scans report: PEP 503 names and PEP 440 versions for PyPI, and an encoded slash after an npm scope is accepted. npm names keep their letter case, and crates keep `_` and `-`, because the Package URLs of a scan do; an entry with another spelling is `unused`.
7. **Report.** An accepted finding keeps its evidence, level and place in the counts. Its verdict is `ignore` with reason and expiry. The text report lists accepted findings after the others, so that they cannot push a failing one out of a shortened list. The report format becomes 1.1, because `policy.exceptions[].rule` has new values.

## Consequences

- An exception covers the version in every file of the project, like the one for the cooldown.
- The exception does not record which registry or hash was reviewed. If the public registry serves other content for the same version later, the hash in the lockfile has to catch it.
- A pull request can add an exception to `.antguard.yaml`. The report shows all of them; reading the policy from the base branch is separate work.

## Alternatives considered

- **An `except` list under `internal_packages`.** Rejected: a second mechanism, without reason and expiry.
- **Exceptions by finding ID.** Rejected: precise, but unreadable in a review, and every file would need its own.
- **Exceptions for a name without a version, for unpinned requirements.** Rejected, see decision 3.
