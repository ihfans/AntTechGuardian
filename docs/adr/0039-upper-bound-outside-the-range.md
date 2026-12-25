<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0039: Upper bounds that GitHub states outside of the range

- Status: Accepted
- Date: 2026-12-25

This refines the evaluation of ranges in [ADR-0013](0013-vulnerability-matching.md).

## Context

Some entries of the GitHub Advisory Database have a range that starts and never ends, although GitHub knows the end. It is in a field next to the range, which the OSV schema leaves to each database:

```json
"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.26.11"}]}],
"database_specific": {"last_known_affected_version_range": "< 3.0.0"}
```

Read as published, GHSA-vqf5-2xx6-9wfm affects every later version of `github/codeql-action`, also `v4.39.7`. Its text says "2.26.11 and < 3".

All records of the OSV exports of npm, PyPI, Go, crates.io and GitHub Actions and of GitHub's own export were read on 2026-12-25:

| Form of the field | Entries | On a range without an end |
| --- | --- | --- |
| `<= version` | 16,707 | None |
| `< version` | 1,226 | All that have the field |

No value has another form, and no record about a malicious package has the field.

## Decision

**When the bound is used.** It closes a range only when nothing about it is open to interpretation:

- The entry has one version range, and that range has one event, `introduced`. An end that the range states itself always wins.
- The value is `<` and one version.
- The version parses by the rules of the ecosystem, is not zero, and is above the introduced version.

In every other case the bound is ignored and the range stays open, so the version stays affected. `<= 1.2.3` on an open range does not occur. If it appears, it is ignored too: it would name the versions known to be affected when it was written, which does not say that a later one is safe.

**What it never changes.**

- Groups about a malicious package. When any record of the group is about malware, the ranges are used as published.
- Versions that the entry lists.
- Other records of the same vulnerability. One that finds the version affected still decides, as before.
- Git ranges, which stay impossible to evaluate.
- Fixed versions. The bound says where the affected versions end, not that a fix was released there. It is not shown as a fixed version, and it does not exempt a new release from the [cooldown](0022-release-cooldown.md).

**It is visible.** The evidence of a finding inside such a range has the facts `upper_bound` and `upper_bound_source`. `antguard explain` names the advisory, the published range, the bound and its field for every installed version that is not affected only because of the bound.

**Existing databases.** An update skips an export that did not change, so a new column would stay empty for as long as the export does. The migration therefore fills it from the original records, which the database keeps. It needs no download. A scan refuses a database without the column (`DB_UNVERIFIED`, exit code 3) until any `antguard db update` has migrated it.

## Consequences

- `github/codeql-action@v4.39.7` is no longer reported for GHSA-vqf5-2xx6-9wfm.
- For the packages with such an entry, every version named in the database was matched with and without the bound. Findings disappeared in all five ecosystems, always at or above the bound; none appeared for another vulnerability, and no undecided result changed. The 70 dependency fixtures of this repository have the same 926 findings as before.
- For most versions of the Go modules concerned the finding stays, because the record of the Go vulnerability database has no end either. It is then named after that record (`GO-...`), so its identifier changes, and its risk comes from that record alone.
- A wrong bound at GitHub hides an affected version. The risk is accepted because the bound has the same publisher as the range it completes, and `explain` shows it.
- For PyPI, OSV lists the versions of an open range, including those above the bound. They stay affected: `plane` 0.2.1 is reported although the bound is `< 0.2.1`.

## Alternatives considered

- **Add the bound to the stored range as a fixed version.** The report would then recommend a version that nobody called fixed, and the origin of the value would be lost.
- **Clear the stored ETags so that the next update downloads everything.** That costs several hundred MiB, does nothing for an ecosystem that is not updated, and is not possible in air-gapped mode.
- **Let the bound replace a published end.** Where both exist they differ only in form (`<= 3.28.2` and fixed in 3.28.3), and the range is the part that the schema defines.
- **Ignore the versions that OSV lists above the bound.** Nothing in the record says whether a list was derived from the range or written by the publisher.
