<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0044: Severity ratings that a publisher states in words

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

The base level of `risk-model/v0` came from CVSS vectors alone ([ADR-0017](0017-severity-and-phase-one-risk.md)). Some advisories have none. The GitHub Advisory Database still rates them, in `database_specific.severity`, with one of the words `LOW`, `MODERATE`, `HIGH` and `CRITICAL`. Such findings had the level `unknown` and failed every scan as `severity-unknown` ([ADR-0026](0026-built-in-policy.md)), although the publisher had judged them, some as low.

## Decision

1. **The rating of GitHub is used when a record has no CVSS vector.** The four words map to `low`, `medium`, `high` and `critical`. Only records with a `GHSA-` identifier are read, because other databases use the field with meanings of their own.
2. **It is never turned into a score.** The evidence has the type `publisher_rating`, the word as published and no score or vector. The report has it in `risk.publisher_rating`; `risk.cvss_rating` stays `unknown`. The rule `base-publisher-rating` says when it decided the level.
3. **A vector always comes first within a record.** This also holds for a vector that gives no score, such as CVSS v2 or one that does not parse: the rating stays unknown and the finding fails.
4. **The most severe rating wins between records**, as before. A low rating of GitHub does not lower the level that the vector of an alias gives, and a high one raises it.
5. **Unknown words stay unknown.** The comparison is exact. A new or misspelled word is shown in the evidence and rates nothing.
6. **The policy does not distinguish the two.** A level from a stated rating is compared with `policy.fail_severity` like any other. Malware and KEV rules are not affected.
7. **The emergency exemption of the [release cooldown](0022-release-cooldown.md) does not use it.** The exemption relaxes a check, so it still needs a critical CVSS rating or a KEV entry.
8. **Existing databases are filled by a migration** from the original records, as in [ADR-0039](0039-upper-bound-outside-the-range.md): an update skips an export that did not change. The word is stored as published.

## Consequences

- Fewer findings are `severity-unknown`. Those that GitHub rates as low or moderate become warnings, so a scan that failed only because of them passes. Those rated high or critical fail as `severity-threshold`.
- The level depends on a judgement whose reasons are not published. The report says so next to the level.
- Advisories without a vector and without a rating, such as many of RustSec that GitHub did not review, stay `unknown`.
- The model keeps the name `risk-model/v0`. No release contains it yet.
