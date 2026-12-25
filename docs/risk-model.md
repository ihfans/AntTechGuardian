# Risk model

> **Status.** `risk-model/v0` (described in the next section) is implemented: every finding of `antguard scan` records its level, the model version, the signals and the rules that fired. It is a first, partial version. The full model `risk-model/v1`, described in the rest of this document, is still a draft.

## `risk-model/v0` (implemented)

Rules are applied in this order. Each rule that decides or changes the level is recorded in `risk.rules` of the finding.

1. **`base-cvss`**: the base level is the most severe CVSS rating among the advisory records that found the installed version affected. `critical`, `high`, `medium` and `low` map to the risk level of the same name; a score of 0.0 (`none`) maps to `informational`. **`base-publisher-rating`**: the level comes from a rating that the publisher states in words, see below. **`base-unknown`**: without any rating the level is `unknown`, never `low`.
2. **`malicious`**: a malicious package is `critical`.
3. **`kev`**: a vulnerability in the CISA KEV catalog (matched through the CVE identifiers of the advisory and its aliases) is at least `high`.
4. **`kev-ransomware`**: a KEV entry with `knownRansomwareCampaignUse = Known` is `critical`.
5. **`kev-unavailable`**: when the database holds no KEV catalog, rules 3 and 4 cannot be evaluated, and the finding says so.

CVSS scores: OSV records publish CVSS vectors but no scores, so the base score is computed from the vector with the rules of the CVSS version the vector names (3.0, 3.1 or 4.0) and marked as `computed` in the `severity` evidence of the finding. CVSS v2 vectors and vectors that do not parse give no score and the rating `not available`, never 0. Every severity entry of every record is kept in the evidence; none replaces another.

Ratings in words: the GitHub Advisory Database rates its advisories as `LOW`, `MODERATE`, `HIGH` or `CRITICAL`, also when it publishes no CVSS vector. For a record without a vector this rating is used as `low`, `medium`, `high` or `critical`. It is the judgement of the publisher, not a score, and `antguard` never derives a number from it: the evidence has the type `publisher_rating` and the word as published, and the report keeps it in `publisher_rating`, apart from `cvss_rating`. Among several records the most severe rating decides, whichever kind it is; `base-publisher-rating` is recorded only when the stated rating is higher than every CVSS rating. Any other word, and a record whose vector gives no score, stay unknown ([ADR-0044](adr/0044-publisher-severity-rating.md)).

Not evaluated by `v0`: EPSS, public exploits, SSVC, reachability, exposure, end-of-life status and the age of the vulnerability.

Findings are listed most urgent first.

The rules on [lockfile integrity](cli.md#lockfile-integrity) do not use this model: each has a fixed level, recorded as `lockfile-integrity/v1` ([ADR-0023](adr/0023-lockfile-integrity.md)). The same holds for [dependency confusion](cli.md#dependency-confusion), recorded as `dependency-confusion/v1` ([ADR-0027](adr/0027-dependency-confusion.md)), and for [CI hardening](cli.md#ci-hardening), recorded as `ci-hardening/v1` ([ADR-0035](adr/0035-ci-hardening-rules.md)).

## Goals

Severity alone is not enough to prioritise work. AntTechGuardian will assign each finding a **risk level** using transparent, documented **decision rules** (similar in spirit to CISA's SSVC), not a weighted average of scores. Anyone must be able to see why a finding got its level.

## Risk levels

`Critical`, `High`, `Medium`, `Low`, `Informational`, `Unknown`.

`Unknown` is a real outcome: it means the inputs needed to decide are missing.

## Input signals (planned)

- CVSS base score and vector (v3.1 and v4.0)
- EPSS probability and percentile
- CISA Known Exploited Vulnerabilities (KEV) membership, including the `knownRansomwareCampaignUse` flag
- Availability of a public exploit, with its source
- SSVC decision points from CISA Vulnrichment, when available
- Malicious package flag
- End-of-life status of the component
- Certainty that the installed version is affected
- Direct vs transitive dependency, and dependency depth
- Reachability evidence
- Exposure context (development vs production, declared by the user; internet-facing assets from exposure data)
- Availability of a fixed version
- Confidence of package identification
- Age of the vulnerability

## Draft rules for `risk-model/v1`

The base level is derived from the advisory severity, then adjusted by the rules below. Rules are applied in a fixed, documented order.

1. A **malicious package** is always `Critical`.
2. A vulnerability in **KEV** is at least `High`.
3. A KEV entry with `knownRansomwareCampaignUse = Known` is `Critical`.
4. A **public exploit** (not yet in KEV) raises the level by one, and the exploit source is shown.
5. **Reachability** changes priority only when the evidence is strong enough. "Not demonstrated" never lowers a KEV or malware finding below `High`, and a `Critical` finding with that status is still shown.
6. An **internet-facing** asset (from exposure data) raises the level by one.
7. **Missing data is never treated as zero risk**: if the inputs needed by a rule are missing, the result is `Unknown`, not `Low`.
8. Findings from CI hardening, IDE extension and MCP checks use levels from their own rules, documented in this same model.

The model never claims a vulnerability is exploitable just because the dependency is installed.

## Explanation output (planned)

Each finding will record:

- model version (for example `risk-model/v1`)
- input signals and their sources
- rules that fired, in order
- a human-readable explanation
- timestamp of evaluation

## Customisation (planned)

Organisations will be able to adjust rules through policy. The output will always record which model and which overrides were used.

## Open questions

- Exact mapping from CVSS v3.1 / v4.0 and missing CVSS to the base level.
- Thresholds for EPSS-based adjustments, if any.
- What counts as "sufficient" reachability evidence per ecosystem.
