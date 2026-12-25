<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0017: Severity scores and the first risk model

- Status: Accepted
- Date: 2026-12-23

## Context

Findings need a priority. The OSV exports carry CVSS vectors (v3.0, v3.1,
v4.0, and some v2) but no scores: in a database with Go, PyPI, npm and
crates.io data, none of the 31,460 severity entries has a published score,
and 4,007 advisories have only a CVSS v4.0 vector. CVSS v4.0 scoring uses a
lookup table of macro vectors published by FIRST, which must not be
retyped by hand. The CISA KEV catalog is stored in the database and must
raise the priority of exploited vulnerabilities.

## Decision

- **Scores from vectors.** Base scores are computed from the vector with
  `github.com/pandatix/go-cvss` v0.6.4 (MIT, no runtime dependencies), which
  implements CVSS 3.0, 3.1 and 4.0 including the v4.0 lookup data. Results
  were checked against reference scores of the specifications and the
  advisory pages (for example 9.8, 6.1, 9.3, 8.5, and 7.5 for
  GHSA-c2qf-rxjj-qqgw). Every computed score is marked `computed`. A
  published score, when present, is kept and wins over the computed one;
  a disagreement is reported. CVSS v2 and vectors that do not parse give
  no score and the rating "not available", never 0.
- **Every entry stays visible.** Each severity entry of each record of the
  finding is recorded as `severity` evidence; none replaces another.
- **Base level.** The most severe rating among the records that found the
  version affected (extended to ratings in words by
  [ADR-0044](0044-publisher-severity-rating.md)). Taking the most severe one is conservative: different
  sources disagree, and a lower one should not hide a higher one.
- **Rules.** `risk-model/v0`, documented in `docs/risk-model.md`:
  malicious package is critical; KEV is at least high; KEV with known
  ransomware use is critical; missing data is unknown. Each finding
  records the model, its signals and the rules that fired, including
  `kev-unavailable` when the database holds no KEV catalog.
- **KEV matching.** A finding is in KEV when any identifier of its alias
  group, or a CVE alias of one of its records, is a catalog entry. When
  several entries apply, the one with known ransomware use (then the
  earliest) is shown.
- **Ecosystems without advisory data.** Ecosystems that have no advisory
  source (such as container image references) are not matched and not
  required in the database; their packages are listed as not matched.

## Consequences

- Findings are sorted by risk and the text output starts with the most
  urgent ones.
- The level depends on CVSS data that sources may later revise; the
  stable finding identity does not.
- EPSS, public exploits, reachability and exposure are not evaluated yet;
  `risk-model/v1` will add them.
