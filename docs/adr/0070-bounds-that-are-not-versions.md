<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0070: Bounds that are not versions, and ranges with several ends

- Status: Accepted
- Date: 2027-01-01, last changed 2027-01-02 (four parts, suffixes without a dash, PyPI)
- Amends: [ADR-0013](0013-vulnerability-matching.md), "Strict fail-closed"

## Context

Some advisories state a range with a bound that is not a valid version of the ecosystem: `19.03.9` and `17.06.0-ce` for `github.com/docker/docker`, `13.0` for `next`. The OSV export of 2026-12-26 has 153 such bounds. One of them made the whole range undecided, so every project that uses the package ended with exit code 3, whatever version it had.

Another 27 ranges have several `last_affected` events, and 21 of them have more ends than starts. PYSEC-2024-311 (`wasmtime`) has one start and 15 ends. Read by the schema, the first end closes the range, so 25.0.1 was reported as not affected although the advisory names it.

## Decision

**A bound is replaced by the versions it can mean, and all of them must agree.** If the readings give different answers, the range stays undecided.

For Go, npm and crates.io:

| Bound | Readings |
|---|---|
| `19.03.9` | 19.3.9 |
| `17.06.0-ce` | 17.6.0-ce and 17.6.0 |
| `13.0` as `introduced` or `fixed` | 13.0.0 with and without its pre-releases |
| `13.0` as `last_affected` | 13.0.0 and every 13.0.x |
| `2.10-rc2` (only alpha, beta and rc) | 2.10.0-rc2 and what `2.10` can mean |
| `0.9.1.3` | from the first pre-release of 0.9.1 to the last version before 0.9.2 |
| `9.6.0b1` as `introduced` (only a, b and rc) | the first pre-release of 9.6.0, and 9.6.0 |
| `9.6.0b1` as `fixed` or `last_affected` | the same as with a fourth part |
| `11.0.6+security-01` (not valid in Go) | 11.0.6 and every later build before 11.0.7 |

For PyPI, and only as `fixed` or `last_affected`:

| Bound | Readings |
|---|---|
| `2.6.0-NA` | 2.6.0, and everything up to its last post-release. NA is how vulnerability databases write that a product version has no update level |
| `2.6.0-cu124` | from the first pre-release of 2.6.0 to its last post-release. It is a build for a CUDA version, 2.6.0+cu124 in PEP 440 |
| any other suffix, such as `0.8.3ubuntu7.5`, `7.2.0-12.1`, `0.9-stable` | from the first pre-release of that release without an upper end |

The last row decides only versions below the named release. Most of these suffixes come from a Linux distribution, which adds a fix to an old release. That says nothing about the later releases of the project, so they stay undecided.

**Everything else stays undecided:** one part, five or more parts, two or four parts with a leading zero (`1.07` can be 1.7 or 1.0.7), other suffixes without a dash, dates, an invalid `introduced` on PyPI, `limit` events, more than four such bounds in a range, and every invalid bound of GitHub Actions.

**Installed versions are read strictly, as before.** A Go pseudo-version below an `introduced` bound that had to be read this way is undecided: its base version can be older than its code.

**Such a bound is never an upgrade target.** It is shown as the advisory writes it, but no package has that version.

**A range with several ends.** A version equal to any `last_affected` is affected. A version between two ends without a start between them is undecided if one of the ends is `last_affected`. Several `fixed` events follow the schema: the first one closes the range.

## Comparison with api.osv.dev

`scripts/osv-bounds` asks antguard and `api.osv.dev` about versions on both sides of every bound of the ranges that have an invalid one. With the OSV exports of 2027-01-02 (153 such bounds) these were 2726 questions:

| | API: affected | API: not affected |
|---|---:|---:|
| affected | 916 | 160 |
| not affected | 0 | 901 |
| undecided | 328 | 421 |

- **The API never reported a version that antguard calls not affected.**
- **All 160 differences are on PyPI.** They fit an API that sorts an invalid PyPI version below every valid one. The range from `0` to `2.6.0-NA` is then empty, and the API reports PYSEC-2025-196 for no version of `torch`, although its text says "found in PyTorch 2.6.0". For 56 of the 160, the API reports the same vulnerability through another record with a valid range.
- **In Go, npm and crates.io every decided version has the same answer.**

An earlier draft read `0.7.11p3` as a patch level, so that 0.7.12 and later were not affected. The API disagreed for 8 questions about `buildbot`. The reading did not help any published version, so it was dropped.

## Consequences

- Projects with a current version of these packages get an answer, and affected versions are now a finding instead of an undecided advisory.
- A version between two `last_affected` ends was "not affected" and is now undecided, which gives exit code 3. `api.osv.dev` reports such versions as affected.
- Some records name a single version as `last_affected` and start at `0`. Older versions are then reported as affected, as the record says, even when another record about the same vulnerability starts later. PYSEC-2024-264 (`apache-airflow` 2.9.0) is such a case. The same happens with valid bounds.
- `2.6.0+cu124` is affected for a bound `2.6.0-NA`, like 2.6.0 itself ([ADR-0072](0072-local-builds-of-python-releases.md)). It was undecided before.
- If a publisher means something else by a bound than the readings above, the answer can be wrong.
