<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0072: Local builds of Python releases

- **Status:** Accepted
- **Date:** 2027-01-02

This amends [ADR-0013](0013-vulnerability-matching.md) and [ADR-0070](0070-bounds-that-are-not-versions.md).

## Context

A Python version can have a local label: `2.6.0+cu124` is the build of `torch` 2.6.0 for CUDA 12.4, and `2.6.0+cpu` the one without CUDA. PEP 440 sorts such a build above its release.

Advisories name the release. GHSA-f4hp-rmr7-r7v8 says "found in PyTorch 2.6.0", with the range from `0` to the last affected version `2.6.0` and a list of versions that ends with `2.6.0`. Compared strictly, `2.6.0+cu124` is above the range and not in the list, so antguard reported the same code as not affected. `api.osv.dev` gives the same answer.

For a fixed version the order is right: a build of the fixed release contains the fix.

## Decision

1. **What an advisory says about a release as `last_affected` or as a listed version also holds for its local builds.** PEP 440 has the same rule for version specifiers: the local label of a candidate is ignored for `<=` and `==` when the specifier has none.
2. **Everything else is compared as before.** `introduced`, `fixed` and `limit` already give a build the answer of its release. A post-release such as `2.6.0.post1` is another release.
3. **A bound or a listed version with a label is exact.** It says nothing about the other builds or about the release beyond the order of PEP 440.
4. **An advisory can name a build as the fix.** With the fix `1.2.3+sec.2`, that build and later ones of 1.2.3 are not affected, even when 1.2.3 is listed.
5. **The evidence says so.** It names the release, and the fact `build_of` in the JSON report holds it.

This concerns PyPI only. Semantic Versioning ignores build metadata when it orders versions.

## Effect

The PyPI export of OSV of 2027-01-02 was evaluated for the label `+cu124` on every valid bound and on the first and last listed version of each entry, 90,146 versions:

| Release, build | Before | After |
|---|---:|---:|
| affected, affected | 58,970 | 68,487 |
| affected, not affected | 9,407 | 0 |
| affected, undecided | 110 | 0 |
| not affected, not affected | 21,653 | 21,653 |
| undecided, undecided | 6 | 6 |

Most of the difference, 7,782 of 9,517, is in records about malicious packages, which list single versions.

With the same advisories, a requirements file with `torch==2.6.0+cu124` or `torch==2.6.0+cpu` has 24 findings instead of 19, the same number as `torch==2.6.0`. One undecided advisory remains for all three, so the exit code is still 3. `torch==2.7.1+cu126` has one finding more and nothing undecided: exit code 1 instead of 3.

## Consequences

- antguard reports builds as affected that `api.osv.dev` does not report.
- A vendor can add a fix to an old release and publish it as a local build. The advisory does not know that build, so it is reported as affected. That was already the case for a release inside a range.
- PYSEC-2025-191 names `2.6.0+cu124` as the last affected version. By the order of PEP 440, `2.6.0+cu126` is then not affected by this record, although the order of labels says nothing about the code. It is the only such bound in the export.
