<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0070: Bounds that are not versions, and ranges with several ends

- Status: Accepted
- Date: 2027-01-01
- Amends: [ADR-0013](0013-vulnerability-matching.md), "Strict fail-closed"

## Context

Some advisories state a range with a bound that is not a valid version of the ecosystem: `19.03.9` and `17.06.0-ce` for `github.com/docker/docker`, `13.0` for `next`. The OSV export of 2026-12-26 has 153 such bounds. One of them made the whole range undecided, so every project that uses the package ended with exit code 3, whatever version it had.

Another 27 ranges have several `last_affected` events, and 21 of them have more ends than starts. PYSEC-2024-311 (`wasmtime`) has one start and 15 ends. Read by the schema, the first end closes the range, so 25.0.1 was reported as not affected although the advisory names it.

## Decision

**A bound is replaced by the versions it can mean, and all of them must agree.** This holds for Go, npm and crates.io. If the readings give different answers, the range stays undecided.

| Bound | Readings |
|---|---|
| `19.03.9` | 19.3.9 |
| `17.06.0-ce` | 17.6.0-ce and 17.6.0 |
| `13.0` as `introduced` or `fixed` | 13.0.0 with and without its pre-releases |
| `13.0` as `last_affected` | 13.0.0 and every 13.0.x |

**Everything else stays undecided:** one, four or more parts, two parts with a leading zero (`1.07` can be 1.7 or 1.0.7), a suffix without a dash, `limit` events, more than four such bounds in a range, and every invalid bound of PyPI and GitHub Actions.

**Installed versions are read strictly, as before.** A Go pseudo-version below an `introduced` bound that had to be read this way is undecided: its base version can be older than its code.

**Such a bound is never an upgrade target.** It is shown as the advisory writes it, but no package has that version.

**A range with several ends.** A version equal to any `last_affected` is affected. A version between two ends without a start between them is undecided if one of the ends is `last_affected`. Several `fixed` events follow the schema: the first one closes the range.

## Consequences

- Projects with a current version of these packages get an answer, and affected versions are now a finding instead of an undecided advisory.
- A version between two `last_affected` ends was "not affected" and is now undecided, which gives exit code 3. `api.osv.dev` reports such versions as affected.
- If a publisher means something else by a bound than the readings above, the answer can be wrong.
