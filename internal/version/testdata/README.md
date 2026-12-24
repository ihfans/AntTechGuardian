<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Reducing the differential corpora

`reduce.py` cuts the output of the corpus generators in `../npm/testdata`,
`../cargo/testdata` and `../pep440/testdata` down to the records that are
committed. The generators write about 10,000 pseudo-random records, most of
which repeat a case that is already there. Every committed line is also read
by the checks that run on each commit, whose time grows with the number of
lines.

The script needs only the Python standard library. It sorts the records by
length, keeps those that are needed for a case class to have two records
(one where noted), and writes them in their original order. The expected
results are copied, never computed, so they are still the answers of the
reference implementation.

## Case classes

Accepted and rejected inputs are counted separately in every class.

npm ranges and Cargo requirements:

| Class | Values |
| --- | --- |
| Mode | `loose` and `includePrerelease` (npm), alone and with each operator |
| Structure | number of comparators, each separator (`\|\|`, comma, hyphen range, tab, spaces), leading and trailing space |
| Comparator | operator with spacing and prefix; operator with each pattern of zero, non-zero and wildcard components; operator with each pre-release; pre-release with build metadata |
| Numbers | per position and number of components: `0`, other, leading zero, largest allowed value, overflow, `x`, `X`, `*` |
| Match result | operator, matches or not, version with or without pre-release |
| Match position | operator, first component in which version and bound differ, above or below, or equal numbers with a pre-release on either side, matches or not |

A rejected range with several comparators does not show which one is at
fault, so the comparator classes of rejected inputs count only ranges with
one comparator.

npm and Cargo versions: prefix, surrounding text, each pre-release, each
build metadata and each kind of number per position, in both modes.

npm and Cargo comparisons: which component decides and with which result, the
kinds of the two numbers, and for equal numbers every pair of pre-releases.

PEP 440 versions: the release segment, each pair of neighbouring tokens after
it (separator, spelling, kind of number), for accepted versions each run of
three (one record), the combination of epoch, pre, post, dev and local parts,
the local label and the flags. The order table holds every accepted version
that is kept.

Upstream test vectors (`node-semver-fixtures.json`, `pypa_vectors.json`) and
the PEP 440 specifiers and sets are not reduced.

After changing a class, compare the coverage and the detected mutations of the
comparison code with those of the full output.
