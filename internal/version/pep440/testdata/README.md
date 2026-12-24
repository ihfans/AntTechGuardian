<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PEP 440 test data

The Go tests in this package replay two tables. Neither Python nor the
`packaging` library is needed to run them; the scripts below were run
offline and their output is committed.

## pypa_vectors.json (upstream test vectors)

Test vectors from the test suite of [pypa/packaging](https://github.com/pypa/packaging),
release `25.0` (tag object `28fe66ae198ec7a9a63c47e8181a103e73acd0c7`):

| File | SHA-256 |
| --- | --- |
| `tests/test_version.py` | `1fe8506784512c6195b512bc41b52202d43c5787785b5d46af7737a53f73c22c` |
| `tests/test_specifiers.py` | `417f0db966e3a4f79ff0684ea83fb390bbc53f01a6b23b70aaa4eb20d74b6af7` |

The vectors are the arguments of every `@pytest.mark.parametrize` in those
files plus their module-level lists (`VERSIONS`, `SPECIFIERS`,
`LEGACY_SPECIFIERS`). The two version comparison tests that only expand
`VERSIONS` pairwise are rebuilt from `VERSIONS` in `pypa_test.go` instead of
being stored. Expected values are the ones written in the upstream tests.

Regenerate with:

```sh
python3 extract_pypa_vectors.py /path/to/packaging/tests > pypa_vectors.json
```

### Attribution and license

pypa/packaging is Copyright (c) Donald Stufft and individual contributors and
is dual licensed under the Apache License 2.0 and the BSD 2-Clause License;
the upstream test files state: "This file is dual licensed under the terms of
the Apache License, Version 2.0, and the BSD License." The vectors are used
here under the BSD 2-Clause License, whose text is reproduced in
[LICENSE.packaging-BSD-2-Clause](LICENSE.packaging-BSD-2-Clause).

## differential.json (reference implementation answers)

Answers of the `packaging` library (version recorded in the file, `25.0`
on CPython 3.9.6) for a corpus of version strings, specifiers and specifier
sets: the upstream inputs plus systematic and pseudo-random (fixed seed)
variants. It records validity, normalized/public/base forms and flags of
each version, the sorted order of all valid versions (equal versions share a
rank), and for each specifier and set the parse result, pre-release
detection, `contains` with pre-releases detected/allowed/denied (and
`installed=True` for sets) and `filter` over a list of target versions.

Regenerate with (requires `packaging` installed for `python3`):

```sh
python3 gen_differential.py pypa_vectors.json > full.json
python3 ../../testdata/reduce.py pep440 full.json > differential.json
```

The first command writes 4033 versions, of which the second keeps 1463 (923
of them valid); see [`../../testdata`](../../testdata/README.md). Specifiers,
sets and target versions are not reduced.

Inputs containing non-ASCII characters other than whitespace are left out:
this package rejects them on purpose (see the package documentation).
