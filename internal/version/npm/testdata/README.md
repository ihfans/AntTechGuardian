# npm version test data

These files test the npm range evaluator against the behaviour of
[node-semver](https://github.com/npm/node-semver), the library npm itself
uses. The range parser in this package is a transcription of node-semver's
`classes/range.js`, `classes/comparator.js`, `classes/semver.js` and
`internal/re.js`.

| File | Contents |
| --- | --- |
| `node-semver-fixtures.json` | node-semver v7.8.6 test fixtures (`test/fixtures/valid-versions.js`, `invalid-versions.js`, `comparisons.js`, `equality.js`, `range-include.js`, `range-exclude.js`, `range-parse.js`) converted to JSON. Option arguments are normalised to `loose` and `includePrerelease` the way node-semver's `parseOptions` does; rows whose range or version is not a string (node-semver's type checks) are left out. |
| `node-semver-differential.json` | 732 pseudo-random ranges (with all four option combinations), 320 versions and 54 version pairs, each with the result node-semver v7.8.6 gives: the normalised range (or `null` when node-semver rejects it), `satisfies` results for 8 versions per valid range, `valid()` and `compare()`. |
| `generator/dump.js` | The script that produced both files; the differential file is then reduced with [`../../testdata/reduce.py`](../../testdata/README.md). |

Regenerate with a checkout of node-semver at tag `v7.8.6`:

```sh
node generator/dump.js /path/to/node-semver node-semver-fixtures.json full.json
python3 ../../testdata/reduce.py npm full.json > node-semver-differential.json
```

The pseudo-random generator is seeded, so the output is reproducible. The
environment variables `N` (number of ranges, default 2000) and `SEED`
produce larger or different corpora for one-off checks, which need no reduction; a run with
`N=60000 SEED=987654321` (16187 valid ranges) also passed when this package
was written.

## License of the node-semver material

The fixtures are derived from node-semver, distributed under the ISC
license:

```text
The ISC License

Copyright (c) Isaac Z. Schlueter and Contributors

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR
IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```
