# Cargo version test data

These files test the Cargo requirement evaluator against the
[semver crate](https://github.com/dtolnay/semver) that Cargo uses.

| File | Contents |
| --- | --- |
| `semver-crate-differential.json` | 746 pseudo-random requirements, 85 versions and 50 version pairs, each with the result of semver 1.0.28: the displayed requirement (or `null` when `VersionReq::parse` fails), `matches` for 8 versions per valid requirement, `Version::parse` and `cmp_precedence`. |
| `generator/` | The Rust program that produced it. Its output is reduced with [`../../testdata/reduce.py`](../../testdata/README.md). |

Regenerate with:

```sh
(cd generator && cargo run --release) > full.json
python3 ../../testdata/reduce.py cargo full.json > semver-crate-differential.json
```

The generator is seeded and reproducible; `cargo run --release -- 80000 987654321`
produces a larger corpus (14531 valid requirements), which also passed when
this package was written.

The table tests in `cargo_test.go` (`reqCases`, `TestReqErrors`,
`TestLeadingDigitInPreAndBuild`) and part of the version tests in
`internal/version/semver` are ported from the crate's
`tests/test_version_req.rs` and `tests/test_version.rs`.

## License of the semver crate material

The semver crate is dual licensed under MIT or Apache-2.0; the material
used here is used under the MIT license:

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

The crate's authors are listed in its Cargo.toml (David Tolnay).
