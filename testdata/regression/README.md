<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Regression corpus

Small projects with real package versions, and what a scan must say about them. The expectations come from the publishers of the advisories and from the documentation of the rules, **never from the output of `antguard`**. So the corpus can show that a scan is wrong, and it can be used to count false positives and false negatives.

The decisions behind it are in [ADR-0041](../../docs/adr/0041-regression-corpus.md). Fixtures for single parsers are in [testdata/fixtures](../fixtures/README.md).

## Layout

```
corpus.json                     time of the scans, known divergences
check_labels.py                 checks the labels without antguard
cases/<ecosystem>/<case>/
  case.json                     expectations
  project/                      the scanned directory
data/
  osv/<ecosystem>/<id>.json     advisory records, unmodified
  sources.json                  origin and licence of every record, and what GitHub states about it
  kev.json                      entries of the CISA KEV catalog
  releases.json                 publication times for the release cooldown
```

`TestRegressionCorpus` in `cmd/antguard` imports `data/` with the real `db update` commands from a local server and scans every case. It needs no network and uses a fixed clock.

```sh
go test ./cmd/antguard -run TestRegressionCorpus -v    # also prints the counts
python3 -I testdata/regression/check_labels.py          # labels against data/sources.json
python3 -I testdata/regression/check_labels.py --online # also asks api.osv.dev
```

## case.json

The Go types in `internal/testutil/regression` define the format. Unknown fields are errors.

| Field | Meaning |
| --- | --- |
| `kind` | `positive`: what `covers` names must report something. `negative`: it must report nothing, or nothing that fails the scan. |
| `covers` | The rules and checks the case is about; `advisory` stands for matching with advisories. |
| `counterpart` | The case that shows the opposite. |
| `now` | Time of the scan, if it is not the one in `corpus.json`. |
| `origin` | How the files were made: `generated` by the package manager or written in its format, `edited` from generated files, or `reconstructed` from the report of an incident or an example in documentation. |
| `packages` | Package versions the inventory must have. |
| `vulnerabilities` | One label per package version and vulnerability: record `ids` that are aliases of each other, `status`, `fixed_in`, `severity`, `malicious`, `kev` and the `policy` verdict. |
| `not_checked` | Dependencies with advisories whose version the files do not tell. |
| `not_matched` | Ecosystems without advisory data. |
| `rules` | Expected findings of rules, with path, level and verdict. |
| `exit_code`, `exit_reasons` | The result of the scan. |
| `references` | Where the expectations come from. |

The labels are complete: every record in `data/` about a package of a case needs a label there, also when it does not affect the version. A finding without a label is therefore always an error.

## Where the labels come from

- **Affected or not:** the answer of `api.osv.dev` for the package version, compared with the version range that the GitHub Advisory Database states. That API does not evaluate GitHub Actions; their labels come from the ranges of GitHub alone.
- **Severity:** the most severe rating of the affected records, as [docs/risk-model.md](../../docs/risk-model.md) says: that of GitHub, or one computed from the CVSS vector of another record.
- **Rules, verdicts and exit codes:** derived by hand from the documents named in `references`.

## Known divergences

If `antguard` disagrees with a source, the expectation stays as it is. The difference goes into `known_divergences` in `corpus.json`, word for word and with a reason. The test fails when a listed difference no longer occurs, so a fix also removes its entry. Measurements must count these entries: they are not excused, only known. The [accuracy benchmark](../../docs/benchmarks/phase1.md) does.

## Adding a case

1. Create the project with the real package manager where possible, with the vulnerable and the fixed version as two cases.
2. For each package, add **all** records from `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/<id>.json` unmodified and list them in `data/sources.json`.
3. Write `case.json` from the sources, before the first scan.
4. Run the three commands above. Decide about each difference by reading the source.

When records are refreshed, review every label they affect. Never copy a report into `case.json`.

**Malware:** only names, versions and advisories of malicious packages belong here, never their code or archives. Hashes in those lockfiles are placeholders. Do not install the projects: they name vulnerable and malicious versions.

## Sources and licences

The files under `data/osv` are not covered by the licence of AntTechGuardian. `data/sources.json` names the source of each file.

| Source | Licence |
| --- | --- |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | CC-BY-4.0 |
| [PyPA Advisory Database](https://github.com/pypa/advisory-database) | CC-BY-4.0 |
| [Go Vulnerability Database](https://github.com/golang/vulndb) | CC-BY-4.0 |
| [RustSec Advisory Database](https://github.com/rustsec/advisory-db) | CC0-1.0 |
| [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) | Apache-2.0 |
| [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0-1.0 |

The records were taken from the export of [OSV.dev](https://osv.dev). `data/kev.json` has a few entries of the catalog; they are unmodified and only `count` was adjusted.
