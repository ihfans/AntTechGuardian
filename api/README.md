# Report formats

| File | Describes |
| --- | --- |
| [`scan-report.v1.schema.json`](scan-report.v1.schema.json) | `antguard scan --output json` |
| [`explain-report.v1.schema.json`](explain-report.v1.schema.json) | `antguard explain <id> --output json` |
| [`why-report.v1.schema.json`](why-report.v1.schema.json) | `antguard why <package> --output json` |
| [`version.v1.schema.json`](version.v1.schema.json) | `antguard version --output json` |
| [`db-status.v1.schema.json`](db-status.v1.schema.json) | `antguard db status --output json` |
| [`db-update.v1.schema.json`](db-update.v1.schema.json) | `antguard db update --output json` |
| [`db-build.v1.schema.json`](db-build.v1.schema.json) | `antguard db build --output json` |
| [`db-export.v1.schema.json`](db-export.v1.schema.json) | `antguard db export --output json` |
| [`db-import.v1.schema.json`](db-import.v1.schema.json) | `antguard db import --output json` |

The schemas use [JSON Schema 2020-12](https://json-schema.org/draft/2020-12). Each one is complete: it does not refer to another file.

The files in this directory are licensed under the [Apache License 2.0](LICENSE), unlike the rest of the repository, so that other tools can implement the formats freely.

## Versions

Every scan report has a `schema_version` such as `1.2`.

- The **major** number is part of the file name. It changes when a field is removed, renamed or changes its meaning.
- The **minor** number grows when a field or a value is added.

So a program that reads reports must ignore fields it does not know, and must not fail on an unknown value of `check`, `reason`, `code` or an evidence `kind`. A report of a newer minor version can contain values that an older copy of the schema rejects; use the schema of the antguard version that wrote the report, or a newer one.

The other outputs do not name the version of their format. They follow the same rules, and a new major version gets a new file. Use the schemas of the antguard version that wrote the output. The `schema_version` of `antguard db status` is the version of the database layout.

## Reading a scan report

- Use `exit.code` and `exit.reasons[].code` to decide what to do. `exit.code` 0 means that the scan completed and the policy did not fail, not that there are no findings.
- `findings` holds the findings of every check. `check` says which one produced it; `kind` whether it has an `advisory_id` or a `rule_id`.
- `null` in a count means "not checked". Do not read it as 0. The same holds for `risk: null`: no model rated the finding.
- `id` is stable between scans. Use it to compare reports.
- Text in a report can come from the scanned project or from advisories. Escape it before showing it as HTML or Markdown.

## Reading the other outputs

- A command that fails before it has an answer prints nothing on stdout. Examples are a usage error, `antguard db status` without a database and an `antguard db update` that failed. Check the exit code and that there is output before you parse it.
- `explain` and `why` still print a report when the answer is not complete. `exit.code` is then 3, and `exit.reasons` says why.
- `status` is the answer. `explain` exits with 0 also when the project is affected: use `scan` to fail a build.
- `explain` and `why` do not contain the location of the project. The outputs of `db` contain the full `path` of the database or bundle: remove it before you share the output.
- `db update` has one form per kind of source. Read `source` first: `osv-direct`, `ghsa` and `ghsa-malware` (the same form), `cisa-kev` or `release-index`.

## Validating

```bash
antguard scan --output json > report.json
python3 -m pip install jsonschema
python3 -m jsonschema -i report.json api/scan-report.v1.schema.json

antguard explain CVE-2025-29927 --output json > explain.json
python3 -m jsonschema -i explain.json api/explain-report.v1.schema.json
```
