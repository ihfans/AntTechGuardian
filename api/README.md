# Report formats

| File | Describes |
| --- | --- |
| [`scan-report.v1.schema.json`](scan-report.v1.schema.json) | `antguard scan --output json`, as [JSON Schema 2020-12](https://json-schema.org/draft/2020-12) |

The files in this directory are licensed under the [Apache License 2.0](LICENSE), unlike the rest of the repository, so that other tools can implement the formats freely.

## Versions

Every report has a `schema_version` such as `1.0`.

- The **major** number is part of the file name. It changes when a field is removed, renamed or changes its meaning.
- The **minor** number grows when a field or a value is added.

So a program that reads reports must ignore fields it does not know, and must not fail on an unknown value of `check`, `reason`, `code` or an evidence `kind`. A report of a newer minor version can contain values that an older copy of the schema rejects; use the schema of the antguard version that wrote the report, or a newer one.

## Reading a report

- Use `exit.code` and `exit.reasons[].code` to decide what to do. `exit.code` 0 means that the scan completed and the policy did not fail, not that there are no findings.
- `findings` holds the findings of every check. `check` says which one produced it; `kind` whether it has an `advisory_id` or a `rule_id`.
- `null` in a count means "not checked". Do not read it as 0. The same holds for `risk: null`: no model rated the finding.
- `id` is stable between scans. Use it to compare reports.
- Text in a report can come from the scanned project or from advisories. Escape it before showing it as HTML or Markdown.

## Validating

```bash
antguard scan --output json > report.json
python3 -m pip install jsonschema
python3 -m jsonschema -i report.json api/scan-report.v1.schema.json
```
