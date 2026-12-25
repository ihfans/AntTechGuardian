# Regression fixture corpus

This directory holds the regression corpus of AntTechGuardian: small project
trees whose scan result is known in advance. Each case states which packages,
findings, coverage and exit code `antguard` must produce for it.

Whole scans against real advisories, labelled from the advisory sources, are in
[testdata/regression](../regression/README.md).

## Layout

```
testdata/fixtures/
  README.md                      this file
  schema/expected.schema.json    JSON Schema for expected.json
  <ecosystem>/                   e.g. npm, pypi, go, cargo
    <case>/                      one case, lowercase, [a-z0-9._-]
      expected.json              expectations (required)
      package-lock.json ...      scan inputs listed in expected.json
```

- The ecosystem directory name must equal the `ecosystem` field of every
  `expected.json` below it.
- Every file the scan reads must be listed in `inputs`. Other paths in
  `expected.json` (package `source`, finding `evidence`, `coverage`) must be
  among the inputs.
- All paths are relative to the case directory and use `/`, also on Windows.
  Absolute paths, `..` and symlinks leaving the case are rejected.

The Go package `internal/testutil/fixture` loads and validates the corpus.
`TestCorpus` in that package runs as part of `make test`, so a broken case
fails CI. `FuzzParseExpected` uses every `expected.json` as a fuzz seed and is
run by `make fuzz`.

## expected.json

The schema is documented in [schema/expected.schema.json](schema/expected.schema.json)
(JSON Schema draft 2020-12). In short:

| Field | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Always `1`. |
| `description` | yes | What the case covers and why it exists. |
| `ecosystem` | yes | Same as the parent directory name. |
| `synthetic` | no | `true` when the packages are invented and carry no advisory data. |
| `inputs` | yes | Files of the case that are scanned. |
| `args` | no | Extra CLI arguments for the scan. |
| `exit_code` | yes | `0` pass, `1` policy failure, `2` usage error, `3` incomplete scan or scan error. |
| `exit_reasons` | for non-zero exit | Stable reason codes such as `POLICY_FAIL` or `PARSE_ERROR`. |
| `packages` | yes | Packages the scan must report (`name`, `version`, optional `direct`, `source`, `ecosystem`). |
| `findings` | yes | Advisory matches (`advisory_id`, `package`, `version`, `status`, optional `aliases`, `fixed_versions`, `evidence`). |
| `coverage` | yes | `status` (`complete`, `partial`, `unsupported`) and the `parsed`, `failed`, `unsupported`, `acknowledged_unsupported` inputs. |
| `tags`, `references`, `notes` | no | Labels, public sources and reviewer notes. |

Rules beyond the schema, enforced by the Go validator:

- Every finding refers to a `name`/`version` pair listed in `packages`.
- `status` of a finding uses VEX names: `affected`, `not_affected`, `fixed`,
  `under_investigation`.
- Coverage fails closed: a failed input, or an unsupported input that is not
  in `acknowledged_unsupported`, requires `exit_code` 3 (or 2, which takes
  precedence). `complete` coverage lists no failed or unsupported inputs.

## Adding a case

1. Pick the ecosystem directory and a short, descriptive case name, for
   example `npm/lockfile-v3-scoped`.
2. Add the smallest input files that reproduce the behaviour. Never commit
   executable malicious payloads: malicious-package cases contain metadata and
   lockfiles only.
3. Write `expected.json`. For a real-world case, use real vulnerable and
   patched versions, and list the public advisory pages in `references` so a
   reviewer can check every claim. Never invent advisory identifiers or
   affected ranges for real packages.
4. For cases that only exercise parsing or layout, use clearly fictitious
   package names (the existing cases use the `@antguard-fixture/` scope),
   set `"synthetic": true` and keep `findings` empty.
5. Run `go test ./internal/testutil/fixture` and fix every reported problem.

## Golden files and temporary repositories

Golden files live next to the package that uses them, in its own `testdata/`
directory, and are handled by `internal/testutil/golden`. Regenerate them with
`go test ./path/to/pkg -update`, or with `ANTGUARD_UPDATE_GOLDEN=1 go test ./...`
for the whole module, and review the diff before committing.

Tests that need a project tree on disk, optionally as a git repository, build
it with `internal/testutil/temprepo` from a map or a txtar archive instead of
committing it here.
