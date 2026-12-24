# ADR-0029: JSON report and its schema

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The JSON report of `antguard scan` grew with each check. Findings were in four places (`findings`, three lists under `cooldown`, `lockfile_integrity.findings`, `dependency_confusion.findings`) with three shapes, although the policy judges them as one list ([ADR-0026](0026-built-in-policy.md)). `summary.findings` counted only advisories, while the text report counted everything. A reader that looked only at `findings` missed a package from a forged source. SARIF, HTML and baseline comparison will read the same data, and a published format is hard to change, so the shape had to be settled first.

## Decision

1. **One list.** `findings` holds the findings of every check in one shape. `check` names the check. The objects `release_cooldown` (before: `cooldown`), `lockfile_integrity` and `dependency_confusion` keep only what the check examined and what it could not check. Facts that exist for one check only are in an object of their own (`release`).
2. **One count.** `summary` and the text report use the same function. Counts per risk level (with `unrated`), per policy action and per check each add up to `summary.findings`.
3. **Null is not zero.** A count is `null` when nothing was examined: no database, no advisory data for any ecosystem of the project, no KEV catalog, no version of known age, no lockfile entry. `risk` is `null` for release cooldown findings, which no model rates.
4. **Inventory and identity.** The report lists every package with its files, the scan times, the project name and the licenses of the data it relied on.
5. **No local paths.** The target is relative to the working directory, or only a directory name when it is elsewhere. The database path is left out, also from `exit.reasons`. Credentials in dependency URLs are removed where the lockfile is read.
6. **Schema.** `api/scan-report.v1.schema.json` (JSON Schema 2020-12, Apache-2.0). `schema_version` is `major.minor`: a minor version adds, a major version may break. The schema allows unknown fields, because readers must.
7. **The schema cannot drift.** Tests compare it with the Go types (fields, required, null, types) and value lists with the constants, and validate every report that the tests produce with unknown fields forbidden.

## Consequences

- Programs that read `cooldown`, `*.findings`, `database.path` or `by_risk` with missing levels must be changed. There has been no release yet.
- The report grows with the number of packages.
- `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0) is a dependency of the tests only; it is not part of the binary.
- `explain` and `why` share the finding, package and database objects but have no schema of their own yet.

## Alternatives considered

- **Keep the lists per check and add a merged one.** Every finding would be there twice, and counts would depend on which list is read.
- **Generate the schema from the Go types.** It needs another dependency or a generator, and descriptions and conditions would still be written by hand. The comparison test gives the same guarantee.
- **Forbid unknown fields in the published schema.** Every added field would then break validation for existing users.
