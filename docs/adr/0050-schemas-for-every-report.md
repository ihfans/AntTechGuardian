# ADR-0050: Schemas for the output of the other commands

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Only the JSON report of `antguard scan` had a published schema ([ADR-0029](0029-json-report.md)). Scripts also read the output of `explain`, `why`, `version` and `db status`. The first two share many objects with the scan report.

## Decision

1. **One file per command.** `explain-report`, `why-report`, `version` and `db-status`, each with major version 1 in the file name, under the same license as the scan schema.
2. **Each file is complete.** Shared objects are copied instead of referenced in the scan schema. A reference would make most validators download the other file from the `main` branch, or fail without a network. It could also be the wrong version: a field that is always written from now on is required there, and older output does not have it.
3. **Copies cannot differ.** A test requires every shared definition to be equal to the one in the scan schema.
4. **Same comparison with the Go types.** The test of the scan schema now covers every schema. Every run of these commands in the tests with JSON output is validated, with unknown fields forbidden.
5. **The schemas describe the output as it is.** No field was added, removed or renamed.
6. **One file for `db update`** (added on 2026-12-25). Its output has four forms: OSV, GitHub (`ghsa` and `ghsa-malware`), CISA KEV and the release index. `db-update` accepts exactly one of them, and the constant values of `source` tell them apart. Four files would leave it to the reader to find the right one before reading `source`. The tests compare each form with its Go type.

## Consequences

- A change to a shared object needs the same change in up to three files. The tests name the definitions that differ.
- The outputs other than the scan report do not carry the version of their format. In `db status`, `schema_version` is the version of the database layout.
- `db status` prints no JSON when the database is missing or cannot be read, and `db update` prints none when the update fails.

## Alternatives considered

- **References to the scan schema.** Shorter files, with the problems described above.
- **One schema for all commands.** A reader would have to find out which alternative applies, and a major change to one output would affect all.
- **Generate the files.** This needs a generator and a build step. The tests give the same guarantee.
