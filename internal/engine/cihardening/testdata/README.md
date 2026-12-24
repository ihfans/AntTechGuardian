# CI hardening fixtures

Every file in this directory is synthetic. The names under `antguard-fixture`
and all commit SHAs are invented. No workflow of another project was copied.

Each directory is one project. `action.yml` is read as an action, every other
file as a workflow in `.github/workflows`. The directories that end in
`-safe` or `-limited` hold the counterparts that must not be reported.

The expected result stands behind the line it belongs to:

| Comment | Meaning |
| --- | --- |
| `# want 005 high` | evidence of rule `AG-CI-005` on this line, level high, certain |
| `# want 005 medium guarded` | the same with level medium, possible, and the reason |
| `# gap 003 checkout_ref_not_known` | the rule lists this line as not checked |

Several results on one line are separated by commas. The gaps
`impostor_commit` and `advisories_not_compared`, which every use of an action
has, are only written out in `pinning` and the `lockfile` directories.

These files are never run. Do not copy the ones that are reported into
`.github/workflows` of a real repository.
