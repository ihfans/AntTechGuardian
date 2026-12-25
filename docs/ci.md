<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Use antguard in CI

English | [Bahasa Indonesia](ci.id.md)

Every CI system can run `antguard` with three commands: install, update the database, scan. There is no ready-made GitHub Action, container image or download yet, so the job builds `antguard` from source with Go. Try the [first scan](getting-started.md) on your machine before you add it to CI; you will know then which exit code to expect.

## The three commands

```bash
go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
antguard scan
```

Replace the ecosystems with [those of your project](getting-started.md#2-download-the-advisories). The job fails when a command returns something other than `0`.

`CI=true`, which GitHub Actions, GitLab CI and most others set, switches on CI mode: no colors, and a database older than 24 hours fails the scan instead of causing a warning. If your system does not set it, pass `--ci`.

## GitHub Actions

Save this as `.github/workflows/antguard.yml`:

```yaml
name: antguard

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 5 * * *" # new advisories appear without a change in your code

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: stable
          cache: false
      - name: Install antguard
        run: go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
      - name: Update the advisories
        run: |
          antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
          antguard db update --source cisa-kev
      - name: Scan
        run: antguard scan
```

- The job needs no secret and no write permission, so it also works for pull requests from forks.
- The actions and `antguard` are pinned to commits. `antguard` itself reports [actions that are not](cli.md#ci-hardening).
- Keep `GitHub Actions` in the list: this file makes your project use actions, and without their advisories the scan ends with `3`.

## When every scan ends with 3

This is common, above all for Python ([why](exit-codes.md#how-often-this-happens)). A check that is always red is soon ignored, and then it also hides the real problems. Go through the reasons in this order:

1. **Missing or old database:** correct the update step.
2. **Unsupported or broken files:** [acknowledge or exclude them](configuration.md#accept-a-file-that-antguard-cannot-read) one by one, with a reason and an expiry date. Then new gaps are still noticed.
3. **Undecided advisories:** no setting accepts them. If they are the only reason left, tolerate exactly this reason in the scan step. It needs [`jq`](https://jqlang.org), which GitHub's Ubuntu runners have:

```yaml
      - name: Scan
        run: |
          antguard scan || true # the readable report
          antguard scan --output json > antguard.json || true
          jq -e '([.exit.reasons[].code] - ["MATCH_INCOMPLETE"]) == []' antguard.json
```

The last line decides. It passes when there is no reason to fail, or only `MATCH_INCOMPLETE`. It fails for a failed policy (`POLICY_FAIL`), a missing database, an unreadable file, and when the scan stopped without writing a report.

What you accept with this: an advisory that `antguard` could not decide no longer stops the build. It is still in the report under "Advisories that could not be evaluated"; look at the list from time to time.

Do not write `antguard scan || true` alone. It also ignores malicious packages.

## Speed and download size

Without a cache, every run downloads the exports again: 215 MiB for npm, less than 40 MiB for each of the others (December 2026). To avoid that, keep the directory with the database between runs with the cache of your CI system: `~/.cache/antguard` on Linux, or choose a file with `--db-path` for both commands. Always run `db update` as well, for every source that you imported. It skips an export that has not changed, and the scan fails when the data is older than 24 hours. The npm database takes almost 1 GiB, so a cache is not always faster than the download.

## Protect the configuration

A pull request can change `.antguard.yaml` and so relax its own check. Have changes to it and to the workflow reviewed, for example with CODEOWNERS. The report shows every exclusion, acknowledgement and exception.

## Without internet access

Update the database on a connected machine and copy the file: see [air-gapped mode](cli.md#air-gapped-mode).
