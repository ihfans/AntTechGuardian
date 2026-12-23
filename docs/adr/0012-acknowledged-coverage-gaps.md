<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0012: Acknowledged coverage gaps

- Status: Accepted
- Date: 2026-12-23

## Context

A scan is fail-closed: a manifest or lockfile that no adapter supports
yet makes the scan incomplete (exit `3`, `COVERAGE_UNSUPPORTED`). Until
every ecosystem a project uses is supported, such a project could only
pass with `--allow-partial`, which accepts every gap at once, including
files that failed to parse and new unsupported files added later. That
is too coarse for CI: the gap a team reviewed and the gap nobody saw look
the same.

Teams need to accept one known gap, say why, and be reminded to look at
it again, without hiding it from the report.

## Decision

`.antguard.yaml` gets `scope.acknowledge_unsupported`, a list of entries
with `path`, `reason` and `expires`:

- **One file per entry.** `path` is the exact path relative to the scanned
  directory, with forward slashes. Patterns, absolute paths, `..`, unclean
  paths and duplicates are configuration errors. A pattern would also
  accept files added after the review.
- **Unsupported files only.** An entry applies only when the file has
  status `unsupported`. A file that fails to parse is not a known gap but
  a broken input, and walk limits are not tied to one file, so both still
  fail the scan. The domain model already refuses acknowledgements on
  other statuses.
- **Reason and expiry are required.** `expires` is a date or an RFC 3339
  time. A date means 00:00 UTC of that day, so the gap is open again on
  the date written, in every time zone, rather than at an hour that
  depends on where the scan runs. An expired acknowledgement makes the
  file a gap again: exit `3`.
- **At most 90 days ahead.** An expiry more than 90 days after the scan
  is a configuration error (exit `2`, `CONFIG_INVALID`), the same
  maximum that applies to other exceptions. Without a limit an entry
  with a far future date would turn into a permanent, unreviewed
  exception. The limit is checked when a scan runs, because it depends on
  the current time; loading the configuration only checks the format.
- **Configuration file only.** No environment variable or flag can add an
  acknowledgement, so every accepted gap is written down where it is
  reviewed (and versioned with the project).
- **Visible in the report.** An acknowledged file stays in the coverage
  with its acknowledgement; the coverage is shown as incomplete with the
  number of acknowledged gaps, and `summary.acknowledged` counts them.
  The JSON report lists every entry with a status (`applied`, `expired`,
  `parse_error`, `scanned`, `not_found`), so stale entries are easy to
  find and remove.

## Consequences

- A project can pass a scan in CI while one ecosystem is not supported,
  and the gap stays visible and expires.
- Teams have to renew entries at least every 90 days. This is deliberate.
- Matching is exact and case-sensitive, also on case-insensitive file
  systems: the path must be written as the scan reports it.
- Acknowledging a whole ecosystem or directory is not possible yet; it
  can be added later as a separate, explicit setting.
- The configuration file is read from the working directory (or
  `--config`), not from the scanned directory, so paths are relative to
  the scan target, not to the configuration file.
