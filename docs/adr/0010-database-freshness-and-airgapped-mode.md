# ADR-0010: Database freshness, air-gapped mode and update locking

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

A scan against an old database reports a project as clean while known vulnerabilities, and above all known malicious packages, are missing. Package worms spread within hours, so the malware and CISA KEV feeds must be much fresher than ordinary advisories. The product rules are: the main database may be at most 3 days old, the malware and KEV feeds at most 24 hours; in CI (`CI=true` or `--ci`) a database past its limit is an error (exit code 3) by default, locally only a warning; any relaxation must be explicit and recorded in the report. Air-gapped installations (`--airgapped` or `db.mode: airgapped`) set their limit explicitly, are still fail-closed when it is exceeded, and skip every online check.

ADR-0007 left two gaps: two concurrent `db update` runs both rename their copy over the database (the last one wins, and the first one's work is lost), and the behaviour of the rename on Windows while a scan has the file open was not defined.

Facts observed on 2026-12-23 that shaped the decision:

- In osv-direct mode the malicious package reports (`MAL-*`) of an ecosystem are part of that ecosystem's export; there is no separate malware feed to refresh on its own.
- The `Last-Modified` time of a small export can be months old (the Pub export was last modified 2026-10-15) although the export is current.

## Decision

1. **Age is measured from the last successful fetch**, recorded per source (`osv-direct/<ECOSYSTEM>`). A conditional request answered with "not modified" counts as a fetch. The upstream modification time is shown but does not count, because a quiet export is not a stale one. A fetch time more than 5 minutes in the future makes the source stale (its age is unknown).
2. **Limits per feed, applied per source.** Each source is classified by the feeds it carries: advisories (3 days), malware and KEV (24 hours). A source gets the smallest limit of its feeds. osv-direct sources carry advisories and malware, so their limit is 24 hours. A source antguard does not know gets the strictest limit.
3. **Enforcement.** In CI and in air-gapped mode a stale source fails the run with exit code 3 and reason `DB_STALE` (one reason per stale source in JSON). Interactively it is a warning on stderr. A missing database, or one that records no source, fails every run with `DB_MISSING`: without data a scan would look clean, so a warning is not enough.
4. **One explicit relaxation.** `db.max_age` (config file or `ANTGUARD_DB_MAX_AGE`) replaces every built-in limit with one value. There is deliberately no flag such as `--allow-stale`. Every report shows the override and marks it as a relaxation when it exceeds a built-in limit.
5. **Air-gapped mode** requires `db.max_age`; without it the configuration is invalid (exit 2). In this mode `db update` is refused with exit 2 before any network request, the limit is enforced in interactive runs too, and the database is brought in as a file built on a connected machine.
6. **The check is a library** (`internal/freshness`): it reads the source table of a database, takes the current time as a parameter and never touches the network. `antguard db status` applies it today and exits with 3 under an enforcing policy, so it can guard a pipeline; scans will call the same check before matching.
7. **Update lock.** `db update` takes an operating system file lock (`flock` on Unix, `LockFileEx` on Windows) on `<database>.lock` before its first network request and holds it until the new file is in place. A second update fails at once with `DB_UPDATE_FAILED` instead of waiting, because an update can take many minutes and a waiting CI job is harder to diagnose than a clear error. The lock is released by the operating system when the process dies; the lock file is never deleted, since deleting it would let two processes lock two different files of the same name.
8. **Readers take no lock.** On Unix, a reader keeps the file it opened when the update renames a new file over it. On Windows the rename fails while another process has the file open; the update retries for about 3 seconds, then fails with `DB_UPDATE_FAILED` and a message that the file is in use, leaving the old database unchanged.

## Consequences

- Positive: CI cannot silently scan with day-old malware data; the policy, the limits and any relaxation are visible in every report; air-gapped users get the same fail-closed guarantee with a limit that matches their import schedule.
- Positive: concurrent updates no longer lose work, and a crashed update never leaves a stale lock behind.
- Negative: with osv-direct, CI pipelines must update at least daily, typically at the start of each run; unchanged exports cost one conditional request per ecosystem.
- Negative: on Windows an update cannot replace the database while a long scan is reading it; the user has to retry. Opening the database with delete sharing would need changes to the SQLite VFS and is not worth it now.
- Negative: an air-gapped database copied from another machine has no signature until the signed offline bundle exists; the documentation says so.
- The freshness check does not yet know which ecosystems a project needs; once scans match against the database they must also fail when an ecosystem in scope has no source in the database.

## Alternatives considered

- **Age from the upstream modification time:** would detect a frozen source, but marks quiet exports as stale. Freeze protection belongs to the signed distribution (ADR-0002, TUF timestamps). Rejected for now.
- **One limit for the whole database (its build time):** simpler, but a database where one ecosystem was not refreshed for a week would pass. Rejected.
- **Missing database as a warning in interactive runs:** matches the stale rule, but a scan with no data reports nothing and looks clean. Rejected.
- **Waiting for the lock with a timeout:** friendlier for two jobs that start together, but turns a mistake into a silent multi-minute stall. Rejected; can be added as an option later.
- **Lock file created with `O_EXCL` and removed afterwards:** portable without system calls, but a crash leaves it behind and needs stale-lock heuristics. Rejected.
- **`--offline` as the flag name:** used by other tools, but the product names the mode `--airgapped`; `--offline` stays free for a future "no network for this run" switch.
