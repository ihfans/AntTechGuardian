# ADR-0007: Direct ingest of the OSV exports

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The signed database distribution of ADR-0002 needs a build pipeline that does not exist yet. Until it does, and as a fallback when it is unavailable, users need a way to fill the local database (ADR-0006) from public data. OSV.dev aggregates most open source advisory databases in one schema and publishes them in a public storage bucket.

Requirements: no per-package network calls, no project data sent, bounded resource use on hostile or broken input, no damage to an existing database when an update fails, no invented advisory data, and the data license of every record recorded.

### What OSV publishes (checked 2026-12-23)

- `https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt`: the current ecosystem names.
- `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`: one zip per ecosystem with one `<ID>.json` record per advisory, withdrawn records included. There is also one `all.zip` for all ecosystems and a `modified_id.csv` for incremental downloads.
- Responses carry `ETag`, `Last-Modified` and `x-goog-hash` (CRC32C and MD5) headers. Sizes observed: Go 12.8 MiB, crates.io 4.0 MiB.
- OSV.dev states no license for the aggregate. Every source keeps its own license, listed on the OSV data page; the identifier prefixes of each source are listed in OSV's `source.yaml`. Some records state their own license in `database_specific.license`.

## Decision

1. `antguard db update --source osv-direct --ecosystem <name>...` downloads the per-ecosystem `all.zip` files. The user names the ecosystems: the complete export includes several very large Linux distribution feeds that most projects do not need. Names are checked against `ecosystems.txt`.
2. Archives are downloaded to a temporary file (zip needs random access) with a size limit, verified against the `x-goog-hash` checksums, and read one record at a time with limits on record size, total size, entry count and compression ratio. Only flat `<ID>.json` entry names are accepted; nothing is extracted to disk.
3. HTTPS only (plain HTTP is allowed for loopback hosts, for tests and local mirrors), TLS 1.2 or later, HTTPS-only redirects, bounded timeouts, retries with exponential backoff for network errors, 408, 429 and 5xx, and `If-None-Match` with the stored ETag. The User-Agent is `antguard/<version>`.
4. Each record is normalized to `domain.Advisory`. A record that does not follow the schema (invalid ID, missing modification time, invalid ranges) is skipped and counted, never stored partially. Severity entries keep the vector and the source; scores stay unset because OSV publishes vectors. Data the model cannot hold is kept in the stored original record.
5. The data license is the license the record states for itself, else the license of its source matched by identifier prefix, else `NOASSERTION`. Sources whose license on the OSV data page is not a single SPDX license (Rocky Linux "BSD", Chainguard / Wolfi with a non-commercial license) are not mapped.
6. An update copies the current database with `VACUUM INTO` to a temporary file in the same directory, imports each ecosystem in one transaction, runs the integrity check, and renames the copy over the original. Any error or cancellation removes the copy. Failures to reach or read the source exit with code 3 and the new reason `DB_UPDATE_FAILED`.
7. Freshness is recorded per ecosystem under the source name `osv-direct/<ECOSYSTEM>`, so data that did not come through the signed distribution stays recognizable.

## Consequences

- Positive: a working database from real data today, with one host contacted and no project data sent; updates of unchanged exports cost one conditional request.
- Negative: no signature, rollback or freeze protection; integrity rests on HTTPS and the checksums of the storage service. The output and the documentation say so.
- Records removed from an export stay in the database until it is rebuilt with `--fresh`. OSV normally withdraws instead of deleting, and detecting silent removals belongs to the database build pipeline.
- The update copies the whole database, so it needs free space for a second copy next to it.
- Replacing the file by rename is safe for new readers; a scan that already has the old file open keeps reading the old content. Concurrent updates do not corrupt the file, but the last one to finish wins. A lock is left to the command that schedules updates.
- The prefix-to-license table must be kept in sync with the OSV data page when sources are added.

## Alternatives considered

- **The single `all.zip` of all ecosystems:** simplest, but several GiB, mostly Linux distribution data. Rejected as the default; the per-ecosystem files cover the same records.
- **The OSV query API per package:** would send the user's package list to a third party and needs one request per package. Rejected.
- **`modified_id.csv` incremental updates:** fewer bytes for frequent updates, but one request per changed record. Deferred; the ETag check already avoids downloading unchanged exports.
- **Updating the database in place in one transaction:** also atomic for SQLite, but a crash, a full disk or a bug could still leave the file damaged or locked for a long time. The copy-and-rename approach keeps the database in use untouched.

## Sources

- OSV data dumps and data sources: https://google.github.io/osv.dev/data/ (accessed 2026-12-23)
- OSV source list with identifier prefixes: https://github.com/google/osv.dev/blob/master/source.yaml (accessed 2026-12-23)
- OSV schema: https://ossf.github.io/osv-schema/ (accessed 2026-12-23)
- Response headers of `storage.googleapis.com/osv-vulnerabilities` observed on 2026-12-23
