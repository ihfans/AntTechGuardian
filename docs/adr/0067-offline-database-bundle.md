<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0067: Offline database bundle

- Status: Accepted
- Date: 2026-12-26

## Context

An air-gapped machine got its database by copying `vulndb.sqlite` by hand ([ADR-0010](0010-database-freshness-and-airgapped-mode.md)). Nothing noticed a truncated file, a file of another version or one older than the current database, and the steps for replacing it safely were left to the user. [ADR-0002](0002-tuf-and-db-distribution.md) plans signed bundles, but the signing keys and the pipeline do not exist yet.

A file that comes from elsewhere is untrusted. An SQLite file can hold more than data: triggers, views, generated columns and expressions of indexes are SQL that runs when the database is used.

## Decision

1. **`db export --offline-bundle <file>` writes one file and `db import <file>` reads it.** Import is the checked form of the copy that was documented before. It uses the same steps as an update: lock, temporary file next to the database, checks, atomic rename.
2. **The format is a gzip-compressed tar** with `manifest.json` (format version; size, schema version and SHA-256 of the database) and `vulndb.sqlite`, in this order. The reader accepts only what the writer produces: these two regular files, a manifest in exactly the written form, and nothing after them. Names in the archive are compared and never used as paths. The unpacked size may be at most 100 times that of the bundle (or 16 MiB) and 64 GiB, checked before anything is written.
3. **The schema must be the one antguard creates.** The migrations up to the version of the file are applied to an empty database in memory, and both schemas must be equal, text included. So no trigger, view or other foreign SQL is ever accepted, and no list of dangerous features is needed. Then SQLite's integrity check covers pages, indexes and constraints. An older schema is migrated after these checks; a newer one is refused.
4. **Age counts from the fetch.** The fetch time of every source, and the time of the last update, are data in the database. Export and import do not touch them, and the bundle does not record when it was made. A stale bundle can be imported, because it can still be better than what is there, but the command then ends like a scan: exit code 3 in CI and air-gapped mode, a warning otherwise. A fetch time in the future is refused, since it would hide the age and make every later bundle look older.
5. **No silent step back.** Import compares each source with the current database. If one was fetched later there, or is missing in the bundle, or the current database cannot be read, the import is refused. `--allow-older` overrides this, and the report names what was lost.
6. **Nothing claims authenticity.** The output and the documentation say that the bundle is not signed. Export prints the SHA-256 of the file, and `db import --sha256` compares it before anything is read. This protects the way between the machines if the value takes another way than the file.
7. **Signed metadata has a reserved place:** names that start with `tuf/`, between the manifest and the database. The TUF target is the database file, which the manifest already describes by size and SHA-256. A version that cannot verify such metadata refuses the bundle, so that a signature is never ignored.
8. **The same database gives the same bundle** with the same version of antguard, so two people can compare exports.
9. **`db build` is a short form,** not a second way to import data: an empty database, the OSV exports of the named ecosystems and the CISA KEV catalog, in one step that succeeds or fails as a whole. It never replaces a file without `--replace`. Everything else stays with `db update`.
10. **Exit reasons are the existing ones:** `DB_UNVERIFIED` for a bundle that fails a check, `DB_UPDATE_FAILED` when the import would be a step back or the file cannot be written, `DB_STALE` for old data.

## Consequences

- A forger can still make a bundle with false data or false fetch times. Only `--sha256` over a trusted channel, and later a signature, prevent that.
- An imported database also brings the download state of its sources (ETags). A later `db update` on that machine can find a source unchanged and keep what the bundle had. If you no longer trust a bundle, run `db build --replace`.
- If a future SQLite library stores the text of the schema differently, bundles of older versions of antguard are refused, not misread.
- An archive that another tool packed again is refused, even with the same content.
- Export and import need free space for a second copy of the database, like an update.

## Alternatives considered

- **Compress the plain database file:** simpler, but has no place for signed metadata and no size to check before unpacking.
- **Zip:** has two descriptions of its content that can disagree, and cannot be read as a stream.
- **Copy the rows into a new database instead of comparing the schema:** never opens the foreign schema for writing, but takes minutes for a large database and still reads through that schema.
- **Reject only triggers and views:** the list of SQL that a schema can hold grows with SQLite.
- **Refuse stale bundles:** would keep a machine on even older data.
