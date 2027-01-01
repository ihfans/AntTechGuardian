<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0071: Package hashes are compared with malicious package files of any name

- **Status:** Accepted
- **Date:** 2027-01-02

This extends [ADR-0066](0066-installed-copies-and-package-hashes.md).

## Context

An advisory about a malicious package is found by the name of the package. ADR-0066 added a comparison of the hash in the lockfile with the hashes in the advisory, but only after the name had matched. If the same archive is published under a second name that no advisory lists yet, nothing was reported, although the database held its hash.

In the OSV exports of npm, PyPI and crates.io of 2027-01-02, 7,437 of about 239,000 malicious package records have hashes of package files, 178 of them withdrawn. They hold 16,159 hashes that can be compared with a lockfile. No record about a vulnerability has such hashes, and no hash is recorded for two names. So what this finds is not in the advisories today: it is a copy that nobody reported.

## Decision

1. **Another name is a finding.** If a scanned file records a hash that an advisory records as a malicious package file, and the advisory is about a package with another name or ecosystem, the package is malicious. The finding has the kind `malicious`, the identifier of that advisory and the evidence `archive_hash` with the recorded file, name and ecosystem. Its risk is critical, and the rule `block-malware` fails the scan. Like every malicious package it cannot be excepted.
2. **The same name is information.** A version that the advisory lists is a finding already. A version that it does not list gets no finding: the match is shown in the text, in the JSON report and by `explain`, with the request to check it.
3. **One finding** for a package, a file and a group of advisories with common aliases, however many hashes are equal. A package that is malicious by its own advisory also gets the finding about the other one, because the two advisories can describe different behaviour.
4. **Hashes are compared as bytes, and only with their own kind.** sha512, sha256, sha1 and md5, decoded from Subresource Integrity values, hexadecimal and the fragment of a URL (`#sha256=`, and the sha1 of Yarn 1). The length decides whether a value is valid. Some npm records have a sha256 value in the field for sha512; the prefix in the value counts. The commit after `#` of a git URL is not a hash of a file. The hash of an empty file is ignored.
5. **What has no comparable hash is counted.** Checksums of Yarn 2 and later are those of a converted archive. Go records hashes of unpacked files. Container images and actions have no package file. The report says how many packages had no hash to compare. An unresolved requirement with a hash, such as a URL in a requirements file, is compared as well.
6. **A table in the database.** `package_hashes` holds algorithm, digest, advisory, ecosystem, name and file, and is filled when an advisory is stored. Withdrawn advisories are left out by the query, so a withdrawal has effect with the next update. A record with a hash that cannot be read is listed in `package_hashes_unread` and counted in the report; its other hashes and its versions are still used.
7. **An old database never means "no match".** The migration creates the tables, and the program fills them from the stored original records, in one transaction that also sets `package_hash_index` in `db_metadata`. This happens whenever the database is opened for writing: by `db update`, also when no source changed, and by `db import` of a bundle from an older version. A scan opens the database for reading only. It refuses one with the old layout or without that entry (`DB_UNVERIFIED`, exit code 3) and names the command to run.
8. **The guidance uses the other advisory.** Secrets, behaviour and traces come from the advisory of the recorded package. Its version list says nothing about the package in the lockfile, so an installed copy of it with the version of the finding counts as malicious, and one with another version as unknown.

## Consequences

- Measured on macOS with the full npm, PyPI and crates.io exports (265,938 advisories, 1.2 GiB): migrating adds about 6 seconds to a `db update` in which no source changed (19.5 instead of 13.2) and about 3 seconds to the import of an older bundle (13.1 instead of 10.1). A full import took as long as before (87 and 90 seconds). The database grows by about 6 MB (0.5 percent). Scanning a `package-lock.json` with 25,000 packages took 1.9 seconds before and after; the difference is smaller than the variation between runs.
- The layout of the database changes. An older antguard cannot read a database or a bundle of this version, and says so.
- The report format 1.4 adds `package_hashes`; the report of `explain` adds `same_package_file`.
- A rebuilt or changed archive has another hash and is not found. About 3 in 100 malicious package advisories record a hash. No match is not evidence of safety, and the documentation says so.
- A wrong hash in an advisory would fail the scan of a harmless package. The finding names the advisory, so that the mistake can be reported there; its withdrawal removes the finding.
- Whoever can change a bundle can also remove hashes, as well as whole advisories. Only its checksum over another channel protects against that ([ADR-0067](0067-offline-database-bundle.md)).

## Alternatives considered

- **Show the match without failing the scan.** The file is identical to one that was reported as malicious; the name does not change what it does.
- **Search the original records during the scan.** No change of the layout, but each scan would read about 239,000 JSON records.
- **Fill the table in the migration with SQL.** The values need base64 decoding and checks that SQLite does not have.
- **Accept an old database and report the comparison as not checked.** A scan would pass without it until somebody reads the report. Migrating takes seconds.
- **Store blake2b as well.** PyPI records have it, but no supported lockfile does.
