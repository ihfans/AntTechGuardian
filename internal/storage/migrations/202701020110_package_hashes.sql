-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The hashes of package files that advisories about malicious packages
-- record, so that a hash in a lockfile can be looked up without knowing under
-- which name the file was published.
--
-- The application fills both tables from the original records, also for the
-- records that are stored already, because the hashes need decoding. When
-- that is done it sets package_hash_index in db_metadata. A database without
-- that entry is not accepted for reading.

-- +goose Up
CREATE TABLE package_hashes (
    algorithm   TEXT NOT NULL,
    digest      TEXT NOT NULL, -- lower-case hexadecimal
    advisory_id TEXT NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL,
    name        TEXT NOT NULL,
    file        TEXT NOT NULL,
    PRIMARY KEY (algorithm, digest, advisory_id, ecosystem, name, file)
) STRICT, WITHOUT ROWID;
CREATE INDEX package_hashes_advisory ON package_hashes (advisory_id);

-- Records with hashes of package files of which some could not be read.
CREATE TABLE package_hashes_unread (
    advisory_id TEXT NOT NULL PRIMARY KEY REFERENCES advisories (id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

-- +goose Down
DROP TABLE package_hashes_unread;
DROP TABLE package_hashes;
DELETE FROM db_metadata WHERE key = 'package_hash_index';
