-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Initial schema of the local vulnerability database.
--
-- Timestamps are stored as RFC 3339 text in UTC with nanoseconds; NULL means
-- "unknown" (for example an unknown publication date) and is never replaced
-- by a made-up value. Child rows are keyed by the parent advisory and the
-- position of the element in the source record, so that an advisory can be
-- replaced atomically by deleting it (children cascade) and inserting it
-- again, and so that the order given by the source is preserved.

-- +goose Up
CREATE TABLE advisories (
    id           TEXT    NOT NULL PRIMARY KEY,
    summary      TEXT    NOT NULL DEFAULT '',
    details      TEXT    NOT NULL DEFAULT '',
    published    TEXT,
    modified     TEXT    NOT NULL,
    withdrawn    TEXT,
    data_license TEXT    NOT NULL DEFAULT '',
    malicious    INTEGER NOT NULL DEFAULT 0 CHECK (malicious IN (0, 1)),
    raw          BLOB
) STRICT;

CREATE TABLE advisory_aliases (
    advisory_id TEXT    NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL,
    alias       TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, ord)
) STRICT;

CREATE INDEX advisory_aliases_alias ON advisory_aliases (alias);

CREATE TABLE advisory_cwes (
    advisory_id TEXT    NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL,
    cwe         TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, ord)
) STRICT;

CREATE TABLE advisory_references (
    advisory_id TEXT    NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL,
    type        TEXT    NOT NULL DEFAULT '',
    url         TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, ord)
) STRICT;

CREATE TABLE affected (
    advisory_id TEXT    NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL,
    ecosystem   TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    purl        TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (advisory_id, ord)
) STRICT;

-- Package lookups during a scan go through this index.
CREATE INDEX affected_package ON affected (ecosystem, name);

CREATE TABLE affected_versions (
    advisory_id  TEXT    NOT NULL,
    affected_ord INTEGER NOT NULL,
    ord          INTEGER NOT NULL,
    version      TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, affected_ord, ord),
    FOREIGN KEY (advisory_id, affected_ord) REFERENCES affected (advisory_id, ord) ON DELETE CASCADE
) STRICT;

CREATE TABLE affected_ranges (
    advisory_id  TEXT    NOT NULL,
    affected_ord INTEGER NOT NULL,
    ord          INTEGER NOT NULL,
    type         TEXT    NOT NULL,
    repo         TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (advisory_id, affected_ord, ord),
    FOREIGN KEY (advisory_id, affected_ord) REFERENCES affected (advisory_id, ord) ON DELETE CASCADE
) STRICT;

CREATE TABLE range_events (
    advisory_id  TEXT    NOT NULL,
    affected_ord INTEGER NOT NULL,
    range_ord    INTEGER NOT NULL,
    ord          INTEGER NOT NULL,
    kind         TEXT    NOT NULL CHECK (kind IN ('introduced', 'fixed', 'last_affected', 'limit')),
    version      TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, affected_ord, range_ord, ord),
    FOREIGN KEY (advisory_id, affected_ord, range_ord)
        REFERENCES affected_ranges (advisory_id, affected_ord, ord) ON DELETE CASCADE
) STRICT;

-- One row per severity entry; several sources may score the same advisory
-- and none of them replaces the others. A NULL score means "not available".
CREATE TABLE severities (
    advisory_id TEXT    NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL,
    type        TEXT    NOT NULL,
    vector      TEXT    NOT NULL DEFAULT '',
    score       REAL,
    source      TEXT    NOT NULL,
    PRIMARY KEY (advisory_id, ord)
) STRICT;

CREATE TABLE provenance (
    advisory_id       TEXT NOT NULL PRIMARY KEY REFERENCES advisories (id) ON DELETE CASCADE,
    source            TEXT NOT NULL,
    url               TEXT NOT NULL DEFAULT '',
    fetched_at        TEXT NOT NULL,
    upstream_modified TEXT
) STRICT;

CREATE INDEX provenance_source ON provenance (source);

-- Database level facts such as when the database was built.
CREATE TABLE db_metadata (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- Freshness of each intelligence provider, used for staleness checks.
CREATE TABLE source_freshness (
    source            TEXT NOT NULL PRIMARY KEY,
    fetched_at        TEXT NOT NULL,
    upstream_modified TEXT,
    origin            TEXT NOT NULL DEFAULT ''
) STRICT;

-- Licenses of the data in the database, with the attribution to display.
CREATE TABLE data_licenses (
    source      TEXT NOT NULL,
    license     TEXT NOT NULL,
    attribution TEXT NOT NULL DEFAULT '',
    url         TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, license)
) STRICT;

-- +goose Down
DROP TABLE data_licenses;
DROP TABLE source_freshness;
DROP TABLE db_metadata;
DROP TABLE provenance;
DROP TABLE severities;
DROP TABLE range_events;
DROP TABLE affected_ranges;
DROP TABLE affected_versions;
DROP TABLE affected;
DROP TABLE advisory_references;
DROP TABLE advisory_cwes;
DROP TABLE advisory_aliases;
DROP TABLE advisories;
