-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Index of recent package releases, for the release cooldown.
--
-- release_coverage records, per ecosystem, which publication window the
-- stored rows cover: every release of the ecosystem published in
-- [covered_from, covered_to] is in release_versions, except the kinds the
-- scope excludes. A version that is absent is therefore only known to be
-- older than covered_from when covered_from reaches back far enough; a
-- caller must check that before treating absence as "old enough".
-- Instants are UTC, formatted YYYY-MM-DDTHH:MM:SSZ so that text order is
-- time order.

-- +goose Up
CREATE TABLE release_coverage (
    ecosystem    TEXT NOT NULL PRIMARY KEY,
    -- Name of the source in source_freshness.
    source       TEXT NOT NULL,
    covered_from TEXT NOT NULL,
    covered_to   TEXT NOT NULL,
    -- Provider position to resume from (opaque to the database).
    cursor       TEXT NOT NULL,
    -- '' when every release is indexed, 'tagged' when the ecosystem's
    -- untagged pseudo-versions are not (Go).
    scope        TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'tagged')),
    CHECK (covered_from <= covered_to)
) STRICT;

CREATE TABLE release_versions (
    ecosystem    TEXT NOT NULL,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,
    published_at TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
) WITHOUT ROWID, STRICT;

CREATE INDEX release_versions_published ON release_versions (ecosystem, published_at);

-- +goose Down
DROP INDEX release_versions_published;
DROP TABLE release_versions;
DROP TABLE release_coverage;
