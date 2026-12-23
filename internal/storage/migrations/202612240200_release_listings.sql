-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Versions known to exist, for release indexes built from complete
-- registry snapshots.
--
-- When release_coverage.listed is 1, release_listings names every version
-- of the ecosystem that existed at covered_to, whatever its age. A version
-- that is not listed was published later (or removed, or never existed),
-- so its absence from release_versions does not mean that it is old.

-- +goose Up
ALTER TABLE release_coverage ADD COLUMN listed INTEGER NOT NULL DEFAULT 0 CHECK (listed IN (0, 1));

CREATE TABLE release_listings (
    ecosystem TEXT NOT NULL,
    name      TEXT NOT NULL,
    -- All versions of the package, separated by single spaces.
    versions  TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name)
) WITHOUT ROWID, STRICT;

-- +goose Down
DROP TABLE release_listings;
ALTER TABLE release_coverage DROP COLUMN listed;
