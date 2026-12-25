-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Versions that were yanked, for release indexes built from complete
-- registry snapshots.
--
-- release_listings.yanked names those of release_listings.versions that were
-- yanked at covered_to. It means something only when
-- release_coverage.yanked_listed is 1. A listing from before this column
-- existed has 0: which of its versions were yanked is not known.

-- +goose Up
ALTER TABLE release_coverage ADD COLUMN yanked_listed INTEGER NOT NULL DEFAULT 0 CHECK (yanked_listed IN (0, 1));
-- Separated by single spaces, like versions.
ALTER TABLE release_listings ADD COLUMN yanked TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE release_listings DROP COLUMN yanked;
ALTER TABLE release_coverage DROP COLUMN yanked_listed;
